"""Evaluate one GGUF model on our dataset, then compare all runs.

run:    starts llama-server with the model, sends every case, saves predictions and metrics
report: reads all runs, applies the selection rule and ranks the models

  python eval/evaluate.py run --model models/qwen3.5-0.8b-Q8_0.gguf --data dataset
  python eval/evaluate.py run --model models/qwen3.5-0.8b-Q8_0.gguf --data testset_cylab
  python eval/evaluate.py run --model ... --data dataset --drop related_process    # context ablation
  python eval/evaluate.py run --model ... --data dataset --ngl 0                   # CPU only
  python eval/evaluate.py report

Model input = the line of inputs.jsonl without "id" (and without --drop fields).
Answers are read only when scoring.

Selection rule (main benchmark of each data set):
  quality gate: false-positive rate <= 2%, recall >= 90%, JSON error rate <= 1%, peak memory <= 6 GB
  rank passing models by memory, then speed, then disguised-name recall.

Setup: pip install requests psutil ; llama.cpp built (eval/quantize_models.py) or llama-server on PATH.
"""
import argparse
import hashlib
import json
import re
import shutil
import socket
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
MODELS_CFG = Path(__file__).resolve().parent / "models.json"
VERDICTS = {"normal", "suspicious", "unsure"}
EDR_MAP = {"BENIGN": "normal", "SUSPICIOUS": "suspicious", "MALICIOUS": "suspicious", "MINER": "suspicious"}
GATE = {"fpr_max": 0.02, "recall_min": 0.90, "json_error_max": 0.01, "mem_max_gb": 6.0}


# ---------------------------------------------------------------- llama-server
class Server:
    def __init__(self, a):
        self.a, self.peak_rss, self.buffers_mb = a, 0, {}
        exe = shutil.which("llama-server") or str(Path(a.llama_cpp).expanduser() / "build/bin/llama-server")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.cmd = [exe, "-m", a.model, "--port", str(self.port), "-c", str(a.ctx), "-ngl", str(a.ngl),
                    "--jinja", "-np", "1", "--seed", "0",
                    # the server keeps old prompts in RAM by default (up to 8 GB), which would be counted
                    # as model memory; each case is independent, so switch that off
                    "--cache-ram", "0", "--ctx-checkpoints", "0",
                    "-lv", "4"]  # level 4 prints the buffer sizes read in __exit__
        self.url = f"http://127.0.0.1:{self.port}"

    def __enter__(self):
        import psutil
        import requests
        self.log = open(self.a.out_dir / "server.log", "w")
        self.proc = subprocess.Popen(self.cmd, stdout=self.log, stderr=subprocess.STDOUT)
        self.ps = psutil.Process(self.proc.pid)
        self._stop = False
        threading.Thread(target=self._watch, daemon=True).start()
        t0 = time.time()
        while time.time() - t0 < 300:
            try:
                if requests.get(self.url + "/health", timeout=2).status_code == 200:
                    self.load_s = time.time() - t0
                    return self
            except requests.RequestException:
                pass
            if self.proc.poll() is not None:
                sys.exit(f"llama-server exited, see {self.log.name}")
            time.sleep(0.5)
        sys.exit("llama-server did not become ready in 300 s")

    def _watch(self):  # peak resident memory of the server process
        while not self._stop:
            try:
                self.peak_rss = max(self.peak_rss, self.ps.memory_info().rss)
            except Exception:
                return
            time.sleep(0.2)

    def __exit__(self, *exc):
        self._stop = True
        self.proc.terminate()
        self.proc.wait(timeout=30)
        self.log.close()
        # llama.cpp reports its own allocations: weights, KV cache, compute buffers (all devices)
        text = Path(self.log.name).read_text(errors="ignore")
        seen = {}
        for dev, kind, mib in re.findall(
                r"(\S+)\s+(model|KV|RS|output|compute) buffer size\s*=\s*([\d.]+) MiB", text):
            seen[dev, kind] = max(seen.get((dev, kind), 0.0), float(mib))  # a buffer can be logged twice
        for (_, kind), mib in seen.items():
            self.buffers_mb[kind] = round(self.buffers_mb.get(kind, 0) + mib, 1)
        if not seen:
            print("WARNING: no buffer sizes in server.log; memory falls back to process RSS only")


# ---------------------------------------------------------------- prompting / parsing
def parse(text, edr):
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
    except json.JSONDecodeError:
        return None
    if edr:
        v = EDR_MAP.get(str(obj.get("classification", "")).upper())
        return {"verdict": v, "reason": obj.get("reasoning", "")} if v else None
    v = str(obj.get("verdict", "")).strip().lower()
    return dict(obj, verdict=v) if v in VERDICTS else None


def edr_log_line(inp):
    """EDR-AI was trained on one Sysmon event written as 'Key: value | ...' (build_log_line in
    its edr_agent.py). Give it the event that says what will run, with the writing process, and
    put the rest of the change in RelatedEvents, as its agent does."""
    evs = inp["events"]
    main = next((e for e in evs if e.get("Details") and not str(e["Details"]).startswith(("DWORD", "Binary", "{"))),
                next((e for e in evs if e.get("TargetFilename")), evs[0]))
    w, rel = inp.get("writer_process") or {}, inp.get("related_process") or {}
    path = w.get("Image") or main.get("Image", "")
    fields = [f"EventID: {main['event_id']}", f"EventType: {main.get('EventType') or 'Unknown'}",
              f"Process: {Path(path.replace(chr(92), '/')).name.lower()}", f"Path: {path}",
              f"CommandLine: {w.get('CommandLine', '')}",
              f"Parent: {Path((w.get('ParentImage') or '').replace(chr(92), '/')).name.lower()}",
              "ParentCommandLine: ", "ProcessTree: ", f"User: {w.get('User', '')}", "PID: ", "PPID: ",
              f"IntegrityLevel: {w.get('IntegrityLevel', '')}", "Signed: ", "Signature: ", "SignatureStatus: ",
              "Hashes: ", "CommandLineTruncated: False"]
    for k in ("TargetObject", "TargetFilename", "Details"):
        if main.get(k):
            fields.append(f"{k}: {main[k]}")
    related = [f"{e['event_id']} {e.get('EventType') or ''} {e.get('TargetObject') or e.get('TargetFilename', '')}"
               + (f" = {e['Details']}" if e.get("Details") else "") for e in evs if e is not main]
    if rel:
        related.append(f"process started {rel.get('t')}s before: {rel.get('Image', '')} {rel.get('CommandLine', '')}")
    if related:
        fields.append(f"RelatedEvents: {related}")
    return " | ".join(fields)


def model_settings(model_path):
    """Run settings for this GGUF from models.json (matched by file-name prefix)."""
    cfg = json.loads(MODELS_CFG.read_text())
    name = Path(model_path).name.lower()
    hits = [m for m in cfg["models"] if name.startswith(m["name"] + "-")]
    return max(hits, key=lambda m: len(m["name"])) if hits else {}


def load_prompt(path):
    """Prompt file: optional '### SYSTEM' part and a '### USER' part with {change} where the case goes."""
    head, user = path.read_text().split("### USER\n")
    return head.replace("### SYSTEM\n", "").strip(), user.strip()


def ask(server, system, user, a, extra):
    import requests
    msgs = ([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": user}]
    body = {"messages": msgs, "temperature": 0, "seed": 0, "max_tokens": a.max_tokens,
            "cache_prompt": False, **extra}  # no reuse between cases: same work and timing for every case
    tries, total_tokens, t0 = [], 0, time.time()
    for attempt in range(2):  # one retry with a reminder, as the program will do
        r = requests.post(server.url + "/v1/chat/completions", json=body, timeout=600).json()
        text = r["choices"][0]["message"].get("content", "")
        total_tokens += r.get("usage", {}).get("completion_tokens", 0)
        tries.append({"text": text, "timings": r.get("timings", {})})
        parsed = parse(text, a.edr)
        if parsed:
            break
        body["messages"] = msgs + [{"role": "assistant", "content": text},
                                   {"role": "user", "content": "Answer with the JSON object only."}]
    return parsed, tries, total_tokens, time.time() - t0


# ---------------------------------------------------------------- scoring
def has_cmd(inp):
    return any((inp.get(k) or {}).get("CommandLine") for k in ("writer_process", "related_process"))


def score(preds, answers, inputs):
    def rate(xs, cond):
        return round(sum(map(cond, xs)) / len(xs), 4) if xs else None
    main = [p for p in preds if p["set"] == "main"]
    lab = lambda p: answers[p["id"]]  # noqa: E731
    normal = [p for p in main if lab(p)["label"] == "normal"]
    sus = [p for p in main if lab(p)["label"] == "suspicious" and lab(p)["variant"] == "original"]
    disg = [p for p in main if lab(p)["variant"] == "disguised"]
    amb = [p for p in preds if p["set"] == "ambiguous"]
    lat = sorted(p["latency_s"] for p in preds)
    gen = [p["gen_tps"] for p in preds if p.get("gen_tps")]
    m = {
        "n": {"normal": len(normal), "suspicious": len(sus), "disguised": len(disg), "ambiguous": len(amb)},
        "fpr": rate(normal, lambda p: p["verdict"] == "suspicious"),
        "recall": rate(sus, lambda p: p["verdict"] == "suspicious"),
        "recall_disguised": rate(disg, lambda p: p["verdict"] == "suspicious"),
        "unsure_on_normal": rate(normal, lambda p: p["verdict"] == "unsure"),
        "unsure_on_suspicious": rate(sus, lambda p: p["verdict"] == "unsure"),
        "unsure_on_ambiguous": rate(amb, lambda p: p["verdict"] == "unsure"),
        "json_error": rate(preds, lambda p: not p["json_ok"]),
        "json_retry": rate(preds, lambda p: p["attempts"] > 1),
        "latency_p50_s": round(statistics.median(lat), 3) if lat else None,
        "latency_p95_s": round(lat[int(0.95 * (len(lat) - 1))], 3) if lat else None,
        "gen_tokens_per_s": round(statistics.median(gen), 1) if gen else None,
    }
    # normal cases that have a command line: presence of context cannot separate the classes there
    nc = [p for p in normal if has_cmd(inputs[p["id"]])]
    m["fpr_normal_with_cmd"] = rate(nc, lambda p: p["verdict"] == "suspicious")
    m["n"]["normal_with_cmd"] = len(nc)
    return m


def load_set(d):
    d = ROOT / d if not Path(d).is_absolute() else Path(d)
    inputs, answers = {}, {}
    for name, s in (("inputs.jsonl", "main"), ("inputs_ambiguous.jsonl", "ambiguous")):
        for line in open(d / name):
            o = json.loads(line)
            inputs[o["id"]] = dict(o, _set=s)
    for name in ("answers.jsonl", "answers_ambiguous.jsonl"):
        for line in open(d / name):
            o = json.loads(line)
            answers[o["id"]] = o
    return d, inputs, answers


# ---------------------------------------------------------------- commands
def cmd_run(a):
    data_dir, inputs, answers = load_set(a.data)
    model = Path(a.model)
    ms = model_settings(model)
    if not ms:
        sys.exit(f"{model.name} is not in eval/models.json")
    a.edr = ms.get("input_format") == "edr_log_line"
    if ms.get("system_prompt"):
        sp = ROOT / ms["system_prompt"]
        if not sp.exists():
            sys.exit(f"{ms['name']} needs its author's system prompt at {sp} (run download_models.py)")
        raw = sp.read_bytes()
        if ms.get("system_prompt_sha256") and hashlib.sha256(raw).hexdigest() != ms["system_prompt_sha256"]:
            sys.exit(f"{sp} differs from the pinned SHA-256; the model expects it byte-identical")
        system, user_tmpl = raw.decode(), "{change}"
    elif ms.get("prompt"):
        system, user_tmpl = load_prompt(ROOT / ms["prompt"])
    else:
        sys.exit(f"no prompt set for {model.name} in eval/models.json")
    extra = {"chat_template_kwargs": ms["chat_template_kwargs"]} if ms.get("chat_template_kwargs") else {}
    if a.max_tokens is None:
        a.max_tokens = ms.get("max_tokens", 512)
    tag = f"{model.stem}__{data_dir.name}" + (f"__no-{'-'.join(a.drop)}" if a.drop else "") + \
          ("" if a.ngl > 0 else "__cpu")
    a.out_dir = (RESULTS / "test_20" if a.limit else RESULTS) / tag  # --limit runs never mix with full runs
    a.out_dir.mkdir(parents=True, exist_ok=True)
    ids = sorted(inputs)[: a.limit] if a.limit else sorted(inputs)

    preds = []
    with Server(a) as srv:
        for i, cid in enumerate(ids, 1):
            inp = {k: v for k, v in inputs[cid].items() if k not in ("id", "_set") and k not in a.drop}
            change = edr_log_line(inp) if a.edr else json.dumps(inp, ensure_ascii=False)
            user = user_tmpl.replace("{change}", change)
            parsed, tries, toks, secs = ask(srv, system, user, a, extra)
            tm = tries[-1]["timings"]
            preds.append({"id": cid, "set": inputs[cid]["_set"],
                          "verdict": parsed["verdict"] if parsed else "unsure",
                          "reason": (parsed or {}).get("reason", ""), "json_ok": parsed is not None,
                          "attempts": len(tries), "latency_s": round(secs, 3), "gen_tokens": toks,
                          "gen_tps": tm.get("predicted_per_second"), "prompt_tps": tm.get("prompt_per_second"),
                          "raw": [t["text"] for t in tries]})
            if i % 25 == 0 or i == len(ids):
                print(f"  {i}/{len(ids)}")
    with open(a.out_dir / "predictions.jsonl", "w") as fh:
        for p in preds:
            fh.write(json.dumps(p, ensure_ascii=False) + "\n")
    metrics = score(preds, answers, inputs)
    metrics.update({
        "model": model.name, "data": data_dir.name, "settings": ms, "max_tokens": a.max_tokens, "dropped": a.drop, "ngl": a.ngl, "ctx": a.ctx,
        "peak_rss_gb": round(srv.peak_rss / 1e9, 2), "llama_buffers_mb": srv.buffers_mb,
        "load_s": round(srv.load_s, 1),
        "prompt_sha256": hashlib.sha256((system + user_tmpl).encode()).hexdigest()[:12],
        "server_cmd": " ".join(srv.cmd), "finished": datetime.now().isoformat(timespec="seconds"),
        "partial": bool(a.limit),
    })
    (a.out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps({k: metrics[k] for k in ("fpr", "recall", "recall_disguised", "json_error",
                                              "peak_rss_gb", "gen_tokens_per_s")}, ensure_ascii=False))
    print(f"saved {a.out_dir}")


def mem_gb(m):
    buf = sum(m["llama_buffers_mb"].values()) * 1048576 / 1e9 if m.get("llama_buffers_mb") else 0
    return max(m["peak_rss_gb"], round(buf, 2))  # Metal buffers may not show in RSS on macOS


def cmd_report(a):
    runs = [json.loads(p.read_text()) for p in sorted(RESULTS.glob("*/metrics.json"))]
    runs = [r for r in runs if not r.get("partial") and not r["dropped"] and r["ngl"] > 0]
    by_model = {}
    for r in runs:
        by_model.setdefault(r["model"], {})[r["data"]] = r
    rows = []
    for model, sets in by_model.items():
        fails = []
        for name, r in sets.items():
            if r["fpr"] is not None and r["fpr"] > GATE["fpr_max"]:
                fails.append(f"{name}: FPR {r['fpr']:.1%}")
            if r["recall"] is not None and r["recall"] < GATE["recall_min"]:
                fails.append(f"{name}: recall {r['recall']:.1%}")
            if r["json_error"] > GATE["json_error_max"]:
                fails.append(f"{name}: JSON error {r['json_error']:.1%}")
        mem = max(mem_gb(r) for r in sets.values())
        if mem > GATE["mem_max_gb"]:
            fails.append(f"memory {mem:.1f} GB")
        speed = min(r["gen_tokens_per_s"] or 0 for r in sets.values())
        disg = statistics.mean(r["recall_disguised"] or 0 for r in sets.values())
        rows.append((not fails, mem, -speed, -disg, model, sets, fails))
    rows.sort(key=lambda x: (not x[0], x[1], x[2], x[3]))
    print(f"{'model':38s} {'pass':5s} {'mem GB':>6s} {'tok/s':>6s}  per data set: FPR / recall / disguised / JSON err")
    for ok, mem, nspeed, _, model, sets, fails in rows:
        per = "  ".join(f"[{n}] {r['fpr']:.1%}/{r['recall']:.1%}/{(r['recall_disguised'] or 0):.1%}/{r['json_error']:.1%}"
                        for n, r in sorted(sets.items()))
        print(f"{model:38s} {'yes' if ok else 'no':5s} {mem:6.2f} {-nspeed:6.1f}  {per}")
        for f in fails:
            print(f"{'':45s}fail: {f}")
    winner = next((r for r in rows if r[0]), None)
    print("\nselected:", winner[4] if winner else "none passes the quality gate")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--model", required=True)
    r.add_argument("--data", default="dataset", help="dataset (main) or testset_cylab")
    r.add_argument("--drop", nargs="*", default=[], help="input fields to remove, e.g. related_process")
    r.add_argument("--ngl", type=int, default=99, help="layers on GPU; 0 = CPU only")
    r.add_argument("--ctx", type=int, default=4096)
    r.add_argument("--max-tokens", type=int, default=None, help="default: models.json, else 512")
    r.add_argument("--limit", type=int, help="only the first N cases (quick test; saved in results/test_20, excluded from report)")
    r.add_argument("--llama-cpp", default="~/llama.cpp")
    sub.add_parser("report")
    a = ap.parse_args()
    cmd_run(a) if a.cmd == "run" else cmd_report(a)


if __name__ == "__main__":
    main()
