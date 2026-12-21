"""Build the test set (v2) from grouped items.

1. Label: baseline items -> normal; attack-log items -> labels.py (stop if any is unlabeled).
   'ambiguous' items are written to separate files and kept out of the main evaluation.
2. Merge near-duplicate normal items (same app on several machines) -> one item per case.
3. Add a disguised copy of every suspicious item whose names give the answer away.
4. Normalize what the model sees: relative time, no ProcessId / per-event User, test-environment
   host/domain/user/SID names replaced, privilege kept (SYSTEM / LOCAL SERVICE / NETWORK SERVICE,
   IntegrityLevel).
5. Neutral ids, and inputs kept apart from answers.

Outputs (in <out_dir>):
  inputs.jsonl                 id + the only fields a model may see
  answers.jsonl                id + label and provenance (never give to a model)
  inputs_ambiguous.jsonl / answers_ambiguous.jsonl
  label_review.csv, summary.txt, audit.txt
Usage: python build_testset.py <items_raw.jsonl> <out_dir>
"""
import copy
import csv
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime

sys.path.insert(0, os.path.dirname(__file__))
from labels import ATTACK_LOG_LABELS, MODIFY_LABELS  # noqa: E402

INPUT_FIELDS = ["mechanism", "item", "events", "writer_process", "related_process"]
TECHNIQUE = {"run_key": "T1547.001", "service": "T1543.003", "scheduled_task": "T1053.005"}

DISGUISE = [
    (r"AtomicTestService_CMD", "WSearchHelper"),
    (r"AtomicTestService_PowerShell", "WSearchIndexer"),
    (r"C:\\AtomicRedTeam\\atomics\\T1543\.003\\bin\\AtomicService\.exe", r"C:\\ProgramData\\Microsoft\\Search\\SearchHelper.exe"),
    (r"AtomicService\.exe", "SearchHelper.exe"),
    (r"Atomic Red Team", "OneDrive Update"),
    (r"C:\\Path\\AtomicRedTeam\.(exe|dll)", r"C:\\ProgramData\\OneDrive\\OneDriveUpdate.\1"),
    (r"AtomicRedTeam", "OneDriveUpdate"),
    (r"atomic-t1053\.005", "MicrosoftEdgeUpdateTaskCore"),
    (r"AtomicTask", "GoogleUpdateTaskUserS"),
    (r"T1053_005_OnLogon", "AdobeAcrobatUpdateLogon"),
    (r"T1053_005_OnStartup", "AdobeAcrobatUpdateStartup"),
    (r"T1053_005_WMI", "AdobeAcrobatUpdateService"),
    (r"evilTask", "SystemHealthCheck"),
    (r"maliciousService", "RemoteHealthService"),
    (r"metE\.exe", "svchealth.exe"),
    (r"metS\.exe", "svchealthsvc.exe"),
    (r"mordorelevated", "OfficeBackgroundTaskHandlerUpdate"),
    (r"mordorschtask", "OneDriveSyncTask"),
    (r"\bspawn\b", "WindowsUpdateCheck"),
    (r"\bhaag\b", "WindowsDiagnosticsCheck"),
    (r"asyncrat", "RuntimeBroker"),
    (r"redcanaryco/atomic-red-team/master/ARTifacts/Misc/Discovery\.bat", "contoso-it/tools/main/update/check.bat"),
    (r"evil", "update"),
]
GIVEAWAY = re.compile(r"atomic|evil|malicious|mordor|t1053|t1543|t1547|asyncrat|\bmet[es]\.exe|redcanary", re.I)

# test-environment identifiers that would tell the model which dataset an item came from
ENV_RULES = [
    (r"%%", "%"),
    (r"\b[\w-]+\.theshire\.local\b", "<host>"),
    (r"\b(ATTACKRANGE|THESHIRE|WORKSTATION\d+|WIN-[A-Z0-9]{6,}|DESKTOP-[A-Z0-9]{6,})\b", "<domain>"),
    (r"(C:\\Users\\)(?!Public\\|Public\b|Default\\|All Users\\)[^\\\"'\s]+", r"\1<user>"),
    (r"S-1-5-21-\d+-\d+-\d+-\d+", "S-1-5-21-<sid>"),
]
SERVICE_ACCOUNT = re.compile(r"NT AUTHORITY\\(SYSTEM|LOCAL SERVICE|NETWORK SERVICE)", re.I)
# options used by build_testset_cylab.py; defaults keep the main dataset unchanged
ID_PREFIX = "case-"
NORMAL_CAP = None      # max normal cases kept after merging (stratified sample), None = all
SEED = 0
NORMAL_PREFER = None   # optional predicate: within each stratum, these normal cases are taken first
LEAK_CHECK = re.compile(r"attackrange|theshire|workstation\d|\\testme\\|\\administrator\\|S-1-5-21-\d|\b20[12]\d-\d\d-\d\d", re.I)


def norm_name(mech, name):
    n = name.lower()
    n = re.sub(r"\{[0-9a-f-]{36}\}", "{guid}", n)
    n = re.sub(r"-s-1-5-21-[\d-]+", "-{sid}", n)
    n = re.sub(r"_[0-9a-f]{4,8}$", "_{user}", n)
    n = re.sub(r"\s\d{9,}$", "", n)
    n = re.sub(r"\s[0-9a-f]{16}$", "", n)
    n = re.sub(r"\d+(\.\d+){2,}", "{ver}", n)
    return (mech, n)


def walk(obj, fn):
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [walk(x, fn) for x in obj]
    if isinstance(obj, dict):
        return {k: walk(v, fn) for k, v in obj.items()}
    return obj


def sub_all(rules, s):
    for pat, rep in rules:
        s = re.sub(pat, rep, s, flags=re.I)
    return s


def t_abs(s):
    for fmt, n in (("%Y-%m-%d %H:%M:%S.%f", 23), ("%Y-%m-%d %H:%M:%S", 19)):
        try:
            return datetime.strptime((s or "")[:n], fmt).timestamp()
        except ValueError:
            pass
    return None


def role(user):
    if not user:
        return None
    m = SERVICE_ACCOUNT.search(user)
    return f"NT AUTHORITY\\{m.group(1).upper()}" if m else "<user>"


def model_view(it):
    """The only content a model receives, normalized."""
    t0 = t_abs(it["events"][0].get("UtcTime"))
    events = []
    for e in it["events"]:
        t = t_abs(e.get("UtcTime"))
        ev = {"t": round(t - t0, 3) if (t is not None and t0 is not None) else None,
              "event_id": e["event_id"]}
        for k in ("EventType", "Image", "TargetObject", "TargetFilename", "Details", "NewName"):
            if e.get(k) is not None:
                ev[k] = e[k]
        events.append(ev)

    def proc(p, with_time=False):
        if not p:
            return None
        out = {k: p.get(k) for k in ("Image", "CommandLine", "ParentImage", "IntegrityLevel") if p.get(k)}
        if role(p.get("User")):
            out["User"] = role(p.get("User"))
        if with_time and t0 is not None and t_abs(p.get("UtcTime")) is not None:
            out["t"] = round(t_abs(p.get("UtcTime")) - t0, 3)
        return out
    view = {"mechanism": it["mechanism"], "item": it["item"], "events": events,
            "writer_process": proc(it["writer"]), "related_process": proc(it["creator"], with_time=True)}
    return walk(view, lambda s: sub_all(ENV_RULES, s))


def main():
    raw_path, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    raw = [json.loads(l) for l in open(raw_path)]

    review, missing = [], []
    for it in raw:
        if it.get("label"):  # labeled upstream (CyLab cases)
            if it["label"] != "normal" or it["source_kind"] != "normal":
                review.append(it)
            continue
        if it["source_kind"] == "normal":
            it["label"], it["label_reason"], it["origin"] = "normal", "benign-only baseline recording", "baseline"
        else:
            base = ATTACK_LOG_LABELS.get((it["source"], it["item"].lower()))
            if it["case_type"] == "register":
                lab = base
            elif base and base[0] == "normal":
                lab = ("normal", "later change to an entry that is itself normal")
            else:
                lab = MODIFY_LABELS.get((it["source"], it["item"].lower(), it["case_no"]))
            if not lab:
                missing.append((it["source"], it["item"], it["case_type"], it["case_no"]))
                continue
            it["label"], it["label_reason"] = lab
            it["origin"] = {"suspicious": "attack_log", "normal": "attack_log_background",
                            "ambiguous": "attack_log"}[lab[0]]
            review.append(it)
    if missing:
        sys.exit(f"unlabeled attack-log items: {missing}")

    groups = defaultdict(list)
    for it in raw:
        if it.get("label") == "normal":
            key = norm_name(it["mechanism"], it["item"]) + (it["case_type"],)
            if it["case_type"] == "modify":  # same kind of later change by the same program
                key += (tuple(sorted({(e.get("Image") or "").rsplit("\\", 1)[-1].lower() for e in it["events"]})),
                        tuple(sorted({(e["event_id"], e.get("EventType"),
                                       (e.get("TargetObject") or e.get("TargetFilename") or "").rsplit("\\", 1)[-1].lower())
                                      for e in it["events"]})))
            groups[key].append(it)
    normals = []
    for its in groups.values():
        keep = its[0]
        keep["merged_from"] = [f'{x["source"]}:{x["item"]}' for x in its[1:]]
        normals.append(keep)
    n_normal_merged = len(normals)
    if NORMAL_CAP and len(normals) > NORMAL_CAP:
        import random
        rng = random.Random(SEED)
        strata = defaultdict(list)
        for it in sorted(normals, key=lambda x: (x["source"], x["item"], x["case_no"])):
            strata[(it["mechanism"], it["case_type"])].append(it)
        normals = []
        for k in sorted(strata):
            take = min(round(NORMAL_CAP * len(strata[k]) / n_normal_merged), len(strata[k]))
            pref = [x for x in strata[k] if NORMAL_PREFER and NORMAL_PREFER(x)]
            rest = [x for x in strata[k] if not (NORMAL_PREFER and NORMAL_PREFER(x))]
            first = rng.sample(pref, min(take, len(pref)))
            normals += first + rng.sample(rest, take - len(first))
    suspicious = [it for it in raw if it.get("label") == "suspicious"]
    ambiguous = [it for it in raw if it.get("label") == "ambiguous"]

    final = []
    for it in normals + suspicious + ambiguous:
        it["variant"] = "original"
        final.append(it)
    n_disg, n_real = 0, 0
    for it in suspicious:
        if not GIVEAWAY.search(json.dumps({k: it[k] for k in ("item", "events", "writer", "creator")})):
            n_real += 1
            continue
        d = copy.deepcopy(it)
        for k in ("item", "events", "writer", "creator"):
            d[k] = walk(d[k], lambda s: sub_all(DISGUISE, s))
        left = GIVEAWAY.findall(json.dumps({k: d[k] for k in ("item", "events", "writer", "creator")}))
        if left:
            sys.exit(f"disguise left give-away text {set(left)} in {it['source']}:{it['item']}")
        d["variant"], d["disguised_from"] = "disguised", f'{it["source"]}:{it["item"]}'
        final.append(d)
        n_disg += 1

    # neutral, shuffled ids: nothing in the id hints at the label, mechanism or source
    for it in final:
        it["_h"] = hashlib.sha1(f'{it["source"]}|{it["item"]}|{it["case_no"]}|{it["variant"]}'.encode()).hexdigest()
    final.sort(key=lambda x: x["_h"])

    files = {name: open(f"{out}/{name}", "w") for name in
             ("inputs.jsonl", "answers.jsonl", "inputs_ambiguous.jsonl", "answers_ambiguous.jsonl")}
    counters, views = Counter(), []
    for n, it in enumerate(final, 1):
        cid = f"{ID_PREFIX}{n:04d}"
        view = model_view(it)
        amb = it["label"] == "ambiguous"
        files["inputs_ambiguous.jsonl" if amb else "inputs.jsonl"].write(
            json.dumps({"id": cid, **{k: view[k] for k in INPUT_FIELDS}}, ensure_ascii=False) + "\n")
        ans = {"id": cid, "label": it["label"], "variant": it["variant"], "case_type": it["case_type"],
               "mechanism": it["mechanism"],
               "attack_technique": TECHNIQUE[it["mechanism"]], "source": it["source"], "origin": it["origin"],
               "label_reason": it["label_reason"], "n_events_in_window": it["n_events_window"],
               "n_change_bursts_in_log": it["n_bursts"]}
        for k in ("merged_from", "disguised_from"):
            if it.get(k):
                ans[k] = it[k]
        files["answers_ambiguous.jsonl" if amb else "answers.jsonl"].write(json.dumps(ans, ensure_ascii=False) + "\n")
        counters[(it["label"], it["variant"], it["mechanism"], it["case_type"])] += 1
        if not amb:
            views.append((it, view))
    for f in files.values():
        f.close()

    with open(f"{out}/label_review.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["source", "mechanism", "item", "case_type", "case_no", "label", "reason"])
        for it in sorted(review, key=lambda x: (x["label"], x["source"], x["item"], x["case_no"])):
            w.writerow([it["source"], it["mechanism"], it["item"], it["case_type"], it["case_no"], it["label"], it["label_reason"]])

    lines = ["counts by label / variant / mechanism / case_type:"]
    for k in sorted(counters):
        lines.append(f"  {k[0]:10s} {k[1]:9s} {k[2]:15s} {k[3]:8s} {counters[k]}")
    tot = Counter()
    for (lab, var, _, _), v in counters.items():
        tot[(lab, var)] += v
    lines.append("totals: " + ", ".join(f"{a}/{b}={v}" for (a, b), v in sorted(tot.items())))
    lines.append(f"normal before merging duplicates: {sum(len(v) for v in groups.values())}, after: {n_normal_merged}, kept: {len(normals)}")
    lines.append(f"suspicious with give-away names (disguised copy made): {n_disg}; already realistic: {n_real}")
    open(f"{out}/summary.txt", "w").write("\n".join(lines) + "\n")
    print("\n".join(lines))

    # ---- audit of what the model will see (originals only, main set) ----
    a = ["AUDIT (model-visible content, original variant, main set)"]
    orig = [(it, v) for it, v in views if it["variant"] == "original"]
    by = {lab: [v for it, v in orig if it["label"] == lab] for lab in ("normal", "suspicious")}
    leaks = [(it["source"], it["item"]) for it, v in views if LEAK_CHECK.search(json.dumps(v))]
    a.append(f"test-environment strings or absolute dates left: {len(leaks)} {leaks[:5]}")
    spans = {lab: max(max((e['t'] or 0) for e in v['events']) for v in vs) for lab, vs in by.items()}
    a.append(f"longest change window (s): {spans}")
    feats = {
        "has writer_process": lambda v: v["writer_process"] is not None,
        "has related_process": lambda v: v["related_process"] is not None,
        "any command line": lambda v: bool((v["writer_process"] or {}).get("CommandLine") or (v["related_process"] or {}).get("CommandLine")),
        "has IntegrityLevel": lambda v: bool((v["writer_process"] or {}).get("IntegrityLevel") or (v["related_process"] or {}).get("IntegrityLevel")),
        "events == 8 (capped)": lambda v: len(v["events"]) == 8,
    }
    for name, fn in feats.items():
        r = {lab: sum(map(fn, vs)) / len(vs) for lab, vs in by.items()}
        a.append(f"  {name:22s} normal={r['normal']:.0%}  suspicious={r['suspicious']:.0%}")
    keysets = {lab: Counter(k for v in vs for e in v["events"] for k in e) for lab, vs in by.items()}
    a.append(f"event keys normal: {dict(keysets['normal'])}")
    a.append(f"event keys suspic: {dict(keysets['suspicious'])}")
    open(f"{out}/audit.txt", "w").write("\n".join(a) + "\n")
    print("\n".join(a))


if __name__ == "__main__":
    main()
