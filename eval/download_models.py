"""Download the candidate models listed in eval/models.json. Download only.

  source "convert": official Hugging Face weights -> models/_hf/<name>/
                    (turn them into GGUF with eval/quantize_models.py)
  source "gguf":    the published GGUF            -> models/<name>-<quant>.gguf

The revision (commit) of every download is written to models/downloads.json.

Setup: pip install -U huggingface_hub requests   (huggingface-cli login if a repo asks you to accept terms)
Usage:
  python eval/download_models.py                       # all models
  python eval/download_models.py --only qwen3.5-0.8b
  python eval/download_models.py --find mist-8b        # search the repo id of a TODO entry
"""
import argparse
import fnmatch
import hashlib
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = Path(__file__).resolve().parent / "models.json"
WEIGHT_PATTERNS = ["*.json", "*.safetensors", "*.model", "tokenizer*", "*.txt", "*.jinja"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "models"))
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--find")
    a = ap.parse_args()
    from huggingface_hub import HfApi, hf_hub_download, snapshot_download
    api = HfApi()
    cfg = json.loads(CONFIG.read_text())

    if a.find:
        m = next(m for m in cfg["models"] if m["name"] == a.find)
        for r in api.list_models(search=m.get("search", a.find), sort="downloads", limit=20):
            print(r.id)
        print("-> put the official repo id in eval/models.json (hf_repo)")
        return

    out = Path(a.out).expanduser()
    out.mkdir(parents=True, exist_ok=True)
    log_path = out / "downloads.json"
    log = json.loads(log_path.read_text()) if log_path.exists() else {}
    for m in cfg["models"]:
        if a.only and m["name"] not in a.only:
            continue
        print(f"== {m['name']}  ({m['hf_repo']})")
        if m["hf_repo"] == "TODO":
            print(f"   skipped: set hf_repo first (python eval/download_models.py --find {m['name']})")
            continue
        rev = api.model_info(m["hf_repo"]).sha
        if m["source"] == "gguf":
            files = api.list_repo_files(m["hf_repo"], revision=rev)
            pick = [f for f in files if fnmatch.fnmatch(f, m["gguf_pattern"])]
            if len(pick) != 1:
                sys.exit(f"   expected one file matching {m['gguf_pattern']}, found {pick}")
            dest = out / f"{m['name']}-{m['quants'][0]}.gguf"
            if not dest.exists():
                p = hf_hub_download(m["hf_repo"], pick[0], revision=rev, local_dir=out / "_dl")
                shutil.move(p, dest)
                shutil.rmtree(out / "_dl", ignore_errors=True)
            for fname, url in m.get("extra_urls", {}).items():  # e.g. the author's system prompt
                import requests
                data = requests.get(url, timeout=60).content
                want = m.get("system_prompt_sha256") if fname == "system_prompt.txt" else None
                if want and hashlib.sha256(data).hexdigest() != want:
                    sys.exit(f"   {fname}: SHA-256 differs from the pinned value")
                (out / m["name"]).mkdir(exist_ok=True)
                (out / m["name"] / fname).write_bytes(data)
                print(f"   -> {m['name']}/{fname}")
            print(f"   -> {dest.name}")
            log[m["name"]] = {"hf_repo": m["hf_repo"], "revision": rev, "file": pick[0]}
        else:
            dest = out / "_hf" / m["name"]
            snapshot_download(m["hf_repo"], revision=rev, local_dir=dest, allow_patterns=WEIGHT_PATTERNS)
            print(f"   -> {dest}")
            log[m["name"]] = {"hf_repo": m["hf_repo"], "revision": rev, "dir": str(dest.relative_to(out))}
        log_path.write_text(json.dumps(log, indent=2) + "\n")


if __name__ == "__main__":
    main()
