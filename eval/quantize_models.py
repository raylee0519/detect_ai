"""Turn downloaded official weights into the GGUF files we evaluate.

models/_hf/<name>/ -> BF16 GGUF (convert_hf_to_gguf.py) -> <name>-Q8_0.gguf, <name>-Q4_K_M.gguf
All models go through ONE llama.cpp checkout, so every model is quantized the same way.
Writes models/manifest.json: source revision, llama.cpp commit, size and SHA-256 of each GGUF
(also for GGUFs downloaded as is).

Setup (once):
  git clone https://github.com/ggml-org/llama.cpp ~/llama.cpp
  pip install -r ~/llama.cpp/requirements/requirements-convert_hf_to_gguf.txt
  cmake -S ~/llama.cpp -B ~/llama.cpp/build && cmake --build ~/llama.cpp/build -j
Usage:
  python eval/quantize_models.py --llama-cpp ~/llama.cpp [--only qwen3.5-0.8b] [--keep-intermediate]
"""
import argparse
import datetime
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = Path(__file__).resolve().parent / "models.json"


def sha256(path, chunk=1 << 24):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()


def fix_tokenizer_config(hf_dir):
    """MiST was saved with transformers 5, which writes extra_special_tokens as a list.
    llama.cpp's converter pins transformers 4, which expects a dict there and keeps the list
    under additional_special_tokens. Same tokens, only the key name changes."""
    p = Path(hf_dir) / "tokenizer_config.json"
    cfg = json.loads(p.read_text())
    if isinstance(cfg.get("extra_special_tokens"), list):
        cfg["additional_special_tokens"] = cfg.pop("extra_special_tokens")
        p.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n")
        print("   tokenizer_config.json: extra_special_tokens list -> additional_special_tokens")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--llama-cpp", default="~/llama.cpp")
    ap.add_argument("--models", default=str(ROOT / "models"))
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--keep-intermediate", action="store_true", help="keep the HF weights and the BF16 GGUF")
    a = ap.parse_args()
    llama = Path(a.llama_cpp).expanduser()
    convert, quant = llama / "convert_hf_to_gguf.py", llama / "build/bin/llama-quantize"
    if not convert.exists() or not quant.exists():
        sys.exit(f"llama.cpp not ready: need {convert} and {quant} (see setup at the top of this file)")
    commit = subprocess.run(["git", "-C", str(llama), "rev-parse", "--short", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
    md = Path(a.models).expanduser()
    downloads = json.loads((md / "downloads.json").read_text())
    man_path = md / "manifest.json"
    manifest = json.loads(man_path.read_text()) if man_path.exists() else {}
    cfg = json.loads(CONFIG.read_text())

    for m in cfg["models"]:
        if (a.only and m["name"] not in a.only) or m["name"] not in downloads:
            continue
        d = downloads[m["name"]]
        targets = {q: md / f"{m['name']}-{q}.gguf" for q in m["quants"]}
        print(f"== {m['name']}")
        if m["source"] == "convert" and not all(p.exists() for p in targets.values()):
            hf_dir, bf16 = md / d["dir"], md / "_hf" / f"{m['name']}-BF16.gguf"
            if not bf16.exists():
                fix_tokenizer_config(hf_dir)
                subprocess.run([sys.executable, str(convert), str(hf_dir), "--outtype", "bf16",
                                "--outfile", str(bf16)], check=True)
            for q, path in targets.items():
                if not path.exists():
                    subprocess.run([str(quant), str(bf16), str(path), q], check=True)
            if not a.keep_intermediate:
                shutil.rmtree(hf_dir, ignore_errors=True)
                bf16.unlink(missing_ok=True)
        for q, path in targets.items():
            if path.exists() and path.name not in manifest:
                method = (f"convert_hf_to_gguf bf16 + llama-quantize {q}, llama.cpp {commit}"
                          if m["source"] == "convert" else f"published GGUF {d.get('file')}")
                manifest[path.name] = {"model": m["name"], "quant": q, "hf_repo": d["hf_repo"],
                                       "revision": d["revision"], "method": method,
                                       "bytes": path.stat().st_size, "sha256": sha256(path),
                                       "built": datetime.date.today().isoformat()}
                print(f"   {path.name}  {path.stat().st_size / 1e9:.2f} GB")
        man_path.write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
