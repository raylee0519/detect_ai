"""Write or check the public manifest of the CyLab cases.

The manifest holds no CyLab content: only our case id, our label, and a SHA-256 of each
model input line, so anyone who rebuilds the CyLab cases can confirm they got exactly the same cases.

Usage:
  python verify_cylab.py write <cylab_cases_dir> <manifest.csv>
  python verify_cylab.py check <cylab_cases_dir> <manifest.csv>
"""
import csv
import hashlib
import json
import sys


def rows(d):
    out = []
    for inp, ans in (("inputs.jsonl", "answers.jsonl"), ("inputs_ambiguous.jsonl", "answers_ambiguous.jsonl")):
        answers = {json.loads(l)["id"]: json.loads(l) for l in open(f"{d}/{ans}")}
        for line in open(f"{d}/{inp}"):
            line = line.rstrip("\n")
            a = answers[json.loads(line)["id"]]
            out.append([a["id"], a["label"], a["variant"], a["mechanism"], a["case_type"],
                        hashlib.sha256(line.encode()).hexdigest()])
    return out


HEAD = ["id", "label", "variant", "mechanism", "case_type", "input_sha256"]

if __name__ == "__main__":
    mode, d, path = sys.argv[1:4]
    mine = rows(d)
    if mode == "write":
        with open(path, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(HEAD)
            w.writerows(mine)
        print(f"wrote {len(mine)} rows to {path}")
    else:
        ref = list(csv.reader(open(path)))[1:]
        if ref == mine:
            print(f"OK: CyLab cases match the manifest ({len(mine)} cases)")
        else:
            diff = [(r, m) for r, m in zip(ref, mine) if r != m]
            sys.exit(f"MISMATCH: {len(ref)} expected, {len(mine)} built, {len(diff)} differ; first: {diff[:2]}")
