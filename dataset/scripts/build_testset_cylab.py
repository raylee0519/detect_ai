"""Build the CyLab cases from the CyLab APT-persistence dataset (not redistributed; rebuild it locally).

Usage: python build_testset_cylab.py <clean_items.jsonl> <infected_items.jsonl> <out_dir>
(items files come from build_items.py run on extract_cylab.py output; see make_cylab.sh)

Same pipeline as the main dataset (build_testset.py), plus:
  * labels from labels_cylab.py
  * suspicious cases whose model input is identical (same attack replayed on several
    machines) are merged, keeping the first by (machine, item)
  * normal cases are merged by entry as in the main dataset, then a stratified sample of NORMAL_CAP
    is kept with a fixed seed, so the set stays the same on every rebuild
  * extra disguise rules for give-away names found in this dataset
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_testset as bt  # noqa: E402
from labels_cylab import label  # noqa: E402

bt.ID_PREFIX = "cylab-"
bt.NORMAL_CAP = 400
bt.SEED = 20261220


def has_process_context(it):
    """CyLab's Sysmon config logs only listed processes, so most benign installers have no
    process record while attack tools always do. The real program logs every process, so
    normal cases with a process record are preferred (as group representative and in sampling)."""
    return any(p and p.get("CommandLine") for p in (it.get("writer"), it.get("creator")))


bt.NORMAL_PREFER = has_process_context

bt.ENV_RULES = bt.ENV_RULES + [
    (r"\b(WIN10PRO|WIN11-PRO|WIN11PRO)\b", "<domain>"),
    (r"\\\\10\.\d+\.\d+\.\d+", r"\\\\<host>"),
]
bt.LEAK_CHECK = re.compile(bt.LEAK_CHECK.pattern + r"|win10pro|win11-pro|cylab|10\.34\.", re.I)

# give-away names specific to this dataset, most specific first; then the main dataset's rules
bt.DISGUISE = [
    (r"C:\\AtomicRedTeam\\atomics\\T1053\.005\\src\\", r"C:\\ProgramData\\Adobe\\Setup\\"),
    (r"redcanaryco/atomic-red-team/raw/master/atomics/T1547\.001/src/Discovery\.bat",
     "contoso-it/tools/raw/main/update/check.bat"),
    (r"AtomicTest\.dll", "TermSvcHelper.dll"),
    (r"\batomictest\b", "SecurityHealthTray"),
    (r"AtomicTaskModifed", "GoogleUpdateTaskMachineUA"),
    (r"T1036\.004_NonExistingScript", "SysMaintScript"),
    (r"T1543\.003 Test", "Service check"),
    (r"ElevatedMaliciousTask", "ElevatedUpdateTask"),
    (r"HiddenMaliciousTask", "UserProfileSyncTask"),
    (r"MaliciousDownloaderTask", "DownloadsCleanupTask"),
    (r"malicious_downloader\.js", "cleanup.js"),
    (r"MaliciousTask", "ProfileCheckTask"),
    (r"malicious", "update"),
] + bt.DISGUISE
bt.GIVEAWAY = re.compile(bt.GIVEAWAY.pattern + r"|t1\d{3}", re.I)


def input_key(it):
    v = bt.model_view(it)
    for e in v["events"]:
        e.pop("t", None)
    if v.get("related_process"):
        v["related_process"].pop("t", None)
    return json.dumps(v, sort_keys=True)


def main():
    clean_path, inf_path, out = sys.argv[1], sys.argv[2], sys.argv[3]
    clean = [json.loads(l) for l in open(clean_path)]
    inf = [json.loads(l) for l in open(inf_path)]
    on_clean = {bt.norm_name(i["mechanism"], i["item"]) for i in clean}

    items, missing = [], []
    for it in clean + inf:
        r = label(it, bt.norm_name(it["mechanism"], it["item"]) in on_clean)
        if r is None:
            missing.append((it["source"], it["mechanism"], it["item"]))
            continue
        it["label"], it["label_reason"] = r
        it["origin"] = {"normal": "cylab_background" if it["source"].startswith("cylab_I_") else "cylab_clean",
                        "suspicious": "cylab_attack", "ambiguous": "cylab_attack"}[r[0]]
        items.append(it)
    if missing:
        sys.exit(f"unlabeled cases: {missing[:20]}")

    # merge suspicious/ambiguous cases with identical model input
    seen, kept, dup = {}, [], 0
    order = sorted(items, key=lambda x: (not has_process_context(x), x["source"][:8],
                                         int(x["source"].split("_")[-1]), x["item"], x["case_no"]))
    for it in order:
        if it["label"] == "normal":
            kept.append(it)
            continue
        k = (it["label"], input_key(it))
        if k in seen:
            seen[k].setdefault("merged_from", []).append(f'{it["source"]}:{it["item"]}')
            dup += 1
            continue
        seen[k] = it
        kept.append(it)
    print(f"attack cases merged as identical input: {dup}")

    os.makedirs(out, exist_ok=True)
    raw = f"{out}/_items_labeled.jsonl"
    with open(raw, "w") as fh:
        for it in kept:
            fh.write(json.dumps(it, ensure_ascii=False) + "\n")
    sys.argv = [sys.argv[0], raw, out]
    bt.main()
    os.remove(raw)


if __name__ == "__main__":
    main()
