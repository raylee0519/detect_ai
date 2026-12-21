"""Run the same extraction as extract.py on CyLab APT-persistence Sysmon logs.
Usage: python extract_cylab.py <out_dir> <I_Data|C_Data> [worker_index n_workers]
"""
import glob
import os
import sys

import extract

RAW = os.environ.get("CYLAB_RAW", "/home/claude/cylab/raw")  # folder holding I_Data/ and C_Data/


def cylab_sources(part, wi, nw):
    paths = sorted(glob.glob(f"{RAW}/{part}/*/Evtx_Logs/Sysmon.evtx"),
                   key=lambda p: int(p.split("/")[-3]))
    kind = "attack_log" if part == "I_Data" else "normal"
    for i, p in enumerate(paths):
        if i % nw == wi:
            yield f"cylab_{part[0]}_{p.split('/')[-3]}", kind, extract.read_evtx, p


if __name__ == "__main__":
    out, part = sys.argv[1], sys.argv[2]
    wi, nw = (int(sys.argv[3]), int(sys.argv[4])) if len(sys.argv) > 4 else (0, 1)
    extract.sources = lambda: cylab_sources(part, wi, nw)
    sys.argv = [sys.argv[0], out]
    extract.main()
