#!/usr/bin/env bash
# Rebuild the CyLab cases from the CyLab APT-persistence dataset.
# The CyLab cases are not redistributed (the dataset is provided for research and education; see README).
#
#   git clone https://gitlab.cylab.be/cylab/datasets/apt-persistence.git
#   ./dataset/scripts/make_cylab.sh apt-persistence testset_cylab
#
# Needs: python3, `pip install evtx`, unzip, ~16 GB free disk. Takes a few minutes.
set -euo pipefail
REPO=${1:?path to the cloned apt-persistence repository}
OUT=${2:-testset_cylab}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK="$OUT/_work"
mkdir -p "$WORK/raw"

echo "[1/5] unzip"
unzip -q -o "$REPO/Datasets/I_Data.zip" -d "$WORK/raw"
unzip -q -o "$REPO/Datasets/C_Data.zip" -d "$WORK/raw"
export CYLAB_RAW="$WORK/raw"

echo "[2/5] extract in-scope events (same code as the main dataset)"
for part in I_Data C_Data; do
  python3 "$HERE/extract_cylab.py" "$WORK/ext_$part" "$part" > "$WORK/extract_$part.log"
done

echo "[3/5] group into cases"
python3 "$HERE/build_items.py" "$WORK/ext_I_Data" "$WORK/items_I.jsonl"
python3 "$HERE/build_items.py" "$WORK/ext_C_Data" "$WORK/items_C.jsonl"

echo "[4/5] label, merge, sample, normalize, disguise"
python3 "$HERE/build_testset_cylab.py" "$WORK/items_C.jsonl" "$WORK/items_I.jsonl" "$OUT" > "$WORK/build.log"

echo "[5/5] compare with the published manifest"
python3 "$HERE/verify_cylab.py" check "$OUT" "$HERE/../cylab_manifest.csv"
rm -rf "$WORK/raw"   # the extracted evtx are no longer needed
