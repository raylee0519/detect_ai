#!/usr/bin/env bash
# Quick check before a full evaluation: 20 cases per model family.
# Looks at whether things work (valid JSON, thinking off, memory recorded), not at accuracy.
# Results go to results/test_20/. Run from the repository root with llama-server on PATH.
set -euo pipefail
for m in qwen3.5-0.8b-Q8_0 qwen3.5-4b-Q4_K_M mist-8b-Q4_K_M foundation-sec-1.1-8b-Q4_K_M edr-ai-3b-Q8_0; do
  python eval/evaluate.py run --model "models/$m.gguf" --data dataset --limit 20
done
