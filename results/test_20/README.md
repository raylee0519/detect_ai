# 20-case tests

Short runs on the first 20 cases of `dataset` (18 normal, 2 suspicious), made before the full
evaluation to check that the pipeline works.

Setup: Apple M5 Pro, 48 GB; llama.cpp `24cb04996`; temperature 0; thinking off.
Run again with `./eval/test_20.sh`.

## Run Result : one model per family

| Model | False positives | Detected | Invalid JSON | Memory (GB) | Seconds per case (median) | Tokens/s |
|---|---:|---:|---:|---:|---:|---:|
| foundation-sec-1.1-8b-Q4_K_M | 1/18 | 1/2 | 0/20 | 5.1 | 2.3 | 54 |
| mist-8b-Q4_K_M | 2/18 | 2/2 | 0/20 | 5.8 | 2.7 | 52 |
| qwen3.5-4b-Q4_K_M | 4/18 | 2/2 | 0/20 | 3.6 | 1.3 | 79 |
| edr-ai-3b-Q8_0 | 8/18 | 2/2 | 0/20 | 3.8 | 2.5 | 72 |
| qwen3.5-0.8b-Q8_0 | 10/18 | 1/2 | 0/20 | 1.2 | 0.6 | 220 |

- All 100 answers were valid JSON without a retry, and memory was recorded for every model.
- EDR-AI gave the same generic sentence as its reason in 12 of 20 cases.
- Qwen3.5-0.8B made up facts, such as calling Avira a known malware tool.

The prompts are fixed from here on and will not be changed based on full-evaluation scores.
