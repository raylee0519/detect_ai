# Results

Task: given one change to a Windows autostart entry, answer `normal`, `suspicious` or `unsure` with a short reason.

## Setup

- **Models:** three security-specialized (Foundation-Sec-1.1-8B-Instruct, MiST-8B, EDR-AI-3B) and three general
  (Qwen3.5-4B, 2B, 0.8B). No training.
- **Quantization:** all models except EDR-AI were converted from the official weights with the same llama.cpp
  version, without an importance matrix. EDR-AI is the author's own Q8 file. Details: `models/manifest.json`.
- **Prompts:** same criteria and output format for all, arranged the way each model's authors do it
  (`eval/prompts/`). EDR-AI uses its author's system prompt and input format.
- **Inference:** temperature 0, thinking off, one retry if the answer is not valid JSON.
- **Hardware:** Apple M5 Pro, 48 GB, llama.cpp `24cb04996` on the GPU.

**Metrics.** *False positives:* normal changes called suspicious. *Detected:* attack changes called suspicious
(`unsure` does not count). *Disguised:* detection on copies of attacks whose telltale names were replaced.
*Time:* median seconds per case.

## Public dataset (`dataset`)

342 normal, 32 attacks, 23 disguised copies.

| Model | Quant. | False positives | Detected | Disguised | Invalid JSON | Time (s) |
|---|---|---:|---:|---:|---:|---:|
| Qwen3.5-4B | Q8 | 25.7% | 75.0% | 47.8% | 0.0% | 1.6 |
| Qwen3.5-4B | Q4 | 25.4% | 78.1% | 47.8% | 0.0% | 1.3 |
| Qwen3.5-2B | Q8 | 13.2% | 50.0% | 26.1% | 0.2% | 1.1 |
| Qwen3.5-2B | Q4 | 42.1% | 78.1% | 47.8% | 0.0% | 1.0 |
| Qwen3.5-0.8B | Q8 | 40.4% | 62.5% | 34.8% | 0.2% | 0.6 |
| Qwen3.5-0.8B | Q4 | 45.6% | 68.8% | 73.9% | 1.0% | 0.4 |
| MiST-8B (security) | Q8 | 15.5% | 78.1% | 65.2% | 0.0% | 3.7 |
| MiST-8B (security) | Q4 | 23.7% | 81.2% | 65.2% | 0.0% | 2.7 |
| Foundation-Sec-1.1-8B (security) | Q8 | 0.3% | 21.9% | 13.0% | 0.0% | 3.1 |
| Foundation-Sec-1.1-8B (security) | Q4 | 1.2% | 25.0% | 13.0% | 0.0% | 2.4 |
| EDR-AI-3B (security) | Q8 | 48.8% | 90.6% | 69.6% | 0.2% | 2.6 |

## CyLab cases (`testset_cylab`)

400 normal, 115 attacks, 67 disguised copies, built from the
[CyLab APT persistence dataset](https://gitlab.cylab.be/cylab/datasets/apt-persistence). The cases and the
model answers are not shared, only the metrics. *With command line* is the false-positive rate on the 203 normal
cases that include a command line, because in this source attacks have one far more often than normal changes.

| Model | Quant. | False positives | With command line | Detected | Disguised | Invalid JSON | Time (s) |
|---|---|---:|---:|---:|---:|---:|---:|
| Qwen3.5-4B | Q8 | 19.8% | 28.1% | 86.1% | 55.2% | 0.0% | 1.5 |
| Qwen3.5-4B | Q4 | 17.8% | 25.6% | 85.2% | 55.2% | 0.0% | 1.3 |
| Qwen3.5-2B | Q8 | 11.8% | 15.8% | 66.1% | 41.8% | 0.0% | 1.1 |
| Qwen3.5-2B | Q4 | 33.8% | 41.4% | 69.6% | 56.7% | 0.2% | 1.0 |
| Qwen3.5-0.8B | Q8 | 35.2% | 36.4% | 48.7% | 62.7% | 0.0% | 0.6 |
| Qwen3.5-0.8B | Q4 | 44.2% | 57.1% | 80.9% | 79.1% | 0.7% | 0.4 |
| MiST-8B (security) | Q8 | 18.8% | 24.1% | 68.7% | 62.7% | 0.2% | 3.7 |
| MiST-8B (security) | Q4 | 23.0% | 27.1% | 61.7% | 61.2% | 0.8% | 2.7 |
| Foundation-Sec-1.1-8B (security) | Q8 | 0.5% | 0.0% | 12.2% | 32.8% | 0.0% | 3.1 |
| Foundation-Sec-1.1-8B (security) | Q4 | 2.0% | 2.5% | 15.7% | 32.8% | 0.0% | 2.4 |
| EDR-AI-3B (security) | Q8 | 44.8% | 41.9% | 93.9% | 91.0% | 0.0% | 2.7 |

## Findings

**Security-specialized models were not always better.** MiST-8B separated normal from attack changes best on the
public dataset and Qwen3.5-4B did on the CyLab cases, so neither is clearly ahead. The other two security models
lean to one side: Foundation-Sec answers `normal` to most cases, often because a legitimate Windows tool such as
`schtasks.exe` made the change, and EDR-AI answers `suspicious` to almost half of the normal ones.

**The effect of Q4 depends on the model.** Qwen3.5-4B kept its accuracy with about 2 GB less memory. Qwen3.5-2B went
from about 12% to 38% false positives (both datasets together). MiST-8B got slightly worse.

**Typical mistakes.** False positives are often real installers (TeamViewer, CCleaner, .NET) that run from a temporary
folder. The smallest model also makes up facts, such as calling a known antivirus a malware tool. EDR-AI gave the
same generic sentence as its reason in 60% of its answers.

## Limitations

- The public dataset has only 32 attacks, so one case is about 3 percentage points.
- Many attacks have telltale names such as `evilTask` (24 of 32 in the public dataset). Read *Detected* together with
  *Disguised*. Only attacks with such names have a disguised copy, so the two columns cover different cases.
- 39 of the 147 attacks are simulations that start a harmless program such as Calculator or Notepad.
- Each model was tested with one prompt. Another prompt could change the numbers.
- Speed and memory are from a Mac GPU and will differ on a Windows PC.

A 20-case trial run made before this evaluation is in [`test_20/`](test_20/README.md).
