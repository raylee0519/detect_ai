## Dataset

### Overview

We built an evaluation dataset from public Windows Sysmon logs to test whether lightweight language
models can tell normal from suspicious changes to Windows autostart entries.

The dataset contains **412 cases built from 1,785 observed Sysmon events** (1,846 including the events
in name-variation copies). Each case is one change to one autostart entry: either its initial
registration or a later modification.

### Coverage

| Mechanism | MITRE ATT&CK |
|---|---|
| Registry Run / RunOnce keys | T1547.001 |
| Windows services | T1543.003 |
| Scheduled tasks | T1053.005 |

### Data Sources

- [EVTX-Baseline](https://github.com/NextronSystems/evtx-baseline) v0.8.5 (`win10-client`, `win11-client`,
  `win11-client-2023`): benign activity on lab machines with about 40 applications installed
- [Splunk Attack Data](https://github.com/splunk/attack_data): T1547.001, T1543.003 and T1053.005 folders
- [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets): `atomic/windows/persistence`
  (Empire run-key and scheduled-task datasets)
- [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES): hidden Run value sample

### Data Processing

1. Extract events on the three autostart mechanisms (Sysmon event IDs 11, 12, 13, 14).
2. Split each entry's events into change bursts of at most five seconds.
3. Keep the burst that registers the entry, plus later bursts that change it meaningfully. Drop routine
   rewrites by Windows service managers and identical repeated writes. The tool applies the same rules
   before calling a model.
4. Attach process context: the process that made the change, and the most recent command line naming
   the entry within five minutes before the change (never after).
5. Normalize model inputs: relative timestamps; host, user and SID names replaced; privilege
   information (service accounts, integrity level) kept.
6. Merge benign cases where the same application appears on several machines (492 to 342).
7. Review every case from attack logs by hand and label it suspicious, benign (background activity)
   or ambiguous.
8. Create name-variation copies of suspicious cases whose names reveal the answer.

Model inputs and ground-truth labels are stored in separate files to prevent label leakage.

### Dataset Distribution

| Category | Run Keys | Services | Scheduled Tasks | Total |
|---|---:|---:|---:|---:|
| Benign | 51 | 247 | 44 | 342 |
| Suspicious | 6 | 8 | 18 | 32 |
| Name-variation samples | 3 | 7 | 13 | 23 |
| Ambiguous | 0 | 0 | 15 | 15 |
| **Total** | **60** | **262** | **90** | **412** |

### Evaluation Protocol

- **Main Benchmark (374 cases):** benign and original suspicious cases.
- **Robustness Benchmark (23 cases):** name-variation copies, to measure reliance on program and task names.
- **Uncertainty Benchmark (15 cases):** cases whose input does not settle the label, to measure whether
  models report insufficient evidence instead of guessing.
- **Context ablation:** the main benchmark is also run without `related_process`, because its
  availability differs between classes (see Limitations).

### Additional Data (CyLab APT Persistence)

We also built cases from the [CyLab APT persistence dataset](https://gitlab.cylab.be/cylab/datasets/apt-persistence),
using the same processing steps. Only the processing code is shared here; the dataset and the cases
built from it are not redistributed. To build them, clone that repository and run our script:

```bash
git clone https://gitlab.cylab.be/cylab/datasets/apt-persistence.git
./dataset/scripts/make_cylab.sh apt-persistence testset_cylab
```
