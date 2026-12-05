# Detection-as-Code: Elastic SIEM, Sigma and Atomic Red Team

![SIEM](https://img.shields.io/badge/SIEM-Elastic%208.17-005571?style=for-the-badge&logo=elastic)
![Rules](https://img.shields.io/badge/Rules-Sigma-blue?style=for-the-badge)
![Validation](https://img.shields.io/badge/Validation-Atomic%20Red%20Team-red?style=for-the-badge)
![Telemetry](https://img.shields.io/badge/Telemetry-Sysmon%20%7C%20Winlogbeat-informational?style=for-the-badge)
![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-T1003.001%20%7C%20T1053.005%20%7C%20T1059.001%20%7C%20T1547.001%20%7C%20T1562.001-critical?style=for-the-badge)

Home SOC Lab demonstrating the full detection engineering cycle: from Sysmon telemetry, through Sigma rules deployed via API, to offensive validation and time-to-detect (MTTD) measurement.

---

## Table of Contents
1. [Project Goals](#1-project-goals)
2. [Key Results](#2-key-results)
3. [Lab Architecture](#3-lab-architecture)
4. [Repository Structure](#4-repository-structure)
5. [Telemetry Configuration (Windows 10)](#5-telemetry-configuration-windows-10)
6. [Detection-as-Code Pipeline (Sigma → Elastic Security)](#6-detection-as-code-pipeline-sigma--elastic-security)
7. [Validation Effectiveness (MITRE ATT&CK and Atomic Red Team)](#7-validation-effectiveness-mitre-attck-and-atomic-red-team)
8. [False Positives Tuning](#8-false-positives-tuning)
9. [Results: MTTD and Resource Usage](#9-results-mttd-and-resource-usage)
10. [Issues Encountered and Troubleshooting](#10-issues-encountered-and-troubleshooting)
11. [Limitations and Future Work](#11-limitations-and-future-work)
12. [Quick Start](#12-quick-start)
13. [Engineering Conclusions](#13-engineering-conclusions)

---

## 1. Project Goals

The goal of this project was to design, deploy and test a **Detection-as-Code** pipeline in a laboratory environment. It reflects the work of a SOC Tier 1 analyst and a Detection Engineer:

1. Build a telemetry collection architecture from a Windows 10 endpoint (**Sysmon** + **Winlogbeat 8.17**) to **Elastic Stack 8.17**.
2. Convert open **SigmaHQ** rules into Lucene queries and deploy them automatically through the Kibana API.
3. Validate each rule with controlled tests from the **Atomic Red Team** framework.
4. Measure time to detect (**MTTD**) and the resource overhead of the telemetry agents.
5. Reduce false positives through Rule Exceptions.

---

## 2. Key Results

| Metric | Result |
| :--- | :---: |
| Deployed Sigma rules | **5** |
| Detection effectiveness (True Positive Rate) in Atomic Red Team tests | **100%** |
| Analyzed alerts | **180** |
| Mean time to detect (MTTD), full pipeline | **38.91 s** |
| Total RAM used by agents (Sysmon + Winlogbeat) | **13.78 MB** |
| Total agent CPU time | **223.15 s** |

---

## 3. Lab Architecture

The environment consists of two virtual machines in a dedicated lab network:

| Component | System / Technology | Role in the environment |
| :--- | :--- | :--- |
| **Endpoint** (`WIN10-CLIENT`) | Windows 10, **Sysmon64**, **Winlogbeat 8.17** | Generates telemetry (Event IDs 1, 10, 13) and ships it to the SIEM in ECS schema. |
| **SIEM server** (`elastic-siem`) | Ubuntu Linux, **Elastic Stack 8.17** | Elasticsearch, Kibana with the Elastic Security engine, `sigma-env` environment with `sigma-cli`. |

![Telemetry pipeline architecture](Elastic_img/pipeline.png)

---

## 4. Repository Structure

```text
.
├── README.md
├── README_ENG.md
└── Elastic_img/
    ├── deploy_rule.sh             # Converts Sigma -> Lucene and deploys the rule via API
    ├── validate_and_measure.ps1   # Atomic Red Team validation and RAM/CPU measurement
    ├── calc_mttd.py               # Extracts and calculates MTTD metrics from Elasticsearch
    ├── generate_thesis_charts.py  # Generates charts (300 DPI)
    ├── wykres_mttd.png            # Mean time to detect chart
    ├── wykres_zasoby.png          # RAM overhead and CPU time chart
    └── *.png                      # Screenshots from the experiment
```

---

## 5. Telemetry Configuration (Windows 10)

The **Winlogbeat 8.17** agent reads the `Microsoft-Windows-Sysmon/Operational` channel and sends events to Elasticsearch, mapping Sysmon XML fields to the **ECS** schema.

| Sysmon service verification | `winlogbeat.yml` configuration |
| :---: | :---: |
| ![Sysmon](Elastic_img/sysmon.png) | ![Winlogbeat YML](Elastic_img/yml.png) |

Confirmation that both services are running on `WIN10-CLIENT`:

![Running processes](Elastic_img/process_running.png)

---

## 6. Detection-as-Code Pipeline (Sigma → Elastic Security)

Rules from the **SigmaHQ** repository are converted to Lucene with `sigma-cli` (using the `ecs_windows` profile), then deployed programmatically through the `POST /api/detection_engine/rules` endpoint in Kibana.

### The `.caseless` field compatibility issue
The default `pySigma-backend-elasticsearch` backend appends a `.caseless` suffix to fields (e.g. `process.command_line.caseless`). This suffix does not exist in the default `winlogbeat-*` index mapping in version 8.17. The `deploy_rule.sh` script removes it with the `sed 's/\.caseless//g'` filter and builds the JSON payload with `jq --arg`, so special characters in rules do not break the query.

```bash
export ELASTIC_PASS="YOUR_ELASTIC_PASSWORD"
./Elastic_img/deploy_rule.sh \
  ~/sigma-rules/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml \
  "[Sigma] Suspicious Encoded PowerShell Command Line" \
  "Detects encoded PowerShell commands (MITRE ATT&CK T1059.001)" \
  "high" 73
```

![List of active Sigma rules](Elastic_img/rules.png)

---

## 7. Validation Effectiveness (MITRE ATT&CK and Atomic Red Team)

All five rules were validated with **Red Canary Atomic Red Team** tests (`validate_and_measure.ps1`). Each rule detected its simulated technique.

| No. | Rule in Elastic Security | Tactic | Technique | Sysmon source | Status |
| :---: | :--- | :--- | :---: | :---: | :---: |
| 1 | `[Sigma] Registry Run Keys Startup Folder Persistence` | Persistence | `T1547.001` | Event ID 13 | Detected (100%) |
| 2 | `[Sigma] Suspicious Encoded PowerShell Command Line` | Execution | `T1059.001` | Event ID 1 | Detected (100%) |
| 3 | `[Sigma] Windows Defender Registry Tampering` | Defense Evasion | `T1562.001` | Event ID 1 | Detected (100%) |
| 4 | `[Sigma] Scheduled Task Creation via Schtasks` | Persistence | `T1053.005` | Event ID 1 | Detected (100%) |
| 5 | `[Sigma] LSASS Memory Access Credential Dumping` | Credential Access | `T1003.001` | Event ID 1 / 10 | Detected (100%) |

### Simulation runs and alert analysis

| Simulation `T1547.001` (Registry Run Keys) | Simulation `T1053.005` (Scheduled Task) |
| :---: | :---: |
| ![T1547.001](Elastic_img/T1547.001.png) | ![T1053.005](Elastic_img/T1053.005.png) |

| Alerts in Elastic Security | Process tree (*Event Analyzer*) |
| :---: | :---: |
| ![Alerts](Elastic_img/alerts.png) | ![Event Analyzer](Elastic_img/alert_analyze.png) |

---

## 8. False Positives Tuning

Legitimate administrative tools (*LOLBins*) generate noise. To test this, a routine backup task was simulated:

```powershell
schtasks /create /tn "Admin_Daily_Backup" /tr "powershell.exe -File C:\AdminScripts\backup.ps1" /sc daily /st 02:00 /f
```

The rule `[Sigma] Scheduled Task Creation via Schtasks` raised a false positive for this task. A Rule Exception was added:

```text
process.command_line matches wildcard *Admin_Daily_Backup*
```

A new test confirmed that the false alert no longer fires, while detection of the `T1053.005` simulation still works.

![Rule exception configuration](Elastic_img/exception.png)

---

## 9. Results: MTTD and Resource Usage

### Mean Time to Detect (MTTD)

The measurement was performed with `calc_mttd.py` on **N = 180** alerts from the `.alerts-security.alerts-default` index. The time the event occurred on Windows (`kibana.alert.original_time`) was compared with the time the alert was generated (`@timestamp`).

| Detection rule (Sigma) | Technique | Alerts | Min [s] | Mean [s] | Max [s] |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `[Sigma] Registry Run Keys Startup Folder Persistence` | `T1547.001` | 8 | 7.37 | **23.21** | 46.15 |
| `[Sigma] Suspicious Encoded PowerShell Command Line` | `T1059.001` | 164 | 15.45 | **39.14** | 75.59 |
| `[Sigma] Windows Defender Registry Tampering` | `T1562.001` | 1 | 15.80 | **15.80** | 15.80 |
| `[Sigma] Scheduled Task Creation via Schtasks` | `T1053.005` | 5 | 28.55 | **61.94** | 75.21 |
| `[Sigma] LSASS Memory Access Credential Dumping` | `T1003.001` | 2 | 36.10 | **36.39** | 36.67 |
| **Full pipeline (total)** | **5 tactics** | **180** | **7.37** | **38.91** | **75.59** |

![MTTD chart](Elastic_img/wykres_mttd.png)

### Resource overhead on the endpoint (`WIN10-CLIENT`)

| Process | PID | RAM (Working Set) [MB] | Cumulative CPU time [s] |
| :--- | :---: | :---: | :---: |
| `Sysmon64.exe` | 2464 | **2.48** | 60.23 |
| `winlogbeat.exe` | 3560 | **11.30** | 162.92 |
| **Total agents** | — | **13.78** | **223.15** |

![Resource usage chart](Elastic_img/wykres_zasoby.png)

---

## 10. Issues Encountered and Troubleshooting

During deployment, several problems came up. They best illustrate the difference between a detection gap in the SIEM and effective blocking at the endpoint.

1. **The `.caseless` suffix in Sigma queries**
   * *Symptom:* Rules converted by `pySigma-backend-elasticsearch` returned no results.
   * *Solution:* Remove the suffix in `deploy_rule.sh` and match the case of `keyword` fields to the Winlogbeat 8.17 schema.

2. **Silent process blocking by LOLBins vs EDR/Defender**
   * *Symptom:* The second LSASS dump variant (using `comsvcs.dll`) generated no alert, even though the rule syntax was correct.
   * *Analysis:* Windows Defender and the EDR killed the process so quickly that Sysmon did not get to write the `ProcessAccess` event (Event ID 10). This was effective endpoint prevention, not a SIEM failure. It is important to distinguish the two when assessing detection coverage.

3. **`invalid token` error in XML rules (Wazuh/Elastic custom rules)**
   * *Solution:* Special HTML characters (e.g. `<script`) were replaced with Regex patterns so the parser would not reject the rules.

4. **Noise from Atomic Red Team automation**
   * *Symptom:* `Invoke-AtomicRedTeam` uses `-EncodedCommand`, which produced 164 alerts for `T1059.001`.
   * *Solution:* Rule exceptions for trusted tools and separate tagging of test runs.

---

## 11. Limitations and Future Work

**Limitations:**
* The lab consists of one endpoint and one SIEM server, so MTTD results do not reflect production load.
* Tests rely on Atomic Red Team, which uses known and simple patterns. They do not replace evaluation against real APT campaigns.
* MTTD depends on the rule scheduling interval (60 s).
* The Sigma rules were not tested against evasion (e.g. renamed tools or obfuscation).

**Roadmap:**
* [ ] Add rule regression tests in CI (GitHub Actions) using `sigma-cli` and Atomic Red Team tests.
* [ ] Extend coverage to Event ID 3 (network connections) and Event ID 11 (file creation).
* [ ] Reduce MTTD by shortening the rule interval or moving to streaming rules.
* [ ] Map coverage to the MITRE ATT&CK Navigator.

---

## 12. Quick Start

### Requirements
* Elastic Stack 8.17 (Elasticsearch + Kibana with Elastic Security enabled)
* Python 3 with `sigma-cli` and `pySigma-backend-elasticsearch`
* `jq`, `curl`
* Windows 10 with Sysmon64 and Winlogbeat 8.17
* Atomic Red Team (run in PowerShell with administrator privileges)

### Steps

```bash
# 1. Clone the repository and enter the directory
git clone https://github.com/Mashu243/SOC-Lab-Elastic-Sigma-Detection.git
cd SOC-Lab-Elastic-Sigma-Detection

# 2. Deploy a Sigma rule to Kibana
export ELASTIC_PASS="YOUR_ELASTIC_PASSWORD"
./Elastic_img/deploy_rule.sh <path_to_rule.yml> "<name>" "<description>" "<severity>" <risk_score>
```

On `WIN10-CLIENT`, run validation (in PowerShell as administrator):

```powershell
.\Elastic_img\validate_and_measure.ps1
```

Calculate MTTD metrics from the SIEM:

```bash
python3 Elastic_img/calc_mttd.py
```

> The scripts contain connection settings for Elasticsearch and Kibana. Adjust the addresses and passwords to your environment and never commit real passwords to the repository.

---

## 13. Engineering Conclusions

1. **Field normalization in Sigma conversion:** SigmaHQ rules require removing the `.caseless` suffix and matching the Winlogbeat 8.17 index schema.
2. **Defense-in-Depth:** Windows kernel mechanisms (`RunAsPPL`, *Tamper Protection*) can block low-level events (Event ID 10). For this reason, rules should also correlate process arguments (Event ID 1 for `rundll32.exe` + `comsvcs.dll` + `MiniDump`).
3. **Managing automation noise:** Encoded commands from testing frameworks require exceptions for trusted administrative tools.
4. **High resource efficiency:** The agents use 13.78 MB of RAM combined, and the mean time to detect is 38.91 s with a 60-second rule interval.
