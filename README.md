# Detection-as-Code Pipeline: Elastic SIEM, Sigma & Atomic Red Team

Kompletna implementacja oraz ewaluacja potoku inżynierii detekcji zagrożeń (**Detection-as-Code**) zbudowanego w oparciu o **Sysmon**, **Winlogbeat 8.17**, **Elastic Stack 8.17 (Elasticsearch + Kibana Detection Engine)**, otwarte reguły **Sigma** oraz framework walidacji ofensywnej **Red Canary Atomic Red Team**.

---

## Spis treści
1. [Architektura środowiska](#1-architektura-środowiska)
2. [Struktura repozytorium](#2-struktura-repozytorium)
3. [Konfiguracja telemetrii (Windows 10)](#3-konfiguracja-telemetrii-windows-10)
4. [Potok Detection-as-Code (Sigma $\rightarrow$ Elastic Security)](#4-potok-detection-as-code-sigma--elastic-security)
5. [Walidacja skuteczności (MITRE ATT&CK & Atomic Red Team)](#5-walidacja-skuteczności-mitre-attck--atomic-red-team)
6. [Strojenie fałszywych alarmów (False Positives Tuning)](#6-strojenie-fałszywych-alarmów-false-positives-tuning)
7. [Wyniki eksperymentalne: MTTD oraz zużycie zasobów](#7-wyniki-eksperymentalne-mttd-oraz-zużycie-zasobów)
8. [Kluczowe wnioski inżynierskie](#8-kluczowe-wnioski-inżynierskie)

---

## 1. Architektura środowiska

Środowisko badawcze składa się z dwóch maszyn wirtualnych komunikujących się w wydzielonej sieci laboratoryjnej:

* **Stacja końcowa (`WIN10-CLIENT`):** Microsoft Windows 10 z zainstalowaną usługą **Sysmon64** (rejestrującą m.in. tworzenie procesów `Event ID 1`, dostęp do pamięci procesów `Event ID 10` oraz modyfikacje rejestru `Event ID 13`) oraz agentem **Winlogbeat 8.17** normalizującym zdarzenia do standardu **Elastic Common Schema (ECS)**.
* **Serwer SIEM (`elastic-siem`):** Ubuntu Linux ze stosem **Elastic Stack 8.17** (Elasticsearch + Kibana z silnikiem detekcji *Elastic Security*), środowiskiem Python (`sigma-env`) z narzędziem `sigma-cli` oraz skryptami automatyzującymi.

![Architektura potoku telemetrii](Elastic_img/pipeline.png)

---

## 2. Struktura repozytorium

```text
.
├── README.md
└── Elastic_img/
    ├── deploy_rule.sh               # Automatyczna konwersja Sigma -> Lucene i wdrożenie przez API
    ├── validate_and_measure.ps1     # Skrypt walidacji Atomic Red Team oraz pomiaru RAM/CPU
    ├── calc_mttd.py                 # Ekstrakcja i obliczenie metryk MTTD z Elasticsearch
    ├── generate_thesis_charts.py    # Generowanie wykresów publikacyjnych (300 DPI)
    ├── wykres_mttd.png              # Wykres średnich czasów detekcji MTTD
    ├── wykres_zasoby.png            # Wykres narzutu pamięci RAM oraz czasu CPU
    └── *.png                        # Zrzuty ekranu potwierdzające przebieg eksperymentu
```

---

## 3. Konfiguracja telemetrii (Windows 10)

Agent **Winlogbeat 8.17** odbiera zdarzenia z kanału `Microsoft-Windows-Sysmon/Operational` i przesyła je do potoku ingestującego w Elasticsearch, mapując surowe pola XML Sysmona na schemat **ECS**.

| Weryfikacja usługi Sysmon | Konfiguracja `winlogbeat.yml` |
| :---: | :---: |
| ![Sysmon](Elastic_img/sysmon.png) | ![Winlogbeat YML](Elastic_img/yml.png) |

Potwierdzenie działania obu usług telemetrycznych na stacji `WIN10-CLIENT`:

![Aktywne procesy](Elastic_img/process_running.png)

---

## 4. Potok Detection-as-Code (Sigma $\rightarrow$ Elastic Security)

Reguły ze zbioru **SigmaHQ** są automatycznie konwertowane do zapytań **Lucene** z wykorzystaniem profilu `ecs_windows` za pomocą narzędzia `sigma-cli`, a następnie wdrażane programistycznie przez endpoint `POST /api/detection_engine/rules` w Kibanie.

### Rozwiązanie problemu kompatybilności `.caseless`
Domyślny backend `pySigma-backend-elasticsearch` dopisuje do pól sufiks `.caseless` (np. `process.command_line.caseless`), który nie występuje w domyślnym mapowaniu indeksów `winlogbeat-*` w wersji 8.17. Skrypt `Elastic_img/deploy_rule.sh` rozwiązuje ten problem automatycznie poprzez filtr strumieniowy `sed 's/\.caseless//g'` oraz bezpieczne budowanie ładunku JSON przez `jq --arg`:

```bash
export ELASTIC_PASS="YOUR_ELASTIC_PASSWORD"
./Elastic_img/deploy_rule.sh \
  ~/sigma-rules/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml \
  "[Sigma] Suspicious Encoded PowerShell Command Line" \
  "Wykrywa zakodowane polecenia PowerShell (MITRE ATT&CK T1059.001)" \
  "high" 73
```

![Lista aktywnych reguł Sigma](Elastic_img/rules.png)

---

## 5. Walidacja skuteczności (MITRE ATT&CK & Atomic Red Team)

Wszystkie pięć wdrożonych reguł zweryfikowano za pomocą kontrolowanych testów ofensywnych z frameworku **Red Canary Atomic Red Team** (`Elastic_img/validate_and_measure.ps1`), osiągając **100% skuteczności wykrywania (True Positive Rate)**.

| Nr | Nazwa reguły w Elastic Security | Taktyka MITRE ATT&CK | Technika | Źródło Sysmon | Status |
| :---: | :--- | :--- | :---: | :---: | :---: |
| 1 | `[Sigma] Registry Run Keys Startup Folder Persistence` | Persistence | `T1547.001` | Event ID 13 | Wykryto (100%) |
| 2 | `[Sigma] Suspicious Encoded PowerShell Command Line` | Execution | `T1059.001` | Event ID 1 | Wykryto (100%) |
| 3 | `[Sigma] Windows Defender Registry Tampering` | Defense Evasion | `T1562.001` | Event ID 1 | Wykryto (100%) |
| 4 | `[Sigma] Scheduled Task Creation via Schtasks` | Persistence | `T1053.005` | Event ID 1 | Wykryto (100%) |
| 5 | `[Sigma] LSASS Memory Access Credential Dumping` | Credential Access | `T1003.001` | Event ID 1 / 10 | Wykryto (100%) |

### Przebieg symulacji na hoście końcowym oraz analiza alertów w Kibanie

| Symulacja `T1547.001` (Registry Run Keys) | Symulacja `T1053.005` (Scheduled Task) |
| :---: | :---: |
| ![T1547.001](Elastic_img/T1547.001.png) | ![T1053.005](Elastic_img/T1053.005.png) |

| Widok alertów w Elastic Security | Drzewo procesów (*Event Analyzer*) |
| :---: | :---: |
| ![Alerts](Elastic_img/alerts.png) | ![Event Analyzer](Elastic_img/alert_analyze.png) |

---

## 6. Strojenie fałszywych alarmów (False Positives Tuning)

Aby zredukować szum generowany przez legalne narzędzia administracyjne (*LOLBins*), zasymulowano utworzenie rutynowego zadania kopii zapasowej:

```powershell
schtasks /create /tn "Admin_Daily_Backup" /tr "powershell.exe -File C:\AdminScripts\backup.ps1" /sc daily /st 02:00 /f
```

Po zarejestrowaniu fałszywego alarmu przez regułę `[Sigma] Scheduled Task Creation via Schtasks`, zdefiniowano wyjątek (**Rule Exception**) filtrujący wzorzec `process.command_line matches wildcard *Admin_Daily_Backup*`. Ponowny test potwierdził całkowite wyeliminowanie fałszywego alertu przy zachowaniu detekcji symulacji ataku Atomic Red Team (`T1053.005`).

![Konfiguracja wyjątku reguły](Elastic_img/exception.png)

---

## 7. Wyniki eksperymentalne: MTTD oraz zużycie zasobów

### Średni czas detekcji (MTTD — Mean Time to Detect)

Pomiar wykonano skryptem `Elastic_img/calc_mttd.py` dla wszystkich **$N = 180$** alertów zapisanych w indeksie `.alerts-security.alerts-default`, porównując czas powstania zdarzenia w systemie Windows (`kibana.alert.original_time`) z czasem wygenerowania alertu (`@timestamp`).

| Reguła detekcyjna (Sigma) | Technika | Liczba alertów | Min MTTD [s] | Śr. MTTD [s] | Max MTTD [s] |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `[Sigma] Registry Run Keys Startup Folder Persistence` | `T1547.001` | 8 | 7,37 | **23,21** | 46,15 |
| `[Sigma] Suspicious Encoded PowerShell Command Line` | `T1059.001` | 164 | 15,45 | **39,14** | 75,59 |
| `[Sigma] Windows Defender Registry Tampering` | `T1562.001` | 1 | 15,80 | **15,80** | 15,80 |
| `[Sigma] Scheduled Task Creation via Schtasks` | `T1053.005` | 5 | 28,55 | **61,94** | 75,21 |
| `[Sigma] LSASS Memory Access Credential Dumping` | `T1003.001` | 2 | 36,10 | **36,39** | 36,67 |
| **Cały potok detekcji SIEM (łącznie)** | **5 taktyk** | **180** | **7,37** | **38,91** | **75,59** |

![Wykres MTTD](Elastic_img/wykres_mttd.png)

### Narzut zasobów na stacji końcowej (`WIN10-CLIENT`)

| Nazwa procesu | PID | Alokacja pamięci RAM (Working Set) [MB] | Skumulowany czas procesora (CPU Time) [s] |
| :--- | :---: | :---: | :---: |
| `Sysmon64.exe` | 2464 | **2,48** | 60,23 |
| `winlogbeat.exe` | 3560 | **11,30** | 162,92 |
| **Łącznie agenci** | — | **13,78** | **223,15** |

![Wykres zużycia zasobów](Elastic_img/wykres_zasoby.png)

---

## 8. Kluczowe wnioski inżynierskie

1. **Normalizacja pól podczas translacji Sigma:** Konwersja reguł SigmaHQ do składni Lucene wymaga usunięcia sufiksu `.caseless` oraz dopasowania wielkości liter w polach typu `keyword` względem schematu indeksów Winlogbeat 8.17.
2. **Wielowarstwowość detekcji (*Defense-in-Depth*):** Mechanizmy ochrony jądra Windows (`RunAsPPL`, *Tamper Protection*) mogą uniemożliwiać rejestrację zdarzeń niskopoziomowych (`Sysmon Event ID 10`), dlatego reguły powinny korelować telemetrię również na warstwie argumentów procesów (`Sysmon Event ID 1` dla wywołań `rundll32.exe` + `comsvcs.dll` + `MiniDump`).
3. **Zarządzanie szumem automatyzacji:** Framework `Invoke-AtomicRedTeam` wewnętrznie wykorzystuje zakodowane polecenia PowerShell (`-EncodedCommand`), co wygenerowało 164 alerty dla reguły `T1059.001` i potwierdza konieczność stosowania *Rule Exceptions* dla zaufanych narzędzi administracyjnych.
4. **Wysoka efektywność zasobowa:** Łączne zużycie pamięci RAM przez oba agenty telemetryczne wyniosło **13,78 MB**, zapewniając średni czas detekcji **38,91 s** przy interwale harmonogramu reguł wynoszącym 60 sekund.