# Detection-as-Code: Elastic SIEM, Sigma i Atomic Red Team

![SIEM](https://img.shields.io/badge/SIEM-Elastic%208.17-005571?style=for-the-badge&logo=elastic)
![Rules](https://img.shields.io/badge/Rules-Sigma-blue?style=for-the-badge)
![Validation](https://img.shields.io/badge/Validation-Atomic%20Red%20Team-red?style=for-the-badge)
![Telemetry](https://img.shields.io/badge/Telemetry-Sysmon%20%7C%20Winlogbeat-informational?style=for-the-badge)
![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-T1003.001%20%7C%20T1053.005%20%7C%20T1059.001%20%7C%20T1547.001%20%7C%20T1562.001-critical?style=for-the-badge)

Home SOC Lab pokazujący pełny cykl inżynierii detekcji: od telemetrii Sysmon, przez reguły Sigma wdrażane przez API, po walidację ofensywną i pomiar czasu detekcji (MTTD).

---

## Spis treści
1. [Cel projektu](#1-cel-projektu)
2. [Najważniejsze wyniki](#2-najważniejsze-wyniki)
3. [Architektura laboratorium](#3-architektura-laboratorium)
4. [Struktura repozytorium](#4-struktura-repozytorium)
5. [Konfiguracja telemetrii (Windows 10)](#5-konfiguracja-telemetrii-windows-10)
6. [Potok Detection-as-Code (Sigma → Elastic Security)](#6-potok-detection-as-code-sigma--elastic-security)
7. [Walidacja skuteczności (MITRE ATT&CK i Atomic Red Team)](#7-walidacja-skuteczności-mitre-attck-i-atomic-red-team)
8. [Strojenie fałszywych alarmów](#8-strojenie-fałszywych-alarmów)
9. [Wyniki: MTTD oraz zużycie zasobów](#9-wyniki-mttd-oraz-zużycie-zasobów)
10. [Napotkane problemy i troubleshooting](#10-napotkane-problemy-i-troubleshooting)
11. [Ograniczenia i dalszy rozwój](#11-ograniczenia-i-dalszy-rozwój)
12. [Szybki start](#12-szybki-start)
13. [Wnioski inżynierskie](#13-wnioski-inżynierskie)

---

## 1. Cel projektu

Celem projektu było zaprojektowanie, wdrożenie i przetestowanie potoku **Detection-as-Code** w warunkach laboratoryjnych. Projekt odzwierciedla pracę analityka SOC Tier 1 oraz Detection Engineera:

1. Zbudowanie architektury zbierania telemetrii z endpointu Windows 10 (**Sysmon** + **Winlogbeat 8.17**) do **Elastic Stack 8.17**.
2. Konwersję otwartych reguł **SigmaHQ** do zapytań Lucene i ich automatyczne wdrażanie przez API Kibany.
3. Walidację każdej reguły kontrolowanymi testami z frameworku **Atomic Red Team**.
4. Pomiar czasu detekcji (**MTTD**) oraz narzutu zasobów agentów telemetrycznych.
5. Strojenie fałszywych alarmów przez wyjątki reguł (*Rule Exceptions*).

---

## 2. Najważniejsze wyniki

| Metryka | Wynik |
| :--- | :---: |
| Wdrożone reguły Sigma | **5** |
| Skuteczność wykrywania (True Positive Rate) w testach Atomic Red Team | **100%** |
| Przeanalizowane alerty | **180** |
| Średni czas detekcji (MTTD), cały potok | **38,91 s** |
| Łączne zużycie RAM przez agenty (Sysmon + Winlogbeat) | **13,78 MB** |
| Łączny czas CPU agentów | **223,15 s** |

---

## 3. Architektura laboratorium

Środowisko składa się z dwóch maszyn wirtualnych w wydzielonej sieci laboratoryjnej:

| Komponent | System / Technologia | Rola w środowisku |
| :--- | :--- | :--- |
| **Stacja końcowa** (`WIN10-CLIENT`) | Windows 10, **Sysmon64**, **Winlogbeat 8.17** | Generuje telemetrię (Event ID 1, 10, 13) i wysyła ją do SIEM w schemacie ECS. |
| **Serwer SIEM** (`elastic-siem`) | Ubuntu Linux, **Elastic Stack 8.17** | Elasticsearch, Kibana z silnikiem Elastic Security, środowisko `sigma-env` z `sigma-cli`. |

![Architektura potoku telemetrii](Elastic_img/pipeline.png)

---

## 4. Struktura repozytorium

```text
.
├── README.md
└── Elastic_img/
    ├── deploy_rule.sh             # Konwersja Sigma -> Lucene i wdrożenie reguły przez API
    ├── validate_and_measure.ps1   # Walidacja Atomic Red Team oraz pomiar RAM/CPU
    ├── calc_mttd.py               # Ekstrakcja i obliczenie metryk MTTD z Elasticsearch
    ├── generate_thesis_charts.py  # Generowanie wykresów (300 DPI)
    ├── wykres_mttd.png            # Wykres średnich czasów detekcji
    ├── wykres_zasoby.png          # Wykres narzutu RAM i czasu CPU
    └── *.png                      # Zrzuty ekranu z przebiegu eksperymentu
```

---

## 5. Konfiguracja telemetrii (Windows 10)

Agent **Winlogbeat 8.17** czyta kanał `Microsoft-Windows-Sysmon/Operational` i przesyła zdarzenia do Elasticsearch, mapując pola XML Sysmona na schemat **ECS**.

| Weryfikacja usługi Sysmon | Konfiguracja `winlogbeat.yml` |
| :---: | :---: |
| ![Sysmon](Elastic_img/sysmon.png) | ![Winlogbeat YML](Elastic_img/yml.png) |

Potwierdzenie działania obu usług na stacji `WIN10-CLIENT`:

![Aktywne procesy](Elastic_img/process_running.png)

---

## 6. Potok Detection-as-Code (Sigma → Elastic Security)

Reguły z repozytorium **SigmaHQ** są konwertowane do Lucene za pomocą `sigma-cli` (profil `ecs_windows`), a następnie wdrażane programistycznie przez endpoint `POST /api/detection_engine/rules` w Kibanie.

### Problem kompatybilności pola `.caseless`
Domyślny backend `pySigma-backend-elasticsearch` dopisuje sufiks `.caseless` (np. `process.command_line.caseless`). Ten sufiks nie występuje w mapowaniu indeksów `winlogbeat-*` w wersji 8.17. Skrypt `deploy_rule.sh` usuwa go filtrem `sed 's/\.caseless//g'` i buduje ładunek JSON przez `jq --arg`, dzięki czemu znaki specjalne w regułach nie psują zapytania.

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

## 7. Walidacja skuteczności (MITRE ATT&CK i Atomic Red Team)

Wszystkie pięć reguł zweryfikowano testami z **Red Canary Atomic Red Team** (`validate_and_measure.ps1`). Każda reguła wykryła symulowaną technikę.

| Nr | Reguła w Elastic Security | Taktyka | Technika | Źródło Sysmon | Status |
| :---: | :--- | :--- | :---: | :---: | :---: |
| 1 | `[Sigma] Registry Run Keys Startup Folder Persistence` | Persistence | `T1547.001` | Event ID 13 | Wykryto (100%) |
| 2 | `[Sigma] Suspicious Encoded PowerShell Command Line` | Execution | `T1059.001` | Event ID 1 | Wykryto (100%) |
| 3 | `[Sigma] Windows Defender Registry Tampering` | Defense Evasion | `T1562.001` | Event ID 1 | Wykryto (100%) |
| 4 | `[Sigma] Scheduled Task Creation via Schtasks` | Persistence | `T1053.005` | Event ID 1 | Wykryto (100%) |
| 5 | `[Sigma] LSASS Memory Access Credential Dumping` | Credential Access | `T1003.001` | Event ID 1 / 10 | Wykryto (100%) |

### Przebieg symulacji i analiza alertów

| Symulacja `T1547.001` (Registry Run Keys) | Symulacja `T1053.005` (Scheduled Task) |
| :---: | :---: |
| ![T1547.001](Elastic_img/T1547.001.png) | ![T1053.005](Elastic_img/T1053.005.png) |

| Alerty w Elastic Security | Drzewo procesów (*Event Analyzer*) |
| :---: | :---: |
| ![Alerts](Elastic_img/alerts.png) | ![Event Analyzer](Elastic_img/alert_analyze.png) |

---

## 8. Strojenie fałszywych alarmów

Legalne narzędzia administracyjne (*LOLBins*) generują szum. Aby go sprawdzić, zasymulowano rutynowe zadanie kopii zapasowej:

```powershell
schtasks /create /tn "Admin_Daily_Backup" /tr "powershell.exe -File C:\AdminScripts\backup.ps1" /sc daily /st 02:00 /f
```

Reguła `[Sigma] Scheduled Task Creation via Schtasks` zgłosiła ten fałszywy alarm. Dodano wyjątek (**Rule Exception**):

```text
process.command_line matches wildcard *Admin_Daily_Backup*
```

Ponowny test potwierdził, że fałszywy alert zniknął, a detekcja symulacji `T1053.005` działa dalej.

![Konfiguracja wyjątku reguły](Elastic_img/exception.png)

---

## 9. Wyniki: MTTD oraz zużycie zasobów

### Średni czas detekcji (MTTD — Mean Time to Detect)

Pomiar wykonano skryptem `calc_mttd.py` dla **N = 180** alertów z indeksu `.alerts-security.alerts-default`. Czas zdarzenia w Windows (`kibana.alert.original_time`) porównano z czasem wygenerowania alertu (`@timestamp`).

| Reguła detekcyjna (Sigma) | Technika | Alerty | Min [s] | Śr. [s] | Max [s] |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `[Sigma] Registry Run Keys Startup Folder Persistence` | `T1547.001` | 8 | 7,37 | **23,21** | 46,15 |
| `[Sigma] Suspicious Encoded PowerShell Command Line` | `T1059.001` | 164 | 15,45 | **39,14** | 75,59 |
| `[Sigma] Windows Defender Registry Tampering` | `T1562.001` | 1 | 15,80 | **15,80** | 15,80 |
| `[Sigma] Scheduled Task Creation via Schtasks` | `T1053.005` | 5 | 28,55 | **61,94** | 75,21 |
| `[Sigma] LSASS Memory Access Credential Dumping` | `T1003.001` | 2 | 36,10 | **36,39** | 36,67 |
| **Cały potok (łącznie)** | **5 taktyk** | **180** | **7,37** | **38,91** | **75,59** |

![Wykres MTTD](Elastic_img/wykres_mttd.png)

### Narzut zasobów na stacji końcowej (`WIN10-CLIENT`)

| Proces | PID | RAM (Working Set) [MB] | Skumulowany czas CPU [s] |
| :--- | :---: | :---: | :---: |
| `Sysmon64.exe` | 2464 | **2,48** | 60,23 |
| `winlogbeat.exe` | 3560 | **11,30** | 162,92 |
| **Łącznie agenci** | — | **13,78** | **223,15** |

![Wykres zużycia zasobów](Elastic_img/wykres_zasoby.png)

---

## 10. Napotkane problemy i troubleshooting

Podczas wdrażania pojawiły się problemy, które najlepiej pokazują różnicę między błędem detekcji a skutecznym blokowaniem na endpointcie.

1. **Sufiks `.caseless` w zapytaniach Sigma**
   * *Objaw:* Reguły konwertowane przez `pySigma-backend-elasticsearch` nie zwracały wyników.
   * *Rozwiązanie:* Usunięcie sufiksu w `deploy_rule.sh` oraz dopasowanie wielkości liter w polach typu `keyword` do schematu Winlogbeat 8.17.

2. **Ciche blokowanie procesów przez LOLBins vs EDR/Defender**
   * *Objaw:* Wariant zrzutu LSASS z `comsvcs.dll` nie wygenerował żadnego alertu, mimo poprawnej składni reguły.
   * *Analiza:* Windows Defender i EDR zabiły proces tak szybko, że Sysmon nie zdążył zapisać zdarzenia `ProcessAccess` (Event ID 10). To była skuteczna prewencja endpointa, a nie błąd SIEM. Warto to odróżniać przy ocenie pokrycia detekcji.

3. **Błąd `invalid token` w regułach XML (Wazuh/Elastic custom rules)**
   * *Rozwiązanie:* Znaki specjalne HTML (np. `<script`) zastąpiono wzorcami Regex, aby parser nie odrzucał reguł.

4. **Szum z automatyzacji Atomic Red Team**
   * *Objaw:* `Invoke-AtomicRedTeam` używa `-EncodedCommand`, co wygenerowało 164 alerty dla `T1059.001`.
   * *Rozwiązanie:* Wyjątki reguł dla zaufanych narzędzi oraz osobne oznaczanie przebiegów testowych.

---

## 11. Ograniczenia i dalszy rozwój

**Ograniczenia:**
* Laboratorium składa się z jednego endpointa i jednego serwera SIEM, więc wyniki MTTD nie uwzględniają obciążenia produkcyjnego.
* Testy opierają się na Atomic Red Team, czyli znanych i prostych wzorcach. Nie zastępują ocen na prawdziwych kampaniach APT.
* Pomiar MTTD zależy od interwału harmonogramu reguł (60 s).
* Reguły Sigma nie były testowane pod kątem obejść (np. zmiany nazw narzędzi lub obfuskacji).

**Plan rozwoju:**
* [ ] Dodanie testów regresji reguł w CI (GitHub Actions) z użyciem `sigma-cli` i testów Atomic Red Team.
* [ ] Rozszerzenie pokrycia o Event ID 3 (połączenia sieciowe) i Event ID 11 (zapis plików).
* [ ] Zmniejszenie MTTD przez skrócenie interwału reguł lub przejście na reguły strumieniowe.
* [ ] Mapowanie pokrycia do MITRE ATT&CK Navigator.

---

## 12. Szybki start

### Wymagania
* Elastic Stack 8.17 (Elasticsearch + Kibana z włączonym Elastic Security)
* Python 3 z `sigma-cli` i `pySigma-backend-elasticsearch`
* `jq`, `curl`
* Windows 10 z Sysmon64 i Winlogbeat 8.17
* Atomic Red Team (uruchamiany w PowerShell z uprawnieniami administratora)

### Kroki

```bash
# 1. Sklonuj repozytorium i przejdź do katalogu
git clone https://github.com/Mashu243/SOC-Lab-Elastic-Sigma-Detection.git
cd SOC-Lab-Elastic-Sigma-Detection

# 2. Wdróż regułę Sigma do Kibany
export ELASTIC_PASS="YOUR_ELASTIC_PASSWORD"
./Elastic_img/deploy_rule.sh <ścieżka_do_reguły.yml> "<nazwa>" "<opis>" "<severity>" <risk_score>
```

Na stacji `WIN10-CLIENT` uruchom walidację (w PowerShell jako administrator):

```powershell
.\Elastic_img\validate_and_measure.ps1
```

Metryki MTTD policz z poziomu SIEM:

```bash
python3 Elastic_img/calc_mttd.py
```

> Skrypty zawierają konfigurację połączenia z Elasticsearch i Kibaną. Dostosuj adresy i hasła do swojego środowiska i nigdy nie commituj prawdziwych haseł do repozytorium.

---

## 13. Wnioski inżynierskie

1. **Normalizacja pól przy konwersji Sigma:** Reguły SigmaHQ wymagają usunięcia sufiksu `.caseless` i dopasowania do schematu indeksów Winlogbeat 8.17.
2. **Defense-in-Depth:** Mechanizmy jądra Windows (`RunAsPPL`, *Tamper Protection*) mogą blokować zdarzenia niskiego poziomu (Event ID 10). Dlatego reguły powinny korelować także argumenty procesów (Event ID 1 dla `rundll32.exe` + `comsvcs.dll` + `MiniDump`).
3. **Zarządzanie szumem automatyzacji:** Zakodowane polecenia z frameworków testowych wymagają wyjątków dla zaufanych narzędzi administracyjnych.
4. **Wysoka efektywność zasobowa:** Agenty zużywają łącznie 13,78 MB RAM, a średni czas detekcji wynosi 38,91 s przy 60-sekundowym interwale reguł.
