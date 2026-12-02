<div align="center">

# Splunk SIEM — Windows Security Monitoring & Threat Detection

**SOC Home Lab · Detection Engineering · Security Analytics**

![Splunk: Enterprise](https://img.shields.io/static/v1?label=Splunk&message=Enterprise&color=2563EB&style=flat-square) ![Security: Windows Event Logs](https://img.shields.io/static/v1?label=Security&message=Windows%20Event%20Logs&color=0078D4&style=flat-square) ![Detection: SPL](https://img.shields.io/static/v1?label=Detection&message=SPL&color=0F766E&style=flat-square) ![SOC: Home Lab](https://img.shields.io/static/v1?label=SOC&message=Home%20Lab&color=334155&style=flat-square)

[Key results](#key-results) · [Dashboard](#1-dashboard-development-and-analysis) · [Detection](#2-detection-engineering--potential-brute-force) · [Log ingestion](#3-windows-log-ingestion-and-event-investigation) · [Validation](#6-skills-demonstrated-and-validation)

</div>

---

**SOC home lab | Splunk Enterprise · Windows Security Event Logs · SPL · Dashboard Studio**

Built a working security monitoring dashboard using real Windows authentication logs from my own workstation. The project covers log ingestion, event investigation, detection rule development, scheduled alert configuration and visualization of suspicious authentication activity.

![Final SOC Security Monitoring dashboard — actual lab output](screenshots/01-soc-dashboard.png)

*Final dashboard captured on November 27, 2026. The hostname is redacted; the chart, event table and numerical results are unchanged. The three KPI panels, from top to bottom, represent successful logons, failed logons and potential brute-force detection buckets.*

## Key results

| Successful logon events | Failed logon events | Flagged 5-minute buckets | Peak failed logons in one bucket |
|:---:|:---:|:---:|:---:|
| **335** | **40** | **1** | **6** |

The dashboard identified a burst of six failed logons between **04:40 and 04:45 (UTC+03:00)**, exceeding the lab threshold of five. The detection was reproduced through a separate historical SPL search. This is a potential authentication threat, not a confirmed attack.

## 1. Dashboard development and analysis

I created five visualizations in Dashboard Studio, all using the global time-range selector (Last 24 hours in the screenshot).

| Panel | Visualization | Purpose |
|---|---|---|
| Successful Logins | Single Value | Count Windows Event ID 4624 |
| Failed Logins | Single Value | Count Windows Event ID 4625 |
| Potential Brute Force | Single Value | Count host/time buckets meeting the detection threshold |
| Failed Login Activity | Line Chart | Display failed authentication activity in five-minute intervals |
| Suspicious Events | Table | Display timestamp, host, failure count, severity and detection label |

### Failed login activity — actual time-series chart

![Actual failed login time-series chart from the final dashboard](screenshots/02-failed-login-activity.png)

*Detail cropped from my final dashboard, not a reconstructed or sample graph.*

```spl
index=* source="WinEventLog:Security" EventCode=4625
| timechart span=5m count AS failed_logins
```

The chart shows several short bursts of failed authentication activity. The largest observed peak contains six failures at 04:40. Visualizing the events by time makes it easier to identify unusual concentrations and prioritize them for investigation.

The SPL queries explicitly documented in this README are collected in [spl-queries.txt](queries/spl-queries.txt).

## 2. Detection engineering — potential brute force

The detection logic groups failed Windows logons by host and fixed five-minute time bucket. A bucket is flagged when it contains at least five failures.

```spl
index=* source="WinEventLog:Security" EventCode=4625
| bin _time span=5m
| stats count AS failed_attempts by _time host
| where failed_attempts >= 5
| eval alert="Potential Brute Force"
| table _time host failed_attempts alert
```

![Actual SPL query and matching detection result](screenshots/03-detection-result.png)

| SPL command | Purpose |
|---|---|
| `bin` | Group timestamps into fixed five-minute intervals |
| `stats count` | Count failed logons by host and interval |
| `where` | Apply the detection threshold |
| `eval` | Label the potential threat |
| `table` | Display fields needed for initial triage |

**Observed result:** one matching bucket, six failed events. The historical query screenshot contains 37 matching raw events before aggregation; the later dashboard snapshot contains 40 as new logs arrived. The flagged bucket remained the same.

The rule is related to the MITRE ATT&CK T1110 (Brute Force) concept, but a threshold match alone does not establish that technique occurred. Five failures and Medium severity are educational settings, not validated production thresholds.

## 3. Windows log ingestion and event investigation

### Lab architecture

```mermaid
flowchart LR
    W[Windows Security Events] --> I[Splunk Local Event Collection]
    I --> S[Splunk Search and Reporting]
    S --> T[Event Triage]
    S --> D[Dashboard Studio]
    S --> R[Detection Rule]
    R --> A[Scheduled Alert]
    R --> D
```

I configured **Settings → Data Inputs → Local event log collection → Security** in Splunk Enterprise and kept the default index. The following search verified that Windows security events were available:

```spl
index=* source="WinEventLog:Security"
| head 10
```

| Event ID | Observed activity |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4672 | Special privileges assigned to a new logon |
| 4798 | Local group membership enumeration |

### Investigation of an individual Event ID 4625

![Real Windows 4625 event with account identifiers redacted](screenshots/04-event-4625-analysis.png)

| Evidence | Finding |
|---|---|
| Timestamp | November 27, 2026, 18:21:30 |
| Logon type | 2 — Interactive |
| Calling process | `chrome.exe` |
| Status / substatus | `0xC000006E` — Account restriction |
| Source network address | Not recorded (`-`) |

The event indicates a failed interactive authentication request involving Chrome. The status code provides more specific context than the generic failure message. The exact cause was not established. **This event is separate from the 04:40 burst** and does not establish the cause or source of that detection.

See [incident-report.md](reports/incident-report.md) for the triage case, evidence, limitations and recommended follow-up checks.

## 4. Scheduled security alert

I saved the detection as a scheduled Splunk alert named **Potential Brute Force Detection**. To avoid repeatedly scanning historical events, the intended SPL search uses a five-minute window with a five-minute ingestion delay.

```spl
index=* source="WinEventLog:Security" EventCode=4625 earliest=-10m@m latest=-5m@m
| bin _time span=5m
| stats count AS failed_attempts by _time host
| where failed_attempts >= 5
| eval alert="Potential Brute Force"
| table _time host failed_attempts alert
```

| Configuration | Value |
|---|---|
| Alert type | Scheduled / Cron |
| Intended cron schedule | `*/5 * * * *` |
| Intended time window | `-10m@m` to `-5m@m` |
| Trigger condition | Number of results > 0 |
| Trigger mode | Once per search |
| Action | Add to Triggered Alerts |

![Actual enabled scheduled alert configuration](screenshots/05-scheduled-alert.png)

The screenshot confirms that the alert was enabled, scheduled and configured to record triggered results. The precise saved cron and search time bounds are not visible on this details screen. The historical detection was tested successfully, but **automatic scheduled firing was not tested**.

## 5. Additional log analysis

Before collecting Windows security events, I verified Splunk's search pipeline using internal HTTP access logs. I grouped 502 records by HTTP status (including 473 successful 200 responses, 16 responses with 404 and 4 with 503). A later search returned 21 error events; the visible records showed loopback traffic to local Splunk services. These errors alone did not establish malicious activity.

```spl
index=_internal sourcetype=splunkd_ui_access
| stats count by status
| sort - count
```

## 6. Skills demonstrated and validation

- Windows Security log collection and SIEM search workflows
- SPL filtering, aggregation, time-series analysis and dashboard creation
- Windows authentication event triage and interpretation
- Host-based threshold detection and scheduled alert configuration
- Evidence-based SOC reporting and distinction between suspicious behavior and confirmed compromise

| Validation | Outcome |
|---|---|
| Real Windows log ingestion | Verified |
| Event 4625 filtering and investigation | Verified |
| Historical threshold detection | Verified and reproduced |
| Five dashboard panels and actual line chart | Verified |
| Scheduled alert configuration | Enabled; firing not tested |
| Confirmed attack or compromise | Not established |

**Limitations and next steps:** This is a single-workstation home lab. The detection groups failures by host, not account or source IP; unrelated failures can therefore create a false positive. Fixed time buckets can split a burst across boundaries. Future improvements include account-level correlation, 4624/4625 correlation, baselining, a controlled scheduled-alert test, a dedicated index and export of the actual Dashboard Studio source. Those improvements were not implemented in this lab.

## Repository files

```text
README.md
screenshots/  # five original evidence images
reports/      # SOC triage report
queries/      # documented SPL searches
```

- [SPL queries](queries/spl-queries.txt) — searches extracted from the documented lab; not a complete dashboard source export
- [SOC incident triage report](reports/incident-report.md) — investigation findings and next steps
- `screenshots/01-soc-dashboard.png` through `screenshots/05-scheduled-alert.png` — selected evidence (four original lab screenshots and one chart detail)

**Author:** Melih Mert Kaya — Mechatronics Engineering graduate developing practical network and cybersecurity skills.

---

<div align="center">

**Melih Mert Kaya** · Network & Cybersecurity Portfolio

[Enterprise Networking](https://github.com/melihmertkaya/enterprise-network-security-lab) · [Packet Analysis](https://github.com/melihmertkaya/Wireshark-Network-Security-Analysis) · [SOC Monitoring](https://github.com/melihmertkaya/Splunk-SIEM-SOC-Monitoring)

</div>
