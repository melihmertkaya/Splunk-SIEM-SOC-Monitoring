# SOC Triage Case | LAB06-001

**Title:** Potential repeated authentication failure  
**Status:** Open for review — no confirmed compromise  
**Source:** Windows Security logs, Event ID 4625  
**Severity:** Medium (lab-assigned)  
**Scope:** One local workstation

## Executive summary

On November 27, 2026, a Splunk historical detection identified six failed Windows logon events in the same host-level five-minute time bucket, 04:40–04:45 (UTC+03:00). The configured threshold was five. The result warrants investigation but does not prove brute force.

## Evidence and chronology

| Evidence | Observation |
|---|---|
| Historical aggregation | 36 failed events in 21 non-empty buckets during initial search |
| Threshold search | One match, six failures at 04:40–04:45 |
| Historical rerun | Same 04:40 match reproduced |
| Final dashboard snapshot | 335 successful events, 40 failed events, one qualifying bucket |
| Scheduled alert | Enabled with result count > 0 and Add to Triggered Alerts; firing not tested |

![Threshold search](../screenshots/03-detection-result.png)

## Separate event triage

An individual 4625 event at 18:21:30 was expanded and reviewed. It involved Logon Type 2, Chrome, no recorded network source address and status/substatus `0xC000006E` (account restriction). This was a separate event and cannot establish the cause of the 04:40 burst.

## Analysis and disposition

**Confirmed:** A burst of six failed logon events met the configured detection threshold.  
**Unconfirmed:** Whether the failures shared a target account, process or source; whether any login succeeded after the burst; whether the behavior was malicious.  
**Disposition:** Suspicious pattern requiring further investigation; no confirmed attack or compromise.

## Recommended investigation steps — not performed

1. Retrieve the raw 4625 events in the flagged five-minute bucket.
2. Compare target account, logon type, source address, process, status and substatus.
3. Correlate nearby successful logon events (4624) with the same target account and context.
4. Review account lockout events (4740), if available, and compare the burst with the workstation baseline.
5. Classify the incident using corroborated evidence; tune detection criteria to reduce false positives.

No containment or remediation was performed because malicious activity was not established. Scheduled alert firing remains an outstanding validation task.
