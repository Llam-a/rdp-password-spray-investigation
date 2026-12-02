# RDP password spraying investigation (synthetic SOC triage lab)

A SOC L1/L2 triage exercise built on **synthetic** Windows, Sysmon, RDP and firewall logs, investigated in Splunk. A noisy brute force alert hides a quiet password spray that leads to a compromised account, a hands-on RDP session, discovery commands, SMB access to a file server, and persistence through a scheduled task.

## Read this first: what is real and what is not
- All logs, hosts, usernames, IPs and the ticket are **synthetic**. IP addresses come from documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), so reputation lookups are meaningless.
- The dataset, the ticket and the generator were created with the help of an AI assistant (Claude). This repository documents my investigation of that data and the reasoning behind it. It is not a real incident or a production detection.
- The logs are simplified and filtered by Event ID. Real Windows telemetry contains more fields, more events and more noise. See "Limitations" in the report.

## Scenario
A rule (`AUTH-BF-001`, 30 or more failed logons (4625) from one IP in 5 minutes) fires on `JUMP01`, an internet-facing RDP host. The night-shift note proposes blocking the IP and closing the ticket. The exercise is to decide whether that is correct.

## What the investigation covers
- Triage of the alert (true positive, but no successful logon from the alerting IP).
- Correlation across Security, Sysmon, TerminalServices and firewall logs.
- A slow password spray that stays below both the alert threshold and the lockout policy.
- Separating malicious activity from two lookalikes: an on-call administrator working from home, and a service account locked out after a password change.
- Scope split into confirmed, targeted but not compromised, and not enough logs.
- MITRE ATT&CK mapping with evidence and confidence, and a note on what was configured but not observed.
- Prioritised response actions with a deadline derived from the logs (a scheduled task set to run at 09:00).
- Detection gaps and example Splunk searches.

## Repository layout
| Path | Content |
|---|---|
| `ticket/` | The alert ticket: environment, change schedule, visibility limits, triage form (Vietnamese) |
| `data/` | The four log files (Security, Sysmon, TerminalServices as JSON Lines; firewall as CSV) |
| `report/INVESTIGATION_REPORT.md` | Full investigation report with timeline, scope, MITRE mapping and actions (Vietnamese) |
| `detections/queries.spl` | Splunk searches, each marked as run or not yet run |
| `docs/splunk-ingest.md` | How to load the data into Splunk |
| `screenshots/` | Splunk results from the investigation (alert IP breakdown, 5-minute buckets, `svc_backup` lockout cycle, slow-spray search) |
| `generator/` | Script that produced the dataset (seeded, reproducible). **Contains spoilers** |

If you want to use this as a blind exercise, read only `ticket/` and `data/`. The report and the generator reveal the answer.

## Quick start
1. Create the index `bf_lab` and upload the four files in `data/` as described in `docs/splunk-ingest.md`. Set the Splunk account time zone to GMT+7 and search with "All time".
2. Check the load: `index=bf_lab | stats count by source` should return 1759, 66, 9 and 246 events.
3. Work through the triage form in `ticket/`, then compare with the report.

To regenerate the data: `cd generator && python3 gen.py` writes into `../data/` and `../ticket/` with a fixed random seed, and `python3 check.py` prints consistency checks.

## Tested status
The Splunk searches in `detections/queries.spl` are marked `[đã chạy]` (run in Splunk with the expected result) or `[chưa chạy]` (written but not yet run). The data consistency checks in `generator/check.py` run on the files in this repository.

## Language
The ticket and the report are written in Vietnamese. This README is in English.
