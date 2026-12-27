# SOC investigations · Evidence notebook

[Raw event records](evidence.json) · [Replay code](https://github.com/omerbenguigui/CyberWatch/blob/main/scripts/replay_lab.py)

These are ten fictional cases on documentation addresses. Labels describe the intended scenario. Analysts see more business context than the detection engine. Times are UTC. No real customer logs are included.

## Decision record

| Case | Source | Expected | Alert | Outcome |
|---|---|---|---|---|
| 1 · Password guessing | 192.0.2.1 | Incident | CW-AUTH-001 | TP |
| 2 · Shared workstation after password change | 192.0.2.2 | Benign | CW-AUTH-001 | FP |
| 3 · Routine retry | 192.0.2.3 | Benign | None | TN |
| 4 · Policy violation below alert threshold | 192.0.2.4 | Incident | None | FN |
| 5 · Unscheduled service discovery | 192.0.2.5 | Incident | CW-NET-001 | TP |
| 6 · Approved asset inventory | 192.0.2.6 | Benign | CW-NET-001 | FP |
| 7 · Normal application | 192.0.2.7 | Benign | None | TN |
| 8 · Unapproved script | 192.0.2.8 | Incident | CW-ENDPOINT-001 | TP |
| 9 · Confirmed web incident | 192.0.2.9 | Incident | CW-WEB-XSS | TP |
| 10 · Unclassified firewall event | 192.0.2.10 | Benign | None | TN |

## 01 · Authentication triage

**Decision — escalate for identity review.** Six failed sign-ins from 192.0.2.1 span 09:01:00–09:02:15. CW-AUTH-001 fires on the fifth event at 09:02:00. The sixth event falls within the ten-minute cooldown. Nothing in this dataset establishes a successful sign-in. Request account identifiers, MFA outcomes and subsequent successful sessions before assessing impact.

**Counterexample — case 02.** An equivalent alert follows a password change on a shared machine. Verify the help-desk ticket and account owner before closing. Case 04 is a missed policy incident. A separate policy log would help distinguish it from routine retries without escalating every failed sign-in.

## 05 · Unexpected service discovery

**Decision — investigate the source.** Twelve distinct destination ports were recorded over 44 seconds. The tenth connection at 09:05:36 triggers CW-NET-001. Confirm asset ownership, approved scope and the change calendar. Destination service responses are unavailable, so exposure remains unknown.

**Counterexample — case 06.** Inventory produces the same rule match. Confirm the scheduled job and retain the evidence. Restrict exceptions to approved assets and maintenance windows.

## 08 · Endpoint investigation

**Decision — collect context before containment.** At 09:08:00 the process event matches a command-line indicator. The scenario states that the script was unapproved. The alert alone cannot establish execution success. Review the parent process, signer, user and change ticket. Preserve the timeline and escalate if unauthorized execution is corroborated.

## 09 · Upstream firewall classification

**Decision — verify the block.** The alert reflects a classification supplied by the firewall. Confirm the original request ID with the firewall owner and compare application responses before drawing conclusions about impact. The unclassified event in case 10 generates no application-level verdict.

## How to reproduce

From the CyberWatch repository after installing the project, run `python -m scripts.replay_lab` and compare its JSON with the evidence link above. Run `python -m pytest tests/test_replay_lab.py -o addopts=` for the regression check.

## Interpretation

Four true positives, two false positives, three true negatives and one false negative give 66.7% precision, 80% recall and 70% accuracy. One case counts as positive if any event triggers a rule. These small, deliberately chosen examples illustrate failure modes. They cannot predict performance in production.

## Detection reference

| Rule | Signal | ATT&CK |
|---|---|---|
| CW-AUTH-001 | Five sign-in failures per source within five minutes | [T1110](https://attack.mitre.org/techniques/T1110/) |
| CW-NET-001 | Ten distinct ports per source in two minutes | [T1046](https://attack.mitre.org/techniques/T1046/) |
| CW-ENDPOINT-001 | Selected process command-line indicators | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) · heuristic |
| CW-WEB-SQLI, CW-WEB-XSS, CW-WEB-DDOS | Classification from a trusted firewall feed | No technique assigned |

Rules are evaluated on stored events. Replay in time order. Multiple users behind a single address can share an alert cooldown. The browser training scenarios and Python detector are separate systems.
