# CyberWatch walkthrough

[Return to the project](../README.md) · [Video](walkthrough.mp4) · [Hebrew subtitles](walkthrough.he.srt)

## 00:00 · Start with a case

Three sample alerts let you explore the dashboard. Start a new simulation to earn a score.

## 00:08 · Choose a level

Pick one of six scenarios. Beginner offers hints. Intermediate hides them. Advanced adds a third question.

## 00:16 · Failed sign-ins

Five failures from one source in five minutes trigger this alert. Check whether a successful login followed.

## 00:24 · Port activity

One source contacted ten ports in two minutes. Check the approved inventory schedule before escalating.

## 00:32 · Process review

An encoded argument triggered the rule. Check the parent process and who launched it before deciding.

## 00:40 · New privileges

An account gained an admin role. Match the actor and the time to an approved change ticket.

## 00:48 · File activity

Reads jumped to 35 times the usual volume. Could a scheduled archive explain the increase?

## 00:56 · Follow the reply

The reply domain differs from the claimed sender. A request for credentials makes this email worth reviewing.

## 01:04 · Test the evidence

Check mail authentication and identify other recipients. Each answer reveals the reasoning behind it.

## 01:12 · Save a decision

Choose Investigating, write down the next check and save. Use fictional details in practice notes.

## 01:20 · Trace the source

Filter alerts by status or severity. Compare the time and source with the events listed below.

## 01:28 · Resume a case

History separates unfinished runs from scored work. Review answers or continue where you stopped.

## 01:36 · Keep your work

Guests can export a backup. Sign in to sync future runs across devices. Guest records stay separate.

## 01:44 · Pair an asset

Choose an authorized website, computer or server. Run its connector with the private pairing key. Keep the key secret.

## 01:52 · Check the spike

This site reports 24 failed sign-ins per hour against a usual four. Review the source and look for later successes.

## 02:00 · Compare days

Switch between 7, 30 and 90 days. Expand a date to check coverage. A reporting gap can hide activity.

## 02:08 · Windows Security

Check the audit feed and Defender status separately. Review detailed findings on the monitored PC.

## 02:16 · Local approval

Optional quick and full scans require approval on the PC. An unanswered request expires after five minutes.

## 02:24 · Back up a log

The browser encrypts one authorized file up to 512 KiB before upload. Save the passphrase somewhere safe.

## 02:32 · Analyze events

The separate FastAPI service groups events into alerts. Inspect the rule, save an analyst note and track resolution in SQLite.

## 02:40 · Detection review

Four of five incidents triggered alerts. Two benign cases also triggered. Check authorization before escalation.

**2:52 · Read the timeline**
Start with the source address. Six failures in 75 seconds suggest guessing. Did anyone actually sign in?

**3:04 · Select evidence**
The fifth failure triggers CW-AUTH-001. Pin it and record what you still need to check before escalation.

**3:16 · Test your decision**
Compare your assessment with the scenario. Download a report with the selected records before leaving the page.

**3:28 · Check context**
The same alert follows a password change on a shared PC. Confirm the support ticket before closing this false alarm.

**3:40 · Spot a spike**
This simulation crosses the 85% CPU threshold. A busy processor alone cannot establish an incident.

**3:52 · Measure locally**
The local lab samples CPU, memory and disk. Here two workers read the same example file to demonstrate parallel counting.

**4:04 · Review a snapshot**
Export the recent samples and open the JSON offline. It includes counts and timestamps without log text or file paths.
