# ITGC Control Testing: Jabil IT Compliance Specialist I

I built this project for Jabil's IT Compliance Specialist I role (posted November 20, 2026). It contains a test workbook for 10 IT general controls, 2 automated control tests run against a Linux server I own, the raw evidence behind every result, and a findings log with 1 failed control handled through a documented exception.

## The requirement it proves

The posting asks for control testing of design and operating effectiveness, defined test logic, pass/fail criteria, and data requirements that support automation, and compliance monitoring of vulnerability management and CIS benchmarks. Each requirement maps to a specific file.

| Requirement from the posting | Where it's shown |
|---|---|
| Test design and operating effectiveness of IT controls | `workbook/itgc-test-workbook.xlsx`, Test Workbook tab: design and operating effectiveness steps for 10 controls |
| Define test logic, pass/fail criteria, and data requirements | Workbook columns for each control, and the rules in `automation/evaluate_controls.py` |
| Source system-generated evidence and validate automated results | `automation/collect_evidence.sh`, the SHA-256 manifest, and the integrity check that runs before any result |
| Monitor vulnerability management and CIS benchmark compliance | PM-01 (security patching) and LM-01 (audit logging), tested with Lynis and corroborated by a second source |
| Log findings, guide IT exception submissions, and track corrective actions | `findings/findings-log.csv`, `findings/EXC-2026-001.md`, and `findings/FND-2026-001-rca.md` |
| ISO 27001, NIST CSF 2.0, SOX ITGC | Framework mapping columns for every control in the workbook |

## What I built

The workbook covers access, change, backup, patching, and logging, with 2 controls in each domain. Every control has a test procedure, data requirements, a sample method, and a pass/fail rule mapped to NIST CSF 2.0, ISO 27001:2022 Annex A, and the SOX ITGC area. The 8 manual controls are designed only. I recorded no fictional results for them.

I automated PM-01 and LM-01 against LNX01, an Ubuntu 24.04.5 LTS virtual machine in my VMware lab.

| Control | Result | Reason |
|---|---|---|
| PM-01 Security updates applied | PASS | Lynis and Ubuntu's apt-check both show 0 pending security updates |
| LM-01 Audit logging enabled | FAIL | auditd isn't installed, the service isn't running, and no audit rules are loaded |

LM-01 is logged as FND-2026-001 and covered by exception EXC-2026-001 through March 2, 2027. The control result stays FAIL until a retest passes. The root cause analysis traces the failure to a build process with no hardening baseline and no compliance check before a host goes into service, and the corrective actions make the collector and evaluator a required build step.

```
automation/
  collect_evidence.sh      runs on LNX01: Lynis, a second source per control, run context, SHA-256 manifest
  evaluate_controls.py     runs on the workstation: verifies hashes, applies pass/fail rules, writes results
evidence/
  run-20261202T235504Z/    raw output from the run, exactly as collected
results/
  run-20261202T235504Z-results.csv / .json
workbook/
  itgc-test-workbook.xlsx  About, Test Workbook, Findings Log, Exception Register, Automated Results, Sampling Guide
  itgc-test-workbook.csv   Test Workbook tab as CSV so GitHub renders it
findings/
  findings-log.csv
  exception-register.csv
  EXC-2026-001.md          the exception write-up
  FND-2026-001-rca.md      root cause analysis and corrective actions
```

## How to run it

You need an Ubuntu 24.04 host you own with Lynis installed (`sudo apt install lynis`), SSH access to it, and Python 3 on your workstation. The evaluator uses the standard library only.

```bash
# 1. Copy the collector to the host
scp automation/collect_evidence.sh <user>@<host>:~/

# 2. Run it on the host (Lynis needs root)
sudo bash ~/collect_evidence.sh

# 3. Copy the run folder back into the repo
scp -r <user>@<host>:~/evidence/run-<timestamp> evidence/

# 4. Evaluate
python automation/evaluate_controls.py evidence/run-<timestamp>
```

The evaluator exits 0 when every control passes, 1 when any control fails, and 2 when any control is inconclusive or the evidence fails its integrity check. To check the committed evidence without rerunning anything, run step 4 against `evidence/run-20261202T235504Z`.

## What I'd do differently in production

I would measure patch age against the 30-day SLA. PM-01 confirms 0 pending security updates at the time of the run. It doesn't show how long any update sat before it was applied. That needs the release date of each update, which Ubuntu Security Notices publish.

I would sign the evidence instead of only hashing it. `SHA256SUMS` sits in the same folder as the files it covers, so it catches accidental changes but not someone who edits a file and regenerates the manifest. A signature from a key the control owner doesn't hold, such as Cosign keyless signing, closes that gap.

I would separate the roles. In this lab I'm the tester, the system owner, and the exception approver. In production the tests belong to an independent party, in a repository the control owner can't commit to, and the approver can't be the requester.

I would run the collector on a schedule against every host in the asset inventory, pin and verify the Lynis version, and load results into the GRC platform instead of a spreadsheet. The Ubuntu repository ships Lynis 3.0.9, which is behind the upstream release.

## What I learned

A 0 isn't always evidence. I read the Lynis source and found that it writes `vulnerable_packages_found=0` both when it checked and found nothing and when it couldn't complete the check. A rule that trusted that line alone could pass a host nobody tested. I added a second source for each control and a third outcome, INCONCLUSIVE, so a check that didn't run can't produce a PASS.

The raw data corrected my assumptions twice. I expected PM-01 to fail because the login banner showed 34 pending updates. All 34 were bug fixes from `noble-updates`. No security update was pending, and unattended-upgrades is running on the host. A rule that counted pending updates would have failed a control that works. I also expected Lynis to omit the auditd line on a host without auditd. Version 3.0.9 runs the check anyway and records 0. I now read the raw output before writing a pass/fail rule.

Line endings were the main mechanical risk to evidence integrity. Windows line endings break shell scripts on Linux, and Git for Windows' default line-ending conversion would have changed the evidence files on checkout and broken every hash. A 4-line `.gitattributes` file fixed both at the repository level. I also confirmed that the collector committed here has the same SHA-256 as the copy saved in the evidence folder, so the procedure in the repository is the one that produced the results.

An exception doesn't change a result. EXC-2026-001 documents why the fix is deferred, which compensating controls apply and what they can't do, and when the exception expires. LM-01 still reads FAIL, and FND-2026-001 closes only on a passing retest.

## Data and scope

All evidence comes from a virtual machine I own and operate. No production, employer, or third-party systems were scanned. The manual controls describe procedures only and contain no test data.
