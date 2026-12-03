"""
evaluate_controls.py
Turns one evidence run from LNX01 into a PASS / FAIL / INCONCLUSIVE result
for PM-01 (security patching) and LM-01 (audit logging).

Usage (from the repo folder):
    python automation/evaluate_controls.py evidence/run-20261202T235504Z

Results are written to results/<run-id>-results.csv and .json.
The evidence folder is never modified.
"""

import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


# ---------- Step 1: confirm the evidence hasn't changed since collection ----------

def verify_hashes(run_dir):
    """Recompute each file's SHA-256 and compare it to SHA256SUMS.
    Returns a list of problems. An empty list means every file matches."""
    problems = []
    manifest = run_dir / "SHA256SUMS"
    if not manifest.exists():
        return ["SHA256SUMS is missing"]
    for line in manifest.read_text().splitlines():
        if not line.strip():
            continue
        expected_hash, file_name = line.split(maxsplit=1)
        file_name = file_name.lstrip("*")
        file_path = run_dir / file_name
        if not file_path.exists():
            problems.append(f"{file_name} is listed but missing")
            continue
        actual_hash = hashlib.sha256(file_path.read_bytes()).hexdigest()
        if actual_hash != expected_hash:
            problems.append(f"{file_name} has changed since collection")
    return problems


# ---------- Step 2: read the evidence files ----------

def read_key_value_file(path):
    """Read key=value lines. Keys ending in [] can repeat, so they become lists."""
    data = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.endswith("[]"):
            data.setdefault(key, []).append(value)
        else:
            data[key] = value
    return data


def read_apt_check(path):
    """apt-check prints 'total;security', for example '34;0'.
    Returns (total, security) as numbers, or None if the output isn't in that format."""
    text = path.read_text().strip()
    parts = text.split(";")
    if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
        return int(parts[0]), int(parts[1])
    return None


# ---------- Step 3: the pass/fail rules ----------

def evaluate_pm01(lynis, apt_check):
    """PM-01: no security updates are pending at the time of the test.
    PASS needs both sources to have run and both to show 0.
    FAIL if either source shows a pending security update.
    INCONCLUSIVE if either source didn't run, because a 0 from a check
    that never ran is not evidence."""
    executed = lynis.get("tests_executed", "").split("|")
    observed = (f"lynis vulnerable_packages_found={lynis.get('vulnerable_packages_found', 'missing')}; "
                f"apt-check total;security={apt_check[0]};{apt_check[1]}" if apt_check
                else f"lynis vulnerable_packages_found={lynis.get('vulnerable_packages_found', 'missing')}; "
                     f"apt-check output unreadable")

    if "PKGS-7392" not in executed or lynis.get("package_audit_tool_found") != "1":
        return "INCONCLUSIVE", "Lynis did not run its security update check (PKGS-7392)", observed
    if apt_check is None:
        return "INCONCLUSIVE", "apt-check output could not be read, so Lynis can't be corroborated", observed

    lynis_says_pending = lynis.get("vulnerable_packages_found") == "1"
    apt_says_pending = apt_check[1] > 0
    if lynis_says_pending or apt_says_pending:
        packages = ", ".join(lynis.get("vulnerable_package[]", [])) or "see apt-upgradable.txt"
        return "FAIL", f"Security updates pending: {packages}", observed
    return "PASS", "Both sources show 0 pending security updates", observed


def evaluate_lm01(lynis, auditd):
    """LM-01: auditd is installed, running, and has at least 1 rule loaded.
    Every condition must hold. Each one that doesn't is listed as a reason."""
    executed = lynis.get("tests_executed", "").split("|")
    observed = (f"lynis linux_auditd_running={lynis.get('linux_auditd_running', 'missing')}; "
                f"auditd_installed={auditd.get('auditd_installed', 'missing')}; "
                f"auditd_service={auditd.get('auditd_service', 'missing')}; "
                f"auditd_rule_count={auditd.get('auditd_rule_count', 'missing')}")

    if "ACCT-9628" not in executed or "linux_auditd_running" not in lynis:
        return "INCONCLUSIVE", "Lynis did not run its auditd check (ACCT-9628)", observed

    reasons = []
    if auditd.get("auditd_installed") != "yes":
        reasons.append("auditd package not installed")
    if lynis.get("linux_auditd_running") != "1" or auditd.get("auditd_service") != "active":
        reasons.append("auditd service not running")
    if not auditd.get("auditd_rule_count", "0").isdigit() or int(auditd.get("auditd_rule_count", "0")) < 1:
        reasons.append("no audit rules loaded")

    if reasons:
        return "FAIL", "; ".join(reasons), observed
    return "PASS", "auditd installed, running, with rules loaded", observed


# ---------- Step 4: run everything and write the results ----------

def main():
    if len(sys.argv) != 2:
        print("Usage: python automation/evaluate_controls.py evidence/<run-folder>")
        sys.exit(2)

    run_dir = Path(sys.argv[1])
    problems = verify_hashes(run_dir)
    if problems:
        print("STOPPED: evidence integrity check failed. No results produced.")
        for problem in problems:
            print(f"  - {problem}")
        sys.exit(2)
    print("Integrity check: all files match SHA256SUMS")

    lynis = read_key_value_file(run_dir / "lynis-report.dat")
    auditd = read_key_value_file(run_dir / "auditd-status.txt")
    context = read_key_value_file(run_dir / "run-context.txt")
    apt_check = read_apt_check(run_dir / "apt-check.txt")
    manifest_hash = hashlib.sha256((run_dir / "SHA256SUMS").read_bytes()).hexdigest()
    evaluated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    checks = [
        ("PM-01", "Security updates applied", evaluate_pm01(lynis, apt_check),
         "lynis-report.dat; apt-check.txt; apt-upgradable.txt"),
        ("LM-01", "Audit logging enabled", evaluate_lm01(lynis, auditd),
         "lynis-report.dat; auditd-status.txt; auditctl-rules.txt"),
    ]

    rows = []
    for control_id, control_name, (result, reason, observed), evidence_files in checks:
        rows.append({
            "control_id": control_id,
            "control_name": control_name,
            "result": result,
            "reason": reason,
            "observed_values": observed,
            "evidence_files": evidence_files,
            "host": context.get("hostname", ""),
            "run_id": context.get("run_id", run_dir.name),
            "collected_utc": context.get("collected_utc", ""),
            "evaluated_utc": evaluated_utc,
            "lynis_version": context.get("lynis_version", ""),
            "evidence_manifest_sha256": manifest_hash,
        })

    out_dir = Path("results")
    out_dir.mkdir(exist_ok=True)
    base = out_dir / f"{run_dir.name}-results"
    with open(f"{base}.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    with open(f"{base}.json", "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=2)

    for row in rows:
        print(f"{row['control_id']}  {row['result']:<12}  {row['reason']}")
    print(f"Results written to {base}.csv and {base}.json")

    # Exit code: 0 = all PASS, 1 = at least 1 FAIL, 2 = at least 1 INCONCLUSIVE
    results = [row["result"] for row in rows]
    if "INCONCLUSIVE" in results:
        sys.exit(2)
    if "FAIL" in results:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()