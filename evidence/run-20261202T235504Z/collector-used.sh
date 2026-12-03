#!/usr/bin/env bash
# collect_evidence.sh
# Runs on LNX01. Collects raw evidence for PM-01 (security patching) and
# LM-01 (audit logging) into one timestamped folder, then hashes every file.
# Usage: sudo bash collect_evidence.sh
set -euo pipefail

AUDITOR="Johnny Vaughan II"

# Must run as root: Lynis skips its security-update check without it.
if [ "$(id -u)" -ne 0 ]; then
  echo "Run this with sudo: sudo bash collect_evidence.sh"
  exit 1
fi

# Work out who called sudo, so the evidence lands in their home folder.
OWNER="${SUDO_USER:-root}"
OWNER_HOME="$(getent passwd "$OWNER" | cut -d: -f6)"
SCRIPT_PATH="$(readlink -f "$0")"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$OWNER_HOME/evidence/run-$RUN_ID"
mkdir -p "$OUT"
cd "$OUT"
echo "Collecting evidence into $OUT"

# 1. Lynis scan. Feeds both PM-01 and LM-01.
echo "Running Lynis (1 to 3 minutes)..."
LYNIS_EXIT=0
lynis audit system --quick --no-colors --auditor "$AUDITOR" \
  --report-file "$OUT/lynis-report.dat" \
  --log-file "$OUT/lynis.log" \
  > lynis-console.txt 2>&1 || LYNIS_EXIT=$?

# 2. Second source for PM-01: Ubuntu's own update checker.
#    Output format is "total_updates;security_updates", e.g. 34;0
{ /usr/lib/update-notifier/apt-check 2>&1 || true; echo; } > apt-check.txt
apt list --upgradable > apt-upgradable.txt 2>/dev/null || true

# 3. Second source for LM-01: package installed, service state, loaded rules.
if dpkg -s auditd > /dev/null 2>&1; then AUDITD_INSTALLED="yes"; else AUDITD_INSTALLED="no"; fi
AUDITD_SERVICE="$(systemctl is-active auditd 2>/dev/null || true)"
if command -v auditctl > /dev/null 2>&1; then
  auditctl -l > auditctl-rules.txt 2>&1 || true
  RULE_COUNT="$(grep -vc '^No rules' auditctl-rules.txt || true)"
else
  echo "auditctl not installed" > auditctl-rules.txt
  RULE_COUNT="0"
fi
{
  echo "auditd_installed=$AUDITD_INSTALLED"
  echo "auditd_service=${AUDITD_SERVICE:-unknown}"
  echo "auditd_rule_count=$RULE_COUNT"
} > auditd-status.txt

# 4. Run context: what ran, where, when, and with which tool versions.
{
  echo "run_id=$RUN_ID"
  echo "collected_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "hostname=$(hostname)"
  echo "os=$(. /etc/os-release && echo "$PRETTY_NAME")"
  echo "kernel=$(uname -r)"
  echo "lynis_version=$(lynis show version)"
  echo "lynis_exit_code=$LYNIS_EXIT"
  echo "auditor=$AUDITOR"
} > run-context.txt

# 5. Keep a copy of this script with the evidence, then hash every file.
cp "$SCRIPT_PATH" collector-used.sh
sha256sum -- * > SHA256SUMS

# 6. Hand the files back to the normal user so they can be copied off the VM.
chown -R "$OWNER": "$OWNER_HOME/evidence"

echo "Done. Evidence saved to $OUT"