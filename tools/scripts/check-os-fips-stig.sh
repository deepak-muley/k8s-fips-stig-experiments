#!/usr/bin/env bash
set -euo pipefail

echo "================================================================"
echo " OS-Level FIPS 140-3 & DISA STIG / CIS Host Inspector"
echo "================================================================"

OS_TYPE="$(uname -s)"
echo "Host OS      : ${OS_TYPE} ($(uname -r) / $(uname -m))"

if [[ "${OS_TYPE}" != "Linux" ]]; then
  echo ""
  echo "[INFO] Detected non-Linux host (${OS_TYPE})."
  echo "       Kernel FIPS (/proc/sys/crypto/fips_enabled), SELinux/AppArmor, and auditd"
  echo "       only exist on Linux nodes (RHEL 9, Ubuntu Pro FIPS, etc.)."
  echo ""
  echo "Checking local OpenSSL & Go FIPS readiness on ${OS_TYPE}:"
  if command -v openssl >/dev/null 2>&1; then
    echo "  OpenSSL    : $(openssl version)"
    openssl list -providers 2>/dev/null | sed 's/^/    /' || true
  fi
  if command -v go >/dev/null 2>&1; then
    echo "  Go         : $(go version)"
  fi
  echo ""
  echo "Tip: Run this script inside a Linux node or container:"
  echo "     docker run --rm -v \"\$PWD/tools/scripts:/scripts:ro\" rockylinux:9 bash /scripts/check-os-fips-stig.sh"
  exit 0
fi

if [[ -f /etc/os-release ]]; then
  # shellcheck disable=SC1091
  source /etc/os-release
  echo "Distribution : ${PRETTY_NAME:-unknown}"
fi

echo ""
echo "--- 1. Kernel & System FIPS Mode ---"
if [[ -r /proc/sys/crypto/fips_enabled ]]; then
  FIPS_VAL="$(cat /proc/sys/crypto/fips_enabled)"
  if [[ "${FIPS_VAL}" == "1" ]]; then
    echo "  [PASS] /proc/sys/crypto/fips_enabled = 1 (Kernel FIPS enabled)"
  else
    echo "  [FAIL] /proc/sys/crypto/fips_enabled = ${FIPS_VAL} (Kernel FIPS NOT enabled)"
  fi
else
  echo "  [WARN] /proc/sys/crypto/fips_enabled not found"
fi

if command -v fips-mode-setup >/dev/null 2>&1; then
  echo "  fips-mode-setup: $(fips-mode-setup --check 2>&1 || true)"
fi

if command -v update-crypto-policies >/dev/null 2>&1; then
  POLICY="$(update-crypto-policies --show 2>/dev/null || echo unknown)"
  if [[ "${POLICY}" == FIPS* ]]; then
    echo "  [PASS] System crypto policy = ${POLICY}"
  else
    echo "  [FAIL] System crypto policy = ${POLICY} (expected FIPS)"
  fi
fi

if command -v openssl >/dev/null 2>&1; then
  echo "  OpenSSL version: $(openssl version)"
  if openssl list -providers 2>/dev/null | grep -qi "fips"; then
    echo "  [PASS] OpenSSL 3 FIPS provider is loaded"
  else
    echo "  [INFO] OpenSSL 3 FIPS provider not active in default config"
  fi
fi

echo ""
echo "--- 2. Mandatory Access Control (SELinux / AppArmor) ---"
if command -v getenforce >/dev/null 2>&1; then
  SE="$(getenforce 2>/dev/null || echo unknown)"
  if [[ "${SE}" == "Enforcing" ]]; then
    echo "  [PASS] SELinux = Enforcing"
  else
    echo "  [FAIL] SELinux = ${SE} (expected Enforcing)"
  fi
elif command -v aa-status >/dev/null 2>&1; then
  if aa-status --enabled 2>/dev/null; then
    echo "  [PASS] AppArmor is enabled"
  else
    echo "  [FAIL] AppArmor is NOT enabled"
  fi
else
  echo "  [WARN] Neither SELinux nor AppArmor CLI found"
fi

echo ""
echo "--- 3. Key Kernel sysctl Hardening Parameters (STIG / CIS) ---"
check_sysctl() {
  local key="$1"
  local expected="$2"
  local actual
  actual="$(sysctl -n "${key}" 2>/dev/null || echo "N/A")"
  if [[ "${actual}" == "${expected}" ]]; then
    echo "  [PASS] ${key} = ${actual}"
  else
    echo "  [WARN] ${key} = ${actual} (recommended: ${expected})"
  fi
}

check_sysctl "kernel.randomize_va_space" "2"
check_sysctl "fs.protected_hardlinks" "1"
check_sysctl "fs.protected_symlinks" "1"
check_sysctl "kernel.kptr_restrict" "2"
check_sysctl "net.ipv4.conf.all.accept_redirects" "0"
check_sysctl "net.ipv4.conf.all.accept_source_route" "0"
check_sysctl "net.ipv4.ip_forward" "1" # Required for Kubernetes pod networking (STIG exception)

echo ""
echo "--- 4. Auditing (auditd) & SSH Hardening ---"
if command -v auditctl >/dev/null 2>&1; then
  RULES="$(auditctl -l 2>/dev/null | wc -l | tr -d ' ')"
  echo "  [INFO] auditctl active rules count: ${RULES}"
else
  echo "  [WARN] auditd/auditctl not installed"
fi

if [[ -r /etc/ssh/sshd_config ]]; then
  if grep -Eqi '^\s*PermitRootLogin\s+no' /etc/ssh/sshd_config; then
    echo "  [PASS] SSH PermitRootLogin no"
  else
    echo "  [WARN] SSH PermitRootLogin is not explicitly set to 'no'"
  fi
  if grep -Eqi '^\s*PasswordAuthentication\s+no' /etc/ssh/sshd_config; then
    echo "  [PASS] SSH PasswordAuthentication no"
  else
    echo "  [WARN] SSH PasswordAuthentication is not explicitly set to 'no'"
  fi
else
  echo "  [INFO] /etc/ssh/sshd_config not present (good if SSH is removed on immutable node)"
fi

echo ""
echo "Done. For full DISA STIG scans, run OpenSCAP (RHEL) or 'usg audit disa_stig' (Ubuntu Pro)."
