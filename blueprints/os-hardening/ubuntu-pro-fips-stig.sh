#!/usr/bin/env bash
# Production Reference Blueprint: Ubuntu 22.04 / 24.04 Pro FIPS + DISA STIG + K8s Node Prep
# Requires an active Ubuntu Pro subscription token (UBUNTU_PRO_TOKEN) for CMVP FIPS packages & USG.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root inside an Ubuntu Pro image build VM (Packer / Image Builder)."
  exit 1
fi

echo "=== 1. Attach Ubuntu Pro & Enable FIPS + Ubuntu Security Guide (USG) ==="
if [[ -n "${UBUNTU_PRO_TOKEN:-}" ]]; then
  pro attach "${UBUNTU_PRO_TOKEN}"
fi
# Use 'fips-updates' for FIPS-validated packages with ongoing security patches (recommended by Canonical)
pro enable fips-updates --assume-yes
pro enable usg --assume-yes

apt-get update
apt-get install -y usg auditd audispd-plugins apparmor apparmor-utils aide

echo "=== 2. Apply Kubernetes-Compatible STIG sysctl Settings ==="
cat <<'EOF' >/etc/modules-load.d/k8s.conf
overlay
br_netfilter
EOF

cat <<'EOF' >/etc/sysctl.d/99-k8s-stig-hardening.conf
# Required for Kubernetes networking (documented STIG exception)
net.bridge.bridge-nf-call-iptables  = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.ipv4.ip_forward                 = 1

# Kernel Hardening
kernel.randomize_va_space           = 2
kernel.kptr_restrict                = 2
kernel.dmesg_restrict               = 1
fs.protected_hardlinks              = 1
fs.protected_symlinks               = 1
net.ipv4.conf.all.accept_redirects  = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.rp_filter         = 1
net.ipv4.tcp_syncookies             = 1
EOF
sysctl --system

echo "=== 3. Audit Against DISA STIG Profile Using Canonical USG ==="
# Note: Use a customized tailoring XML in production to preserve K8s exceptions (ip_forward, /var/lib/containerd exec)
usg audit disa_stig || true

echo "Done. Reboot to boot into the FIPS-validated Ubuntu kernel, then verify /proc/sys/crypto/fips_enabled == 1."
