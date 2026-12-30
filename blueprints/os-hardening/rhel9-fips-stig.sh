#!/usr/bin/env bash
# Production Reference Blueprint: RHEL 9 FIPS 140-3 + DISA STIG + Kubernetes Node Prep
# Intended for Packer / Kubernetes Image Builder golden image pipelines (NOT blind live patching!).
# Always validate SSH key compatibility (ECDSA/RSA-SHA2) BEFORE enabling FIPS and rebooting.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root inside a RHEL 9 build VM (Packer / Image Builder)."
  exit 1
fi

echo "=== 1. Enable RHEL 9 FIPS 140-3 Mode & System Crypto Policy ==="
fips-mode-setup --enable
update-crypto-policies --set FIPS
# Reboot is required after fips-mode-setup --enable for /proc/sys/crypto/fips_enabled == 1

echo "=== 2. Install OpenSCAP, SCAP Security Guide, auditd & AIDE ==="
dnf install -y openscap-scanner scap-security-guide audit audispd-plugins aide policycoreutils-python-utils

echo "=== 3. Enforce SELinux ==="
sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config

echo "=== 4. Apply Kubernetes-Compatible STIG Kernel sysctl Parameters ==="
cat <<'EOF' >/etc/modules-load.d/k8s.conf
overlay
br_netfilter
EOF

cat <<'EOF' >/etc/sysctl.d/99-k8s-stig-hardening.conf
# Required for Kubernetes CNI networking (documented STIG exception in SSP)
net.bridge.bridge-nf-call-iptables  = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.ipv4.ip_forward                 = 1

# DISA STIG / CIS Kernel Hardening
kernel.randomize_va_space           = 2
kernel.kptr_restrict                = 2
kernel.dmesg_restrict               = 1
kernel.yama.ptrace_scope            = 1
fs.protected_hardlinks              = 1
fs.protected_symlinks               = 1
fs.suid_dumpable                    = 0
net.ipv4.conf.all.accept_redirects  = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.accept_source_route  = 0
net.ipv4.conf.all.log_martians      = 1
net.ipv4.conf.all.rp_filter         = 1
net.ipv4.tcp_syncookies             = 1
EOF
sysctl --system

echo "=== 5. Configure auditd Rules for Kubernetes & Container Runtime ==="
cat <<'EOF' >/etc/audit/rules.d/99-kubernetes.rules
-w /etc/kubernetes/ -p wa -k kubernetes_config
-w /var/lib/kubelet/ -p wa -k kubelet_config
-w /var/lib/etcd/ -p wa -k etcd_data
-w /etc/containerd/ -p wa -k containerd_config
-w /usr/bin/containerd -p x -k containerd_exec
-w /usr/bin/kubelet -p x -k kubelet_exec
EOF
augenrules --load || true

echo "=== 6. Run OpenSCAP DISA STIG Baseline Evaluation (Report to /var/log/oscap/) ==="
mkdir -p /var/log/oscap
oscap xccdf eval \
  --profile xccdf_org.ssgproject.content_profile_stig \
  --results /var/log/oscap/rhel9-stig-results.xml \
  --report /var/log/oscap/rhel9-stig-report.html \
  /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml || true

echo "=== 7. Initialize AIDE File Integrity Database ==="
aide --init || true
if [[ -f /var/lib/aide/aide.db.new.gz ]]; then
  mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz
fi

echo "Done. Reboot node to activate kernel FIPS mode, then verify with: fips-mode-setup --check"
