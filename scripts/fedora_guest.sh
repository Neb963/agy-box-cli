#!/bin/bash
# Real Fedora 43 and 44 host qualification. No operator data, host sockets, or tokens.
set -euo pipefail
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted ]]
[[ $GITHUB_SHA =~ ^[0-9a-f]{40}$ ]]
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test "$(id -u)" != 0
[[ $2 == package || $2 == network || $2 == network-updated || $2 == coexistence || $2 == desktop || $2 == devtools || $2 == lifecycle || $2 == upgrade || $2 == setup || $2 == setup-upgrade || $2 == setup-upgrade-current || $2 == setup-upgrade-fedora44 || $2 == migration ]]
suite=$2
[[ $FEDORA_TARGET == 43 || $FEDORA_TARGET == 44 ]]
if [[ $suite == migration || $suite == setup-upgrade-fedora44 ]]; then
  test "$FEDORA_TARGET" = 44
fi
repo=$(pwd)
candidate=$(realpath "$1")
(cd "$candidate" && sha256sum -c agy-box-cli.rpm.sha256 install.sh.sha256)
rpm_digest=$(sha256sum "$candidate/agy-box-cli.rpm" | cut -d ' ' -f1)
installer_digest=$(sha256sum "$candidate/install.sh" | cut -d ' ' -f1)
[[ $rpm_digest =~ ^[0-9a-f]{64}$ && $installer_digest =~ ^[0-9a-f]{64}$ ]]
baseline_sha=d113ba01aded22fadbf253f8e8c74f193064546c
expected_baseline=c4bb63170719f0858ea9744ea3ce56512a9effcdb1471277b1e04c725c16e905
if [[ $suite == setup-upgrade ]]; then
  baseline_sha=588d13413d43c22e6283cf1509636dbd733a0494
  expected_baseline=e57afee1c2ddfd786d3c7c075702ae3874428f82a3e6becd825b76e0c9548f0e
elif [[ $suite == setup-upgrade-current ]]; then
  baseline_sha=824693e6deddc1ff58cc3ba8d0ea64f1947c193f
  expected_baseline=756c689b787c7f3c67b79f2cef308e2c45fe8f6c0a4cb8259f3d5f6853f2b467
elif [[ $suite == setup-upgrade-fedora44 ]]; then
  baseline_sha=260f27a88a6cace3ece1cb33f3b65708650e13f5
  expected_baseline=595b02a4d6538800ef02e57b0247aa74be65a8aa0eaed5594aceb95480e416d2
elif [[ $suite == migration ]]; then
  baseline_sha=$GITHUB_SHA
  expected_baseline=$MIGRATION_SHA256
  [[ $expected_baseline =~ ^[0-9a-f]{64}$ ]]
fi
baseline_digest=-
if [[ $suite == upgrade || $suite == setup-upgrade* || $suite == migration ]]; then
  test "$#" = 3
  baseline=$(realpath "$3")
  (cd "$baseline" && sha256sum -c agy-box-cli.rpm.sha256)
  baseline_digest=$(sha256sum "$baseline/agy-box-cli.rpm" | cut -d ' ' -f1)
  [[ $baseline_digest == "$expected_baseline" && $baseline_digest != "$rpm_digest" ]]
  echo "Upgrade baseline: commit=$baseline_sha rpm_sha256=$baseline_digest"
else
  test "$#" = 2
fi
tmp=$(mktemp -d)
pid=
acl_changed=
cleanup() {
  rc=$?
  trap - EXIT
  set +e
  if [[ $rc != 0 ]]; then
    echo "Fedora guest failed (exit=$rc); bounded synthetic boot diagnostics" >&2
    if [[ -f $tmp/qemu.log ]]; then tail -n 25 "$tmp/qemu.log" >&2; fi
    if [[ -f $tmp/serial.log ]]; then
      grep -Ei 'panic|error|failed|timed out|emergency' "$tmp/serial.log" | tail -n 25 >&2
    fi
  fi
  if [[ -n $pid ]]; then
    kill "$pid" 2>/dev/null
    for _ in 1 2 3 4 5; do
      kill -0 "$pid" 2>/dev/null || break
      sleep 1
    done
    kill -KILL "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
  fi
  if [[ -n $acl_changed ]]; then
    sudo setfacl -x "u:$(id -u)" /dev/kvm || echo "Runner KVM ACL cleanup failed" >&2
  fi
  rm -rf -- "$tmp"
  exit "$rc"
}
trap cleanup EXIT
umask 077
cd "$tmp"
# shellcheck source=scripts/fedora_image.sh
source "$repo/scripts/fedora_image.sh"
image_dir=${AGY_FEDORA_IMAGE_CACHE:-$tmp/fedora-inputs}
prepare_fedora_image "$image_dir"
image=$(realpath "$image_dir/$fedora_image")
mkdir -m 0700 gnupg
chmod 0444 "$image"
qemu-img create -f qcow2 -F qcow2 -b "$image" overlay.qcow2 18G
memory=3072
[[ $suite != desktop && $suite != setup && $suite != setup-upgrade* && $suite != migration ]] || memory=6144
ssh-keygen -q -t ed25519 -N '' -f "$tmp/guest-key"
{
  printf '#cloud-config\npreserve_hostname: true\nusers:\n  - default\nssh_pwauth: false\nssh_authorized_keys:\n'
  printf '  - %s\n' "$(cat "$tmp/guest-key.pub")"
} > user-data
printf 'instance-id: agy-box-cli-ci\n' > meta-data
cloud-localds seed.iso user-data meta-data

# Desktop qualification deliberately permits a real guest kernel reboot
# inside the same QEMU process/overlay. Do not reacquire /dev/kvm.
reboot_options=()
if [[ $suite != desktop && $suite != lifecycle ]]; then reboot_options+=(-no-reboot); fi
launch_guest() {
  qemu-system-x86_64 "$@" -machine q35 -m "$memory" -smp 2 \
    -drive file=overlay.qcow2,if=virtio,format=qcow2 \
    -drive file=seed.iso,if=virtio,format=raw,readonly=on \
    -netdev user,id=net,hostfwd=tcp:127.0.0.1:22222-:22 \
    -device virtio-net-pci,netdev=net -display none -monitor none \
    -serial file:serial.log "${reboot_options[@]}" >qemu.log 2>&1 &
  pid=$!
}
ssh_guest() {
  local limit=$1
  shift
  timeout --kill-after=5 "$limit" ssh -F /dev/null -q -T \
    -i "$tmp/guest-key" -p 22222 -o BatchMode=yes -o IdentitiesOnly=yes \
    -o IdentityAgent=none -o StrictHostKeyChecking=accept-new \
    -o UserKnownHostsFile="$tmp/known-hosts" -o ConnectTimeout=4 \
    -o ServerAliveInterval=15 -o ServerAliveCountMax=3 fedora@127.0.0.1 "$@"
}

guest_suite() {
  local limit=$1 unit=$2 script args
  shift 2
  script=/run/$unit.sh
  printf -v args ' %q' "$@"
  # Transport the script separately from execution. An inherited SSH input
  # FIFO can be rejected when the stock D-Bus broker transfers service FDs.
  # Keep the normal administrative SELinux context for native tools.
  ssh_guest 30 "sudo -n /usr/bin/bash -c 'umask 077; cat > \"\$1\"' -- '$script'"
  ssh_guest "$limit" "sudo -n /usr/bin/bash '$script'$args </dev/null"
}

if [[ -c /dev/kvm && ( ! -r /dev/kvm || ! -w /dev/kvm ) ]]; then
  if sudo setfacl -m "u:$(id -u):rw" /dev/kvm; then acl_changed=1; fi
fi
start=$SECONDS
accelerator=tcg
if [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]]; then
  accelerator=kvm
  launch_guest -accel kvm -cpu host
  sleep 3
  if ! kill -0 "$pid" 2>/dev/null; then
    wait "$pid" || :
    pid=
    grep -Ei 'failed to initialize kvm|KVM_CREATE_VM|KVM acceleration not available|failed to initialize vcpu|Could not access KVM' qemu.log
    echo "KVM rejected real QEMU startup; using actual TCG emulation"
    accelerator=tcg
  fi
fi
if [[ $accelerator == tcg ]]; then
  launch_guest -accel tcg,thread=multi -cpu max
fi
echo "guest_accelerator=$accelerator"
deadline=$((SECONDS+600))
while ! ssh_guest 8 true; do
  kill -0 "$pid" 2>/dev/null
  if (( SECONDS >= deadline )); then
    echo "Fedora guest SSH readiness timeout" >&2
    exit 1
  fi
  sleep 2
done
ssh_guest 300 'sudo -n cloud-init status --wait --long'
echo "guest_boot_seconds=$((SECONDS-start))"

if [[ $FEDORA_TARGET == 43 ]]; then
  # The guest is disposable. Keep native signature and TLS checks when using
  # the same official archived repositories that the installer selects.
  python3 -c 'import runpy, sys; print(runpy.run_path(sys.argv[1])["ARCHIVE_REPOS"], end="")' "$repo/install.sh" > "$tmp/fedora-archive.repo"
  ssh_guest 30 'sudo -n install -d /etc/dnf/agy-fedora-repos && sudo -n tee /etc/dnf/agy-fedora-repos/fedora-archive.repo >/dev/null' \
    < "$tmp/fedora-archive.repo"
  ssh_guest 30 'printf "\nreposdir=/etc/dnf/agy-fedora-repos\n" | sudo -n tee -a /etc/dnf/dnf.conf >/dev/null'
fi

ssh_guest 30 'umask 077; mkdir /home/fedora/agy-box-cli-ci; cat > /home/fedora/agy-box-cli-ci/candidate.rpm' \
  < "$candidate/agy-box-cli.rpm"
# The exact installer is transported unchanged. The disposable setup test
# supplies only synthetic qualification metadata; publication still waits
# for all real full-matrix jobs to complete.
if [[ $suite == setup || $suite == setup-upgrade* || $suite == migration ]]; then
  ssh_guest 30 'umask 077; mkdir /home/fedora/agy-box-cli-ci/bundle; ln /home/fedora/agy-box-cli-ci/candidate.rpm /home/fedora/agy-box-cli-ci/bundle/agy-box-cli.rpm'
  ssh_guest 30 'umask 077; cat > /home/fedora/agy-box-cli-ci/bundle/install.sh' < "$candidate/install.sh"
  ssh_guest 30 'umask 077; cat > /home/fedora/agy-box-cli-ci/bundle/qualification.txt' < "$candidate/qualification.txt"
fi
ssh_guest 30 'umask 077; cat > /home/fedora/agy-box-cli-ci/package_smoke.py' \
  < "$repo/tests/package_smoke.py"

if [[ $suite == upgrade || $suite == setup-upgrade* || $suite == migration ]]; then
  ssh_guest 30 'umask 077; cat > /home/fedora/agy-box-cli-ci/baseline.rpm' \
    < "$baseline/agy-box-cli.rpm"
fi
if [[ $suite == coexistence ]]; then
  # Pin the official immutable desktop RPM and verify its detached signature.
  # It is a test-only dependency, never installed on an operator host.
  mvpn=MullvadVPN-2026.6_x86_64.rpm
  origin=https://github.com/mullvad/mullvadvpn-app/releases/download/2026.6
  curl_secure "$origin/$mvpn" -o "$mvpn"
  curl_secure "$origin/$mvpn.asc" -o "$mvpn.asc"
  printf '%s  %s\n' 7cfdabafc557f155d4488703e242e53f74b91d9dbaacc9296c2cc2be5447bba0 "$mvpn" | sha256sum --check
  curl_secure https://mullvad.net/media/mullvad-code-signing.asc -o mullvad-key.asc
  gpg --batch --homedir "$tmp/gnupg" --import mullvad-key.asc >/dev/null 2>&1
  gpg --batch --homedir "$tmp/gnupg" --export A1198702FC3E0A09A9AE5B75D5A1D4F266DE8DDF > mullvad.gpg
  test -s mullvad.gpg
  gpgv --keyring "$tmp/mullvad.gpg" "$mvpn.asc" "$mvpn"
  ssh_guest 120 'umask 077; cat > /home/fedora/agy-box-cli-ci/mullvad.rpm' < "$mvpn"
fi
if [[ $suite == network || $suite == network-updated || $suite == coexistence || $suite == desktop || $suite == devtools || $suite == lifecycle || $suite == upgrade || $suite == setup || $suite == setup-upgrade* || $suite == migration ]]; then
  for path in "$repo"/tests/integration/*.py "$repo"/tests/integration/*.c; do
    file=$(basename "$path")
    [[ $file =~ ^[a-z0-9_]+\.(py|c)$ ]]
    ssh_guest 30 "umask 077; cat > /home/fedora/agy-box-cli-ci/$file" < "$path"
  done
fi
if [[ $suite == upgrade ]]; then
  ssh_guest 30 'umask 077; mkdir /home/fedora/agy-box-cli-ci/baseline'
  for path in "$repo"/.p16-baseline/tests/integration/*.py "$repo"/.p16-baseline/tests/integration/*.c; do
    file=$(basename "$path")
    [[ $file =~ ^[a-z0-9_]+\.(py|c)$ ]]
    ssh_guest 30 "umask 077; cat > /home/fedora/agy-box-cli-ci/baseline/$file" < "$path"
  done
fi
guest_suite 2400 agy-ci-suite "$GITHUB_SHA" "$rpm_digest" "$suite" "$baseline_sha" "$baseline_digest" "$installer_digest" "$FEDORA_TARGET" <<'GUEST'
set -euo pipefail
. /etc/os-release
test "$ID" = fedora && test "$VERSION_ID" = "$7"
test "$(uname -m)" = x86_64
test "$(getenforce)" = Enforcing
printf 'Fedora=%s kernel=%s SELinux=%s\n' "$VERSION_ID" "$(uname -r)" "$(getenforce)"
systemctl --version | sed -n '1p'
python3 --version
rpm -q kernel-core systemd python3 selinux-policy-targeted
echo "Credential library in the pinned guest before installation:"
rpm -q libsecret.x86_64 || :
rpm=/home/fedora/agy-box-cli-ci/candidate.rpm
printf '%s  %s\n' "$2" "$rpm" | sha256sum --check
audit_window() {
  audit_report() {
    rc=$?
    trap - EXIT
    set +e
    python3 -I /home/fedora/agy-box-cli-ci/audit_ci.py
    audit_rc=$?
    if (( rc != 0 )); then exit "$rc"; fi
    exit "$audit_rc"
  }
  python3 -I /home/fedora/agy-box-cli-ci/audit_ci.py --begin
  trap audit_report EXIT
}
if [[ $3 == setup || $3 == setup-upgrade* || $3 == migration ]]; then
  bundle=/home/fedora/agy-box-cli-ci/bundle
  printf '%s  %s\n' "$6" "$bundle/install.sh" | sha256sum --check
  timeout 600 dnf -y --setopt=install_weak_deps=False --setopt=timeout=30 install audit
  audit_window
  timeout 600 dnf -y --setopt=install_weak_deps=False --setopt=timeout=30 install kwin qt6-qtwayland mesa-dri-drivers openssl
  if [[ $3 == setup-upgrade* || $3 == migration ]]; then
    printf '%s  %s\n' "$5" /home/fedora/agy-box-cli-ci/baseline.rpm | sha256sum --check
    AGY_BOX_CI=1 python3 -I /home/fedora/agy-box-cli-ci/setup_ci.py "$bundle" /home/fedora/agy-box-cli-ci/baseline.rpm "$3"
  else
    AGY_BOX_CI=1 python3 -I /home/fedora/agy-box-cli-ci/setup_ci.py "$bundle"
  fi
  test "$(rpm -q --qf '%{RELEASE}' agy-box-cli)" = "8.$1.fc$VERSION_ID"
  rpm -q libsecret.x86_64 gnome-keyring
  rpm -V agy-box-cli
  printf '%s  %s\n' "$2" "$bundle/agy-box-cli.rpm" | sha256sum --check
  printf '%s  %s\n' "$6" "$bundle/install.sh" | sha256sum --check
  test "$(getenforce)" = Enforcing
  echo "PASS: exact installer and RPM on enforcing Fedora guest"
  exit 0
fi
initial_rpm=$rpm
initial_sha=$1
initial_release=8
initial_dist=$VERSION_ID
if [[ $3 == upgrade ]]; then
  initial_rpm=/home/fedora/agy-box-cli-ci/baseline.rpm
  initial_sha=$4
  initial_release=2
  initial_dist=43
  printf '%s  %s\n' "$5" "$initial_rpm" | sha256sum --check
fi
start=$SECONDS
timeout 600 dnf -y --setopt=install_weak_deps=False --setopt=timeout=30 install "$initial_rpm"
echo "guest_package_install_seconds=$((SECONDS-start))"
rpm -q agy-box-cli python3 systemd libsecret.x86_64 gnome-keyring
start=$SECONDS
AGY_BOX_CI=1 python3 -I /home/fedora/agy-box-cli-ci/package_smoke.py "$initial_sha" "$initial_release" "$initial_dist"
if [[ $3 == network || $3 == network-updated || $3 == coexistence || $3 == desktop || $3 == devtools || $3 == lifecycle || $3 == upgrade ]]; then
  timeout 600 dnf -y --setopt=install_weak_deps=False --setopt=timeout=30 install tcpdump openssl util-linux cronie at btrfs-progs
  if [[ $3 == upgrade ]]; then
    timeout 600 dnf -y --setopt=install_weak_deps=False --setopt=timeout=30 install gnome-keyring-pam nodejs npm python3-pip gcc make policycoreutils
    # The historical manager is the exact P16 RPM, but its stock libsecret
    # has the upstream GnuTLS DH defect. Test live manager migration on a
    # corrected native credential library, not a known defective client.
    # Fresh setup/package suites still require the candidate to resolve the
    # corrected version from the pinned stock Fedora image.
    echo "Historical baseline credential library before fixture preparation:"
    rpm -q libsecret.x86_64
    timeout 600 dnf -y --setopt=install_weak_deps=False --setopt=timeout=30 upgrade libsecret.x86_64
    rpm -q libsecret.x86_64
    python3 -c 'import subprocess; v = subprocess.check_output(["rpm", "-q", "--qf", "%{VERSION}", "libsecret.x86_64"], text=True); assert tuple(map(int, v.split("."))) >= (0, 21, 8, 2)'
  fi
  if [[ $3 == coexistence ]]; then
    printf "%s  %s\n" 7cfdabafc557f155d4488703e242e53f74b91d9dbaacc9296c2cc2be5447bba0 /home/fedora/agy-box-cli-ci/mullvad.rpm | sha256sum --check
    timeout 600 dnf -y --setopt=install_weak_deps=False --setopt=timeout=30 install /home/fedora/agy-box-cli-ci/mullvad.rpm
    rpm -q mullvad-vpn
    systemctl stop mullvad-daemon.service
    export AGY_BOX_MULLVAD_CI=1
  fi
  if [[ $3 == desktop ]]; then
    # A workstation has one persistent host identity. Cloud Base otherwise
    # changes its transient hostname at reboot, triggering Chromium's native
    # other-host profile lock protection. Set the disposable guest's static
    # hostname; never remove a Chromium singleton lock or change its profile.
    hostnamectl set-hostname agy-ci-fedora
    test "$(cat /etc/hostname)" = agy-ci-fedora
    test "$(hostname)" = agy-ci-fedora
    timeout 600 dnf -y --setopt=install_weak_deps=False --setopt=timeout=30 install kwin qt6-qtwayland mesa-dri-drivers waypipe desktop-file-utils gcc pkgconf-pkg-config wayland-devel wl-clipboard python3-pyqt6-base acl
    export AGY_BOX_DESKTOP_CI=1
    rpm -q kwin weston konsole chromium waypipe
    test -x /usr/bin/kwin_wayland
  fi
  if [[ $3 == devtools || $3 == lifecycle ]]; then
    timeout 600 dnf -y --setopt=install_weak_deps=False --setopt=timeout=30 install gcc glibc-static
    rpm -q podman passt crun fuse-overlayfs container-selinux
    export AGY_BOX_DEVTOOLS_CI=1
  fi
  if [[ $3 == lifecycle || $3 == upgrade ]]; then
    export AGY_BOX_LIFECYCLE_CI=1
  fi
  # Observe actual SELinux domain and relevant denial categories even on success.
  timeout 600 dnf -y --setopt=install_weak_deps=False --setopt=timeout=30 install audit
  if [[ $3 == network-updated ]]; then
    timeout 600 dnf -y --refresh --setopt=timeout=30 upgrade selinux-policy selinux-policy-targeted
    timeout 600 dnf -y --setopt=install_weak_deps=False --setopt=timeout=30 install golang
    export AGY_BOX_GO_DNS_CI=1
    export AGY_BOX_CONTENTION_CI=1
  fi
  audit_window
  rpm -q unbound redsocks selinux-policy-targeted systemd
  modprobe wireguard
  if [[ $3 == upgrade ]]; then
    # The upgrade fixture constructs the required genuine P16 state itself.
    # Re-running the old full regression would require known-broken native
    # refresh/removal paths to pass before testing the corrected package.
    AGY_BOX_CI=1 python3 -I /home/fedora/agy-box-cli-ci/lifecycle_ci.py --upgrade "$rpm" "$1" "$2" "$VERSION_ID"
  else
    AGY_BOX_CI=1 python3 -I /home/fedora/agy-box-cli-ci/network_ci.py
    echo "PASS: real network and DNS suite on Fedora enforcing guest"
    if [[ $3 == lifecycle ]]; then
      AGY_BOX_CI=1 python3 -I /home/fedora/agy-box-cli-ci/lifecycle_ci.py --prepare-reboot
    fi
  fi
fi
test "$(rpm -q --qf '%{RELEASE}' agy-box-cli)" = "8.$1.fc$VERSION_ID"
rpm -q libsecret.x86_64
rpm -V agy-box-cli
printf '%s  %s\n' "$2" "$rpm" | sha256sum --check
ls -Zd /etc/agy-box-cli /etc/agy-box-cli/boxes /var/lib/agy-box-cli /run/agy-box-cli
test "$(getenforce)" = Enforcing
echo "guest_package_tests_seconds=$((SECONDS-start))"
echo "PASS: exact RPM installed and exercised on booted Fedora $VERSION_ID, SELinux Enforcing"
GUEST
if [[ $suite == desktop || $suite == lifecycle ]]; then
  before=$(ssh_guest 20 'cat /proc/sys/kernel/random/boot_id')
  [[ $before =~ ^[0-9a-f-]{36}$ ]]
  # SSH may be disconnected by the native reboot request. Success is
  # established independently by the new boot ID and readiness below.
  ssh_guest 20 'sudo -n systemctl reboot --no-block' || :
  deadline=$((SECONDS+600))
  after=
  while :; do
    kill -0 "$pid" 2>/dev/null || { echo "Guest QEMU exited during reboot" >&2; exit 1; }
    if after=$(ssh_guest 8 'cat /proc/sys/kernel/random/boot_id') &&
       [[ $after =~ ^[0-9a-f-]{36}$ && $after != "$before" ]]; then
      break
    fi
    (( SECONDS < deadline )) || { echo "Guest kernel reboot readiness timeout" >&2; exit 1; }
    sleep 2
  done
  echo "PASS: real guest kernel reboot in the same QEMU process and persistent overlay"
  ssh_guest 300 'sudo -n cloud-init status --wait --long'
  guest_suite 900 agy-ci-reboot "$GITHUB_SHA" "$rpm_digest" "$suite" "$FEDORA_TARGET" <<'REBOOT'
set -euo pipefail
. /etc/os-release
test "$ID" = fedora && test "$VERSION_ID" = "$4"
test "$(getenforce)" = Enforcing
audit_report() {
  rc=$?
  trap - EXIT
  set +e
  python3 -I /home/fedora/agy-box-cli-ci/audit_ci.py
  audit_rc=$?
  if (( rc != 0 )); then exit "$rc"; fi
  exit "$audit_rc"
}
python3 -I /home/fedora/agy-box-cli-ci/audit_ci.py --begin
trap audit_report EXIT
printf '%s  %s\n' "$2" /home/fedora/agy-box-cli-ci/candidate.rpm | sha256sum --check
test "$(rpm -q --qf '%{RELEASE}' agy-box-cli)" = "8.$1.fc$VERSION_ID"
rpm -q libsecret.x86_64
rpm -V agy-box-cli
if [[ $3 == desktop ]]; then
  test "$(cat /etc/hostname)" = agy-ci-fedora
  test "$(hostname)" = agy-ci-fedora
  AGY_BOX_CI=1 AGY_BOX_DESKTOP_CI=1 python3 -I /home/fedora/agy-box-cli-ci/desktop_ci.py --reboot
elif [[ $3 == lifecycle ]]; then
  AGY_BOX_CI=1 AGY_BOX_LIFECYCLE_CI=1 python3 -I /home/fedora/agy-box-cli-ci/lifecycle_ci.py --reboot /home/fedora/agy-box-cli-ci/candidate.rpm
else
  exit 2
fi
test "$(getenforce)" = Enforcing
REBOOT
fi
echo "PASS: selected guest checkpoint suite=$suite commit=$GITHUB_SHA rpm_sha256=$rpm_digest accelerator=$accelerator"
