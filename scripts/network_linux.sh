#!/bin/bash
# Actual kernel networking in a disposable GitHub-hosted runner.
set -euo pipefail
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted ]]
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
# GitHub-hosted runner images may make /usr/local/bin world-writable.
# P08 requires a genuinely trusted shared executable ancestry. Correct only
# these known root-owned directories on the disposable runner, not production.
for directory in /usr/local /usr/local/bin; do
  sudo test -d "$directory"
  sudo test ! -L "$directory"
  test "$(sudo stat -c '%u:%g' "$directory")" = "0:0"
  mode=$(sudo stat -c '%a' "$directory")
  [[ $mode =~ ^[0-7]{3}$ ]]
  if (( (8#$mode & 8#022) != 0 )); then
    [[ $mode == 775 || $mode == 777 ]]
    echo "Tightening disposable runner $directory mode $mode to 0755"
    sudo chmod 0755 "$directory"
  fi
done
sudo apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 -o APT::Update::Error-Mode=any update
sudo apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 install -y --no-install-recommends iproute2 wireguard-tools nftables conntrack redsocks tcpdump passwd unbound openssl ca-certificates acl sudo uidmap cron at dbus python3-dbus gnome-keyring gcr libsecret-tools libpam-gnome-keyring python3-venv python3-pip gh git btrfs-progs podman passt crun fuse-overlayfs slirp4netns gcc libc6-dev
if ! command -v npm >/dev/null || ! command -v node >/dev/null; then
  sudo apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=20 install -y --no-install-recommends nodejs npm
fi
sudo modprobe wireguard
# Match the identity fixture's narrowly scoped hosted sudoers mode correction.
if sudo test -e /etc/sudoers.d/runner; then
  sudo test -f /etc/sudoers.d/runner
  sudo test ! -L /etc/sudoers.d/runner
  test "$(sudo stat -c '%u:%g:%h' /etc/sudoers.d/runner)" = "0:0:1"
  mode=$(sudo stat -c '%a' /etc/sudoers.d/runner)
  [[ $mode =~ ^[0-7]{3}$ ]]
  (( (8#$mode & 8#022) == 0 ))
  if [[ $mode != 440 ]]; then sudo chmod 0440 /etc/sudoers.d/runner; fi
fi
sudo /usr/sbin/visudo -c
site=$(/usr/bin/python3 -I -c 'import sysconfig; print(sysconfig.get_path("purelib"))')
[[ $site = /usr/local/lib/python*/dist-packages || $site = /usr/lib/python*/site-packages ]]
test ! -e "$site/agy_box_cli"
test ! -e /etc/agy-box-cli
test ! -e /run/agy-box-cli
test ! -e /var/lib/agy-box-cli
sudo install -d -m 0755 "$site/agy_box_cli"
sudo install -m 0644 agy_box_cli/*.py "$site/agy_box_cli/"
sudo install -D -m 0755 bin/agy-box-cli /usr/bin/agy-box-cli
sudo install -D -m 0755 bin/agy-box-cli-launch /usr/libexec/agy-box-cli-launch
sudo install -D -m 0755 bin/chromium /usr/libexec/agy-box-cli/bin/chromium
sudo install -D -m 0755 bin/agy /usr/libexec/agy-box-cli/bin/agy
sudo install -D -m 0644 packaging/shell.bashrc /usr/libexec/agy-box-cli/shell.bashrc
for purpose in shell auth inspect transfer diagnostic keyring bus; do
  sudo install -D -m 0644 packaging/workload-stop.conf \
    "/usr/lib/systemd/system/agy-box-cli-$purpose-.service.d/90-agy-workload-stop.conf"
done
sudo systemctl daemon-reload
sudo ln -s chromium /usr/libexec/agy-box-cli/bin/chromium-browser
sudo install -d -m 0700 /etc/agy-box-cli /etc/agy-box-cli/boxes /run/agy-box-cli /var/lib/agy-box-cli
sudo env AGY_BOX_CI=1 AGY_BOX_DEVTOOLS_CI=1 AGY_BOX_LIFECYCLE_CI=1 AGY_BOX_SCALE_CI=1 \
  /usr/bin/python3 -I tests/integration/network_ci.py
