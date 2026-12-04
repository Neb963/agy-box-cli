#!/bin/bash
# Actual UID/ACL/sudo authorization on a disposable GitHub-hosted Linux runner.
set -euo pipefail
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted ]]
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
sudo apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 -o APT::Update::Error-Mode=any update
sudo apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 install -y --no-install-recommends acl sudo passwd nftables python3-venv python3-pip
if ! command -v npm >/dev/null || ! command -v node >/dev/null; then
  sudo apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=20 install -y --no-install-recommends nodejs npm
fi
# GitHub's Ubuntu 24.04 image has shipped /etc/sudoers.d/runner with
# non-0440 mode (run 15). Tighten only this known regular root-owned
# fixture file on the disposable hosted runner; never edit its contents.
if sudo test -e /etc/sudoers.d/runner; then
  sudo test -f /etc/sudoers.d/runner
  sudo test ! -L /etc/sudoers.d/runner
  test "$(sudo stat -c '%u:%g:%h' /etc/sudoers.d/runner)" = "0:0:1"
  mode=$(sudo stat -c '%a' /etc/sudoers.d/runner)
  [[ $mode =~ ^[0-7]{3}$ ]]
  (( (8#$mode & 8#022) == 0 ))
  if [[ $mode != 440 ]]; then
    echo "Tightening disposable runner sudoers file mode $mode to 0440"
    sudo chmod 0440 /etc/sudoers.d/runner
  fi
fi
sudo /usr/sbin/visudo -c
site=$(/usr/bin/python3 -I -c 'import sysconfig; print(sysconfig.get_path("purelib"))')
[[ $site = /usr/local/lib/python*/dist-packages || $site = /usr/lib/python*/site-packages ]]
test ! -e "$site/agy_box_cli"
test ! -e /usr/bin/agy-box-cli
test ! -e /usr/libexec/agy-box-cli-launch
test ! -e /etc/agy-box-cli
test ! -e /run/agy-box-cli
test ! -e /var/lib/agy-box-cli
sudo install -d -m 0755 "$site/agy_box_cli"
sudo install -m 0644 agy_box_cli/*.py "$site/agy_box_cli/"
sudo install -D -m 0755 bin/agy-box-cli /usr/bin/agy-box-cli
sudo install -D -m 0755 bin/agy-box-cli-launch /usr/libexec/agy-box-cli-launch
sudo install -d -m 0700 /etc/agy-box-cli /etc/agy-box-cli/boxes /run/agy-box-cli /var/lib/agy-box-cli
sudo env AGY_BOX_CI=1 /usr/bin/python3 -I tests/integration/identity_ci.py
