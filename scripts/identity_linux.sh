#!/bin/bash
# Actual UID/ACL/sudo authorization on a disposable GitHub-hosted Linux runner.
set -euo pipefail
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted ]]
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
sudo apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 -o APT::Update::Error-Mode=any update
sudo apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 install -y --no-install-recommends acl sudo passwd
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
