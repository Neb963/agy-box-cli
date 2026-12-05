#!/bin/bash
# Build exactly the checked-out commit and exercise its actual RPM on Fedora.
set -euo pipefail
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted ]]
[[ $GITHUB_SHA =~ ^[0-9a-f]{40}$ ]]
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
output=$(realpath -m "$1")
mkdir -p "$output"
test -z "$(ls -A "$output")"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
base=registry.fedoraproject.org/fedora@sha256:2599a9f8cf9ab948461c9606e1a2e630c159fddcfc8fba92dda6ad9ba1c47dd6
# Pin is the exact Fedora 43 userspace image used in the legacy repository's
# successful 2026-12-02 run 46919224302; the package and application are new.
git archive --format=tar.gz --prefix=agy-box-cli-0.1.0/ "$GITHUB_SHA" > "$tmp/source.tar.gz"
echo "Fedora userspace commit=$GITHUB_SHA base=$base"
start=$SECONDS
for attempt in 1 2 3; do
  if timeout 300 docker pull --platform linux/amd64 "$base" >"$tmp/image-pull.log" 2>&1; then
    cat "$tmp/image-pull.log"
    break
  else
    rc=$?
    cat "$tmp/image-pull.log" >&2
    if (( attempt == 3 )) || ! { (( rc == 124 )) || grep -Eiq 'connection reset by peer|TLS handshake timeout|i/o timeout|connection timed out|unexpected EOF' "$tmp/image-pull.log"; }; then
      exit "$rc"
    fi
    echo "Transient pinned registry transport failure; retry $attempt/2" >&2
    sleep "$((attempt * 3))"
  fi
done
echo "userspace_image_seconds=$((SECONDS-start))"
timeout 1200 docker run --rm --platform linux/amd64 \
  --mount "type=bind,src=$tmp/source.tar.gz,dst=/input.tar.gz,readonly" \
  --mount "type=bind,src=$output,dst=/output" \
  --env "COMMIT_SHA=$GITHUB_SHA" \
  --env "SOURCE_DATE_EPOCH=$(git show -s --format=%ct "$GITHUB_SHA")" \
  "$base" /bin/bash -euc '
    . /etc/os-release
    test "$ID" = fedora && test "$VERSION_ID" = 43
    test "$(uname -m)" = x86_64
    test ! -S /var/run/docker.sock
    start=$SECONDS
    timeout 600 dnf -y --setopt=install_weak_deps=False --setopt=timeout=30 install rpm-build python3-devel systemd-rpm-macros gcc redhat-rpm-config wayland-devel wayland-protocols-devel pkgconf-pkg-config
    echo "userspace_build_dependencies_seconds=$((SECONDS-start))"
    python3 --version
    rpm -q rpm-build python3-devel systemd-rpm-macros
    mkdir -p /tmp/rpmbuild/SOURCES /tmp/source
    cp /input.tar.gz /tmp/rpmbuild/SOURCES/agy-box-cli-0.1.0.tar.gz
    tar -xzf /input.tar.gz -C /tmp/source
    src=/tmp/source/agy-box-cli-0.1.0
    start=$SECONDS
    rpmbuild -bb --define "_topdir /tmp/rpmbuild" --define "commit $COMMIT_SHA" "$src/packaging/agy-box-cli.spec"
    echo "rpm_build_seconds=$((SECONDS-start))"
    set -- /tmp/rpmbuild/RPMS/x86_64/agy-box-cli-0.1.0-5."$COMMIT_SHA".fc43.x86_64.rpm
    test "$#" = 1 && test -f "$1"
    install -m 0644 "$1" /output/agy-box-cli.rpm
    (cd /output && sha256sum agy-box-cli.rpm > agy-box-cli.rpm.sha256)
    start=$SECONDS
    timeout 600 dnf -y --setopt=install_weak_deps=False --setopt=timeout=30 install /output/agy-box-cli.rpm
    echo "rpm_install_seconds=$((SECONDS-start))"
    rpm -q agy-box-cli python3 systemd libsecret.x86_64 gnome-keyring
    rpm -V agy-box-cli
    start=$SECONDS
    cd /
    python3 -I -m unittest discover -s "$src/tests/unit" -p "test_*.py" -v
    AGY_BOX_CI=1 python3 -I "$src/tests/package_smoke.py" "$COMMIT_SHA"
    AGY_BOX_CI=1 AGY_BOX_NEW_WORKSPACE=1 python3 -I "$src/tests/integration/identity_ci.py"
    AGY_BOX_CI=1 python3 -I "$src/tests/network_package.py"
    AGY_BOX_CI=1 python3 -I "$src/tests/integration/credential_ci.py"
    echo "userspace_tests_seconds=$((SECONDS-start))"
    echo "PASS: actual Fedora userspace RPM; no booted host or SELinux claim"
  '
(cd "$output" && sha256sum -c agy-box-cli.rpm.sha256)
python3 scripts/bundle_installer.py install.sh "$output"
(cd "$output" && sha256sum -c install.sh.sha256)
