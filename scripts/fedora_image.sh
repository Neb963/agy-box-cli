#!/bin/bash
# Immutable public inputs only. Every guest verifies the signature and pins.
case $FEDORA_TARGET in
  43)
    fedora_image=Fedora-Cloud-Base-Generic-43-1.6.x86_64.qcow2
    fedora_checks=Fedora-Cloud-43-1.6-x86_64-CHECKSUM
    fedora_digest=846574c8a97cd2d8dc1f231062d73107cc85cbbbda56335e264a46e3a6c8ab2f
    fedora_key=C6E7F081CF80E13146676E88829B606631645531 ;;
  44)
    fedora_image=Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2
    fedora_checks=Fedora-Cloud-44-1.7-x86_64-CHECKSUM
    fedora_digest=28680fe5b371a5a82ebf43a31926e086a168e59949d03969c5093e7071f90b7f
    fedora_key=36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6 ;;
  *) return 2 2>/dev/null || exit 2 ;;
esac
fedora_keyfile="fedora${FEDORA_TARGET}.gpg"

curl_secure() {
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 300 --retry 1 "$@"
}

verify_fedora_image() (
  set -euo pipefail
  cd "$1" || exit 1
  check_dir=$(mktemp -d) || exit 1
  trap 'rm -rf -- "$check_dir"' EXIT
  local_primary=$(gpg --batch --homedir "$check_dir" --show-keys --with-colons "$fedora_keyfile" |
    awk -F: '$1 == "pub" { primary=1 } $1 == "fpr" && primary { print $10; primary=0 }') || exit 1
  test "$local_primary" = "$fedora_key" || exit 1
  gpgv --keyring "$(pwd)/$fedora_keyfile" --output "$check_dir/checksums" "$fedora_checks" || exit 1
  sha256sum --check --ignore-missing "$check_dir/checksums" || exit 1
  printf '%s  %s\n' "$fedora_digest" "$fedora_image" | sha256sum --check
)

prepare_fedora_image() (
  set -euo pipefail
  umask 077
  cache_dir=$1
  mkdir -p -- "$cache_dir"
  cache_dir=$(realpath "$cache_dir")
  if [[ -s $cache_dir/$fedora_image && -s $cache_dir/$fedora_checks && -s $cache_dir/$fedora_keyfile ]] &&
     verify_fedora_image "$cache_dir"; then
    echo "Verified cached Fedora image=$fedora_image sha256=$fedora_digest signing_key=$fedora_key"
    exit 0
  fi
  download_dir=$(mktemp -d)
  trap 'rm -rf -- "$download_dir"' EXIT
  cd "$download_dir"
  start=$SECONDS
  for origin in \
    https://download.fedoraproject.org/pub/fedora/linux/releases/"$FEDORA_TARGET"/Cloud/x86_64/images \
    https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/"$FEDORA_TARGET"/Cloud/x86_64/images; do
    if curl_secure "$origin/$fedora_checks" -o "$fedora_checks" &&
       curl_secure "$origin/$fedora_image" -o "$fedora_image"; then
      break
    fi
    rm -f -- "$fedora_checks" "$fedora_image"
  done
  test -s "$fedora_checks" && test -s "$fedora_image"
  echo "guest_image_download_seconds=$((SECONDS-start))"
  start=$SECONDS
  curl_secure https://fedoraproject.org/fedora.gpg -o fedora.gpg
  mkdir -m 0700 gnupg
  gpg --batch --homedir "$download_dir/gnupg" --import fedora.gpg >/dev/null 2>&1
  gpg --batch --homedir "$download_dir/gnupg" --export "$fedora_key" > "$fedora_keyfile"
  verify_fedora_image "$download_dir"
  install -m 0444 -T "$fedora_image" "$cache_dir/$fedora_image"
  install -m 0444 -T "$fedora_checks" "$cache_dir/$fedora_checks"
  install -m 0444 -T "$fedora_keyfile" "$cache_dir/$fedora_keyfile"
  echo "Fedora image=$fedora_image sha256=$fedora_digest signing_key=$fedora_key"
  echo "guest_image_verification_seconds=$((SECONDS-start))"
)

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  test "$#" = 1 || exit 2
  prepare_fedora_image "$1"
fi
