#!/usr/bin/env bash
# Builds the Arch Linux package of a static credgate binary, with nfpm (see mise.toml).
#
#   scripts/package.sh <binary> <output dir>
#
# With CREDGATE_DEV_BUILD set, the package gets the number of commits up to HEAD in its version, so that each build
# is newer than the one before: 0.1.0.dev205.abc1234 (Arch versions can't have + or -). Counting the commits needs
# the whole history, not a shallow clone.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <binary> <output dir>" >&2
  exit 2
fi
binary=$1 out=$2
cd "$(dirname "$0")/.."

# The launch checks only pass for a static binary: refuse to package anything else.
if ! file "${binary}" | grep -q 'static'; then
  echo "${binary} is not statically linked" >&2
  exit 1
fi

stage=target/package
rm -rf "${stage}"
mkdir -p "${stage}" "${out}"
install -m 0755 "${binary}" "${stage}/credgate"

version=$(grep -m1 '^version' Cargo.toml | sed -E 's/.*"(.*)".*/\1/')
if [[ -n "${CREDGATE_DEV_BUILD:-}" ]]; then
  if [[ "$(git rev-parse --is-shallow-repository)" == true ]]; then
    echo "can't count the commits in a shallow clone (fetch-depth: 0)" >&2
    exit 1
  fi
  version="${version}.dev$(git rev-list --count HEAD).$(git rev-parse --short HEAD)"
fi
echo "packaging credgate ${version}"
CREDGATE_ARCH=amd64 CREDGATE_VERSION=${version} nfpm package --config dist/packaging/nfpm.yaml \
  --packager archlinux --target "${out}/credgate-x86_64.pkg.tar.zst"
