#!/usr/bin/env bash
# Builds the Arch Linux package of a static credgate binary, with nfpm (see mise.toml).
#
#   scripts/package.sh <binary> <output dir>
#
# With CREDGATE_DEV_BUILD set, the package get a version that sorts by commit time:
# 0.1.0.dev20261102101530.abc1234 (Arch versions can't have + or -).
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
  version="${version}.dev$(date -u -d "@$(git log -1 --format=%ct HEAD)" +%Y%m%d%H%M%S).$(git rev-parse --short HEAD)"
fi
echo "packaging credgate ${version}"
CREDGATE_ARCH=amd64 CREDGATE_VERSION=${version} nfpm package --config dist/packaging/nfpm.yaml \
  --packager archlinux --target "${out}/credgate-x86_64.pkg.tar.zst"
