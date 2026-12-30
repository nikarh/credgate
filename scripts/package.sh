#!/usr/bin/env bash
# Builds the Arch Linux package of a static credgate binary, with nfpm (see mise.toml), and its release archive.
#
#   scripts/package.sh <binary> <output dir>
#
# The version is the binary's own (credgate --version). A build of main (0.1.0-dev.205+abc1234: the commits up to it,
# and the commit) is packaged with that number, so each build of main is newer than the one before, and after the
# release of its base version if that is out already (Cargo.toml keeps it until the next release PR), or before:
# 0.1.0.dev205.abc1234 or 0.1.0dev205.abc1234 (Arch versions can't have + or -).
#
# Outputs credgate-x86_64.pkg.tar.zst, credgate-x86_64-linux-musl.tar.gz, names that don't change between versions,
# and the archive's SBOM, <archive>.spdx.json (needs syft and jq).
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <binary> <output dir>" >&2
  exit 2
fi
binary=$1 out=$2
cd "$(dirname "$0")/.."

# The launch checks only pass for a static binary: refuse to package anything else.
if ! grep -q static < <(file "${binary}"); then
  echo "${binary} is not statically linked" >&2
  exit 1
fi
# What `cargo audit bin` and SBOM scanners read (cargo-auditable).
if ! grep -q ' \.dep-v0 ' < <(readelf -SW "${binary}"); then
  echo "${binary} has no list of its dependencies (build it with cargo auditable)" >&2
  exit 1
fi

stage=target/package
rm -rf "${stage}"
mkdir -p "${stage}" "${out}"
install -m 0755 "${binary}" "${stage}/credgate"

version=$("${stage}/credgate" --version | awk '{print $2}')
if [[ "${version}" =~ ^([0-9]+\.[0-9]+\.[0-9]+)-dev\.([0-9]+)\+([0-9a-f]+)$ ]]; then
  base=${BASH_REMATCH[1]} build="dev${BASH_REMATCH[2]}.${BASH_REMATCH[3]}"
  if git ls-remote --exit-code --tags origin "refs/tags/v${base}" >/dev/null; then
    arch_version="${base}.${build}"
  else
    arch_version="${base}${build}"
  fi
elif [[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  arch_version=${version}
else
  echo "can't package version ${version}" >&2
  exit 1
fi
echo "packaging credgate ${version} as ${arch_version}"
CREDGATE_ARCH=amd64 CREDGATE_VERSION=${arch_version} nfpm package --config dist/packaging/nfpm.yaml \
  --packager archlinux --target "${out}/credgate-x86_64.pkg.tar.zst"

# The archive is flat (no directory). The same bytes for the same binary and commit: owners, order, times and gzip's
# header are fixed.
name=credgate-x86_64-linux-musl.tar.gz
archive=target/archive
rm -rf "${archive}"
mkdir -p "${archive}"
install -m 0755 "${binary}" "${archive}/credgate"
install -m 0644 dist/credgate.service dist/config.toml dist/examples/dev.toml dist/examples/readonly.toml \
  README.md CHANGELOG.md LICENSE-MIT LICENSE-APACHE "${archive}/"
mtime=$(git log -1 --format=%ct 2>/dev/null || echo 0)
mapfile -t files < <(cd "${archive}" && ls)
tar --owner=0 --group=0 --numeric-owner --sort=name --mtime="@${mtime}" -C "${archive}" -cf - "${files[@]}" \
  | gzip -9n >"${out}/${name}"

sbom=${out}/${name}.spdx.json
SYFT_CHECK_FOR_APP_UPDATE=false syft scan -q "${out}/${name}" -o "spdx-json=${sbom}"
jq -e '[.packages[] | select(.name == "credgate")] | length == 1' "${sbom}" >/dev/null \
  || { echo "${sbom} doesn't list the credgate crate" >&2; exit 1; }
