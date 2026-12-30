# Releasing

## How a release happens

1. Run the **Create a release PR** workflow (Actions, patch / minor / major; `current` for the first release). It
   bumps the version in `Cargo.toml`, regenerates `CHANGELOG.md` with git-cliff from the conventional commits, and
   opens a pull request titled `Release vX.Y.Z` with the release notes as its body.
2. Review and merge it. The **Release** workflow tags the merge commit, creates the GitHub release with the notes,
   and runs Publish.
3. **Publish** builds the static x86_64 binary (musl, with zig and cargo-auditable, which embeds the list of crates
   in it), makes the Arch Linux package, the archive and its SBOM, signs GitHub attestations of their provenance and
   the SBOM, writes `SHA256SUMS` and its GPG signature, and uploads them to the release. It publishes only a tag
   whose commit is on `main`.

Every push to `main` also updates the `latest` pre-release (the **Latest** workflow): the tag moves to the new
commit, the notes list the unreleased changes, and Publish uploads the same files, signed the same way, with the
version marked as a build of main (`0.1.0-dev.30+abc1234`: the commits up to it, and the commit; from
`CREDGATE_VERSION_SUFFIX`). The pre-release is never marked as GitHub's latest release.

Asset names never change, so `https://github.com/nikarh/credgate/releases/latest/download/<name>` always points at
the newest file:

| Asset | Contents |
| --- | --- |
| `credgate-x86_64.pkg.tar.zst` | The Arch Linux package |
| `credgate-x86_64-linux-musl.tar.gz` | The static binary, the unit, the configs, README, changelog and licenses, flat |
| `credgate-x86_64-linux-musl.tar.gz.spdx.json` | The archive's SBOM (SPDX, by Syft) |
| `SHA256SUMS`, `SHA256SUMS.asc` | Checksums of all of the above and their detached GPG signature |

Dependabot proposes an update only once it is a week old, and its pull requests are merged by the **Auto-merge**
workflow once every required check is green, except updates of GitHub Actions, which are merged by hand.

## Credentials

The workflows act with their own `GITHUB_TOKEN`. Publish keeps the tools apart from the credentials, one per job:
the build runs with a read-only token and no secrets; the attestations (GitHub's OIDC token), the signing (the GPG
key and no token, `scripts/sign-release.sh`) and the upload (`contents: write`, gh) each get only what they need.

## The signing key

"credgate releases" (`1EAA484679076B8FA162724330DFFAE965997E1E`, ed25519, until 2029-12-29) is in the maintainer's
GPG keyring, its passphrase in the desktop's Secret Service (`service credgate-release-gpg`). The public key is
[`signing-key.asc`](signing-key.asc). The `release` environment (only `main` and `v*` tags) holds it as
`GPG_PRIVATE_KEY` and `GPG_PASSPHRASE`. To set the secrets again:

```sh
secret-tool lookup service credgate-release-gpg | gh secret set GPG_PASSPHRASE --env release --repo nikarh/credgate
secret-tool lookup service credgate-release-gpg \
  | gpg --batch --pinentry-mode loopback --passphrase-fd 0 --armor \
    --export-secret-keys 1EAA484679076B8FA162724330DFFAE965997E1E \
  | gh secret set GPG_PRIVATE_KEY --env release --repo nikarh/credgate
```
