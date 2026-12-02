# Release signing (maintainer guide)

Installers and `local-https --update` trust a release only if `manifest.json`
is signed by a key built into them. Whoever holds such a key can make every
user's machine run their code as root. That is why the keys stay **offline with
the maintainer** (ADR 0007, decided 2026-12-01): CI builds releases but holds no
key and cannot sign.

Tools: `go run ./tools/releasesign <command>` (Go 1.27.4, the version in
`go.mod`).

## One-time setup: two key pairs

Generate both on a trusted, preferably offline, machine. Store each encrypted
private key on its own removable medium, and each passphrase in your password
manager.

The output folder must exist; existing files are never overwritten.

```
go run ./tools/releasesign keygen -name primary -out /media/usb-a/local-https-keys
go run ./tools/releasesign keygen -name backup  -out /media/usb-b/local-https-keys
```

On Windows (PowerShell), with the two drives as `E:` and `F:`:

```
New-Item -ItemType Directory E:\local-https-keys, F:\local-https-keys
go run ./tools/releasesign keygen -name primary -out E:\local-https-keys
go run ./tools/releasesign keygen -name backup  -out F:\local-https-keys
```

Each command asks for a passphrase of at least 16 characters, twice, without
showing it. Use a different passphrase for each key. It writes
`<name>.key.age` (the private key, age-encrypted) and `<name>.pub.pem`, checks
that the encrypted file opens, and prints the key ID.
- `primary` signs every release.
- `backup` is used only to rotate keys if `primary` is lost or exposed.

Commit the two **public** keys and put them into the installers:

```
cp /media/usb-a/local-https-keys/primary.pub.pem internal/release/keys/
cp /media/usb-b/local-https-keys/backup.pub.pem  internal/release/keys/
go run ./tools/releasesign embed      # updates install.sh and install.ps1
git add internal/release/keys install.sh install.ps1
git commit -m "release: trust the primary and backup release keys"
```

The installer tests do not depend on these keys: they use throwaway keys and
installer copies with no keys.

Publish the key IDs (printed by `keygen`) in the README, so users can check
them by hand. CI fails if the installers and `internal/release/keys` disagree
(`embed -check`).

## One-time: the lh-verify helper release

`install.sh` uses `lh-verify` on hosts without OpenSSL and pins its SHA-256.

```
tools/release/build-helpers.sh /tmp/helpers
go run ./tools/releasesign pins -dir /tmp/helpers -write install.sh
git commit -am "release: pin lh-verify v1"
```

With your approval, publish a GitHub release tagged `lh-verify-v1` with the
eight `lh-verify-*` files. The pins change only when `cmd/lh-verify` or the Go
version changes.

## Every release

1. Bump nothing by hand: the version is given to the build.
2. Run the **Release build** workflow (Actions, `workflow_dispatch`) with the
   version, e.g. `2.0.0`. It:
   - builds the ten binaries reproducibly, then rebuilds and compares;
   - checks the size budget;
   - writes SBOMs and an unsigned `manifest.json`;
   - uploads everything as an artifact. It publishes nothing.
3. On your machine, at the same commit, rebuild and compare:
   ```
   git checkout <commit> && tools/release/build.sh 2.0.0 /tmp/rel
   diff /tmp/rel/SHA256SUMS <artifact>/SHA256SUMS
   ```
   Identical hashes mean CI built exactly this source.
4. Sign offline (the private key never touches the network):
   ```
   go run ./tools/releasesign sign -key /media/usb-a/local-https-keys/primary.key.age -in /tmp/rel/manifest.json
   go run ./tools/releasesign verify -in /tmp/rel/manifest.json
   ```
   This writes `manifest.json.sig` (for OpenSSL, LibreSSL, lh-verify and Go)
   and `manifest.json.sig.p1363` (for Windows .NET).
5. With approval, publish the GitHub release `v2.0.0` with:
   - the ten binaries;
   - `manifest.json`, `manifest.json.sig` and `manifest.json.sig.p1363`;
   - `install.sh` and `install.ps1`;
   - `SHA256SUMS` and the SBOMs.

## Rotation and loss

- **Planned rotation:** generate the new pair, add its public key to
  `internal/release/keys`, run `embed`, and ship a release signed with the
  current key. Remove the old key in a later release, once the new one is
  widely installed.
- **Primary key lost:** sign the next release with `backup`. In that release,
  add a new key and remove `primary`.
- **Primary key exposed:** do the same immediately, and tell users: a
  release signed with the exposed key after the date of exposure must not be
  trusted. Installers and binaries that still trust the exposed key accept
  its signatures until they are updated; there is no revocation service.

## What never happens

- No private key in the repository, in CI secrets or in any test (tests use
  throwaway keys generated at test time).
- `sign` refuses an unencrypted private key unless `-test` is given (CI
  fixtures only).
- Release builds never use the `releasetest` build tag (the build script
  checks this).
