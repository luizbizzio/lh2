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
The pins are committed (2026-12-02), and CI checks them against a
reproducible build on every push. Publishing `lh-verify-v1` needs no private
key: see [lh-verify.md](lh-verify.md).

## Every release

1. Bump nothing by hand: the version is given to the build.
2. Run the **Release build** workflow (Actions, `workflow_dispatch`) with the
   version, e.g. `2.0.0`, and **attest** checked for a build you will
   release. It:
   - builds the ten binaries reproducibly, then rebuilds and compares;
   - checks the size budget;
   - writes SBOMs and an unsigned `manifest.json`;
   - uploads everything as an artifact;
   - with **attest**, records GitHub Artifact Attestations (build provenance)
     for the binaries, `manifest.json`, the installers and the helpers. These
     are public. It publishes no release.
3. On your machine, at the same commit, rebuild and compare:
   ```
   git checkout <commit> && tools/release/build.sh 2.0.0 /tmp/rel
   diff /tmp/rel/SHA256SUMS <artifact>/SHA256SUMS
   ```
   Identical hashes mean CI built exactly this source.
4. Sign offline (the private key never touches the network):
   ```
   go run ./tools/releasesign sign -key /media/usb-a/local-https-keys/primary.key.age -in /tmp/rel/manifest.json
   go run ./tools/releasesign verify -in /tmp/rel/manifest.json -dir /tmp/rel -all
   ```
   `-dir -all` rehashes the ten binaries on disk against the signed manifest
   and refuses a missing, changed or extra `local-https-*` file. Without
   `-dir` only the signature is checked, and the command says so. This writes `manifest.json.sig` (for OpenSSL, LibreSSL, lh-verify and Go)
   and `manifest.json.sig.p1363` (for Windows .NET).
5. With approval, publish the GitHub release `v2.0.0` with:
   - the ten binaries;
   - `manifest.json`, `manifest.json.sig` and `manifest.json.sig.p1363`;
   - `install.sh` and `install.ps1`;
   - `SHA256SUMS` and the SBOMs.

## Rotation and loss

Installers and binaries trust the keys built into them, and nothing else:
there is no key server and no revocation service. A key stops being trusted
when a release that no longer contains it is installed. The steps below are
tested end to end:
- `TestKeyRotationAndCompromiseRecovery` in `internal/updater`;
- the "recovery" and "rotated" cases of `tests/installer/e2e-linux.sh` and
  `e2e-windows.ps1`.

**Planned rotation**
1. Generate the new pair offline (`keygen -name primary2`).
2. Add its public key to `internal/release/keys` and run `embed`.
3. Ship a release signed with the **current** primary key. Installed copies
   learn the new key from it.
4. Sign the following releases with the new key.
5. In a later release, once the new key is widely installed, remove the old
   public key.

**Primary key lost** (not exposed)
1. Generate a new key.
2. Make a release that trusts the backup and new keys (old primary removed),
   and sign it with the **backup** key.
3. Sign later releases with the new key.

**Primary key exposed (compromised)**
1. Tell users at once, through the repository, the release page and the
   website: no release signed by `47d699dbd433a704` after the date of exposure
   is genuine.
2. Generate a new key offline.
3. Make the recovery release:
   - `internal/release/keys` holds the backup and new keys, and the old
     primary is removed;
   - run `embed`;
   - sign `manifest.json` with the **backup** key.
4. Publish it and ask users to update. From that release on, binaries and
   installers refuse anything signed with the exposed key.
5. **Limit:** a copy that has not updated yet still trusts the exposed key.
   An attacker who also controls the download location (the GitHub releases,
   or the network of a user who skipped HTTPS checks) could serve it a
   release signed with that key until it updates. Update promptly, and keep
   the backup key apart from the primary so that one loss is never both.
6. Replace the backup key too, at the next planned rotation, if there is any
   doubt that it was stored apart.

**Backup key lost or exposed**
1. Generate a new backup key.
2. Ship a release, signed with the primary key, that trusts the primary and
   the new backup key.

## What never happens

- No private key in the repository, in CI secrets or in any test (tests use
  throwaway keys generated at test time).
- `sign` refuses an unencrypted private key unless `-test` is given (CI
  fixtures only).
- Release builds never use the `releasetest` build tag (the build script
  checks this).
