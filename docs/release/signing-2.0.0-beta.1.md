# Signing and publishing 2.0.0-beta.1 (maintainer steps)

Everything before step 3 is already prepared and unsigned. **Steps 3 and 6
need you**: the private key and the publication. Nothing here is automatic.
General background: [signing.md](signing.md).

Replace `STAGE` with the staging folder (`dist/release-2.0.0-beta.1`) and
`COMMIT` with the commit printed in `STAGE/COMMIT.txt`.

## 1. Check what was prepared

```
cd STAGE
sha256sum -c SHA256SUMS            # every file matches
cat COMMIT.txt                     # the commit the binaries were built from
cat COMPARISON.txt                 # local build == CI build (identical SHA256SUMS)
```

The manifest at this point is **unsigned**. Do not upload it as it is.

## 2. Look at the manifest

```
cat manifest.json
```

It must say version `2.0.0-beta.1`, product `local-https` and list **ten**
binaries (step 4 rehashes every one of them against the signed manifest).

## 3. Sign offline (needs the private key)

1. Disconnect the computer from the network if you can.
2. Plug in the USB stick with the primary key (`primary.key.age`). The
   passphrase is typed into the program only, never into a chat or a file.
3. From the repository checked out at `COMMIT`:

```
git checkout COMMIT
go run ./tools/releasesign sign -key /media/usb-a/local-https-keys/primary.key.age -in STAGE/manifest.json
```

This writes `manifest.json.sig` and `manifest.json.sig.p1363` next to it.
Unplug the stick and put it away.

## 4. Verify the signature and every binary

Run this from the current `main` (it checks files; the binaries are not
rebuilt, so the checkout does not matter, and `main` has the SBOM fix of the
`-all` check that `COMMIT` lacks):

```
go run ./tools/releasesign verify -in STAGE/manifest.json -dir STAGE -all
```

It must print `OK 47d699dbd433a704 (signature; 10 binaries ... match the manifest)`.
A second check with another tool (OpenSSL), using the public key in the
repository:

```
openssl dgst -sha256 -verify internal/release/keys/primary.pub.pem -signature STAGE/manifest.json.sig STAGE/manifest.json
```

It must print `Verified OK`. If either check fails, stop and do not publish.

## 5. What goes into the release

From `STAGE`: the ten `local-https-*` binaries, `manifest.json`,
`manifest.json.sig`, `manifest.json.sig.p1363`, `install.sh`, `install.ps1`,
`SHA256SUMS`, and the `*.cdx.json` SBOMs. Notes: `RELEASE-NOTES.md` (same
folder). The helper files stay in the separate `lh-verify-v1` release.

## 6. Publish (only with your approval)

A pre-release, so GitHub's "latest" never points to it (1.x and 2.0 installs
look at the latest release and at the original repository):

```
git tag -s v2.0.0-beta.1 COMMIT        # or an unsigned tag: git tag v2.0.0-beta.1 COMMIT
git push origin v2.0.0-beta.1
gh release create v2.0.0-beta.1 --repo luizbizzio/lh2 --target COMMIT --prerelease \
  --title "Local HTTPS 2.0.0-beta.1" --notes-file STAGE/RELEASE-NOTES.md \
  STAGE/local-https-* STAGE/manifest.json STAGE/manifest.json.sig STAGE/manifest.json.sig.p1363 \
  STAGE/install.sh STAGE/install.ps1 STAGE/SHA256SUMS
```

(Check the glob does not pick up files that are not meant to be uploaded.)

## 7. After publishing

1. Download the release again into an empty folder and run `sha256sum -c
   SHA256SUMS` and step 4 on it.
2. On a disposable VM: install it with the command in the release notes, and
   `local-https --version` must say `2.0.0-beta.1`.
3. Confirm nobody is moved to it:
   - `curl -fsSL -o /dev/null -w '%{url_effective}\n' -L https://github.com/luizbizzio/lh2/releases/latest/download/manifest.json`
     must **not** end in `v2.0.0-beta.1` (it still points to `lh-verify-v1`
     and fails closed, as documented);
   - the installer without a version must stop with "no manifest" or "is a
     pre-release", and install nothing;
   - the original repository `luizbizzio/local-https` has not changed.
4. If anything is wrong: `gh release delete v2.0.0-beta.1 --cleanup-tag`
   (only with your approval), fix, and publish a new beta number. Never
   replace files under the same version.
