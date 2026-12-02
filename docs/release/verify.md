# Verifying a download yourself

The installers do all of this automatically. These steps are for people who
want to check a release by hand before running anything.

Every release has a `manifest.json` listing each binary's name, size and
SHA-256, and a signature of that manifest made with the maintainer's offline
key (`manifest.json.sig`). The public keys that verify it are:

- in the repository, in [`internal/release/keys/`](../../internal/release/keys/);
- at the top of `install.sh` and `install.ps1`;
- built into `local-https` itself, for `--update`.

Check that these copies match. A key published only next to the download
would not prove anything.

| Key | File | SHA-256 of the public key (DER) |
|---|---|---|
| primary | `primary.pub.pem` | `47d699dbd433a70451fe9befb71cf0ef0a46008fa899cda2d35757219540af18` |
| backup | `backup.pub.pem` | `c5cb32e00128b9a60672dabbc2b8c781a9e8eb4f380f1664b290229ae681c81d` |

To compute it for a key file: `openssl pkey -pubin -in primary.pub.pem -outform DER | sha256sum`.
The first 16 hex characters are the key ID that `install.ps1` lists and the
tools print.

## 1. Check the signature of the manifest

With OpenSSL or LibreSSL (Linux, macOS, FreeBSD):

```sh
openssl dgst -sha256 -verify release-key.pub.pem -signature manifest.json.sig manifest.json
```

It must print `Verified OK`.

With PowerShell 7 (Windows, macOS, Linux), using `manifest.json.sig.p1363`
(the same signature in the format .NET expects):

```powershell
$key = [System.Security.Cryptography.ECDsa]::Create()
$key.ImportFromPem((Get-Content release-key.pub.pem -Raw))
$key.VerifyData([IO.File]::ReadAllBytes("manifest.json"), [IO.File]::ReadAllBytes("manifest.json.sig.p1363"), "SHA256")
```

It must print `True`.

## 2. Check the binary against the manifest

```sh
sha256sum local-https-linux-arm64          # or: shasum -a 256 FILE, sha256 FILE
grep '"local-https-linux-arm64"' manifest.json     # one line per file
```

```powershell
(Get-FileHash local-https-windows-amd64.exe -Algorithm SHA256).Hash.ToLower()
```

The SHA-256 and the size must equal the values in the manifest for that file.

## 3. Install

Copy the binary to `/usr/local/sbin/local-https` (Linux, FreeBSD),
`/usr/local/bin/local-https` (macOS) or `C:\Program Files\Local HTTPS\local-https.exe`
(Windows), then run `local-https --install`.

## Optional: build provenance (GitHub Artifact Attestations)

Releases built with attestations also carry a record, signed through
Sigstore, of the GitHub workflow run that built each file. It is an
additional, independent check, not a replacement for the signature above.
With the GitHub CLI:

```sh
gh attestation verify local-https-linux-arm64 --repo luizbizzio/lh2
gh attestation verify lh-verify-linux-amd64 --repo luizbizzio/lh2
```

It must name the repository's "Release build" or "lh-verify helpers build"
workflow. The installers do not depend on it.

## Builds are reproducible

The release workflow builds each binary twice and compares them. Anyone with Go
1.27.4 can rebuild a release from its tag and get the same bytes (see
[signing.md](signing.md) for the exact commands).
