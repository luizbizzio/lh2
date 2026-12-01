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

## Builds are reproducible

The release workflow builds each binary twice and compares them. Anyone with Go
1.27.4 can rebuild a release from its tag and get the same bytes (see
[signing.md](signing.md) for the exact commands).
