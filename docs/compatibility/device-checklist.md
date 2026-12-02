# Device checklist: name constraints on phones and tablets

CI covers desktop browsers and the operating-system verifiers on Linux, macOS
and Windows ([name-constraints.md](name-constraints.md)). Phones cannot run in
CI, so this checklist is run by hand. Until a device has a recorded result, the
documentation calls it "untested".

## What you need

- A computer on the same network as the device, with Local HTTPS 2.0 built or
  installed. The self-test does not need root and never uses your real CA.
- A device you are willing to add a test certificate to for a few minutes.

## Start the self-test

```
local-https --selftest-server
```

It prints a page address such as `http://192.168.1.10:9440/`, a fingerprint,
and four HTTPS pages (ports 9441-9444). It creates a **throwaway** test CA that
exists only in memory, valid for 24 hours, and stops after 30 minutes or with
Ctrl+C. Use `--listen <address>` if it picks the wrong network address, and
make sure the device can reach ports 9440-9444 (firewall).

| Page | Intermediate | Expected |
|---|---|---|
| `strict-in-scope` (9441) | critical constraints that include the computer's address | loads |
| `strict-out-of-scope` (9442) | critical constraints that exclude it | refused (certificate error) |
| `compatibility-in-scope` (9443) | non-critical constraints that include it | loads |
| `compatibility-out-of-scope` (9444) | non-critical constraints that exclude it | refused (certificate error) |

The in-scope and out-of-scope pages are built identically except for the
intermediate's permitted address. So a device that loads `*-in-scope` and
refuses `*-out-of-scope` is enforcing name constraints. If a device loads an
out-of-scope page, it does not enforce them in that mode. Record it: that is
exactly what this checklist is for.

## iOS / iPadOS (Safari)

1. In Safari, open the page address and tap **root.cer**. Allow the download.
2. **Settings > General > VPN & Device Management**: install the downloaded
   "Local HTTPS device self-test" profile.
3. Before trusting it: in **VPN & Device Management**, open the installed
   profile, then the certificate's details, and compare its SHA-256
   fingerprint with the one printed on the computer. The page comes over
   plain HTTP, so only this check proves it is the test root. If it differs,
   remove the profile and stop.
4. **Settings > General > About > Certificate Trust Settings**: turn on full
   trust for it.
5. Open the four HTTPS pages. Note "LOADED" or the error Safari shows.
6. Remove it: **Settings > General > VPN & Device Management**, the profile,
   **Remove Profile**.

## Android (Chrome)

1. Open the page address and download **root.cer**.
2. **Settings > Security & privacy > More security settings > Encryption &
   credentials > Install a certificate > CA certificate** (names vary by
   vendor). Select the file and confirm.
3. **Encryption & credentials > User credentials** (or **Trusted credentials >
   User**): open the certificate and compare its SHA-256 fingerprint with the
   one printed on the computer. The page comes over plain HTTP, so only this
   check proves it is the test root. If it differs, remove it now and stop.
4. Open the four HTTPS pages in Chrome. Note "LOADED" or the error
   (`NET::ERR_CERT_INVALID` or similar).
5. Optional: try one app you use with Local HTTPS. Many Android apps ignore
   user-installed CAs, so an app error does not say anything about name
   constraints.
6. Remove it: **Encryption & credentials > User credentials** (or **Trusted
   credentials > User**), the self-test certificate, **Remove**.

## Record the result

Add a row to the device table in [name-constraints.md](name-constraints.md)
(or send it to the maintainer):

| Device | OS version | Browser and version | strict in / out | compatibility in / out | Date |
|---|---|---|---|---|---|
| e.g. iPhone 15 | iOS 26.1 | Safari | loads / refused | loads / refused | 2026-12-02 |

## Safety notes

- The test CA's private key exists only in the self-test process. When it
  stops, nobody holds the key, and the root expires after 24 hours anyway.
  Remove it from the device all the same.
- Never install your real Local HTTPS root this way on a device you do not
  control.
