# Final integration into luizbizzio/local-https

How 2.0 moves from `lh2` into the original repository, so that new users get
it from the usual URLs and every 1.x installation can update with its own
`local-https --update`. **Each step that changes the original repository or
publishes something needs the maintainer's approval.** None of it has been
done.

## The order matters

1.x installations learn about new versions from `main/local-https.sh` and then
run `main/install.sh`. The 2.0 `install.sh` downloads the binary from the
**latest GitHub release**. So the signed release must exist **before** `main`
announces 2.0.0, otherwise every 1.x `--update` fails (safely: nothing is
installed, and 1.x stays as it was).

## Checklist

### A. In lh2, before the move

- [ ] Release keys generated offline and committed (public keys only), then
      `releasesign embed` ([signing.md](signing.md)).
- [ ] `lh-verify` pinned (`releasesign pins -write`).
- [ ] Change the distribution repository from `luizbizzio/lh2` to
      `luizbizzio/local-https` in all three places:
      `internal/buildinfo/buildinfo.go` (`DistRepo`), `install.sh`
      (`REPO=`, and the usage comment) and `install.ps1` (`$Repo`).
- [ ] Phones checked ([device-checklist.md](../compatibility/device-checklist.md)).
- [ ] CI and integration green on the final commit.

### B. In the original repository, on a branch (pull request)

- [ ] Bring the 2.0 tree in, preferably with lh2's history (for example
      `git remote add lh2 …` and `git merge --allow-unrelated-histories`), so
      the reasoning behind each change stays traceable.
- [ ] **Replace** the 2657-line `local-https.sh` with lh2's
      [`local-https.sh`](../../local-https.sh) shim (`VERSION="2.0.0"`).
      1.x's updater reads only that line.
- [ ] **Replace** `install.sh` with lh2's (it contains
      `EXPECTED_SHA256_DEFAULT=` and passes `bash -n`, which 1.x's updater
      checks). Add `install.ps1`.
- [ ] **Delete `.github/workflows/update-install-sha.yml`.** It rewrites
      `EXPECTED_SHA256_DEFAULT` in `install.sh` with the hash of
      `local-https.sh` on every push. In 2.0 that variable pins
      `manifest.json`, so the workflow would make every installation fail.
- [ ] Keep `LICENSE` (same MPL-2.0 text), `CODE_OF_CONDUCT.md` and
      `CONTRIBUTING.md` (update its build instructions to `go test ./...`).
      Replace `README.md` and `SECURITY.md` with lh2's.
- [ ] Decide about `legacy/` (pre-1.0 `pihole-https`): keep it as is, or remove
      it and keep the detection notes in the audit.
- [ ] Update `.github/dependabot.yml` for Go modules and GitHub Actions, and
      add lh2's workflows. Check that branch protection requires CI.
- [ ] Do not merge yet.

### C. Release (with approval)

- [ ] Publish the `lh-verify-v1` release in the original repository.
- [ ] Run the release workflow for `2.0.0` from the pull request branch.
      Rebuild locally and compare `SHA256SUMS`, sign `manifest.json` with the
      offline key, verify, and publish release `v2.0.0` with all assets
      (binaries, `manifest.json`, both signatures, installers, SBOMs,
      `SHA256SUMS`).
- [ ] From a clean machine, check that
      `curl -fsSL https://github.com/luizbizzio/local-https/releases/latest/download/install.sh | sh`
      installs and verifies.

### D. Switch 1.x users over

- [ ] Merge the pull request. From then on, `main/local-https.sh` says 2.0.0
      and 1.x's `--update` installs the signed release. This is the path tested
      by `tests/integration/migration-v1-update.sh`.
- [ ] On a 1.x test machine: `sudo local-https --update`, then
      `local-https --version` (must be 2.0.0) and `sudo local-https --doctor`.
- [ ] The old quick-install URL
      `https://raw.githubusercontent.com/luizbizzio/local-https/main/install.sh`
      keeps working: it is now the 2.0 installer.

### E. Afterwards (each optional, with approval)

- [ ] Website: deploy `tools/site/build.sh` output to Cloudflare Pages at
      `local-https.luizbizzio.com` (the `_headers` file sets the CSP).
- [ ] Docker: push the multi-architecture image, then put its name on the
      install page and in the README (they now say `IMAGE`).
- [ ] Announce: release notes with the upgrade summary from
      [from-1.x.md](../migration/from-1.x.md), and point users to
      `local-https --connect`.

## If something goes wrong

- **Release broken after the merge.** Revert `local-https.sh` on `main` to a
  `VERSION` that 1.x already has (1.1.2). 1.x installations then see nothing
  newer and stay as they are. Installed 2.0 copies keep working; publish a
  fixed release for them.
- **Signing key lost or exposed.** Follow the rotation steps in
  [signing.md](signing.md). The backup key exists for this.
