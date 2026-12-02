# Publishing the website (Cloudflare Pages, from GitHub)

The site (`website/` and the `/connect` page) is static. The workflow
`.github/workflows/site.yml` builds it with the project's pinned Go
(`tools/site/build.sh`) and uploads it to Cloudflare Pages. It runs **only when
you start it** and, if you set the environment up that way, only after you
approve it. Nothing else deploys the site: a push to `main` does not.

Why not Cloudflare's own "connect to Git": its build image does not promise Go
1.27.4 (the WebAssembly parser must come from the pinned toolchain), and it
would publish every push to `main` without a decision.

## One-time setup

1. **Cloudflare**, Workers & Pages: create a Pages project by direct upload,
   named `local-https` (an empty first upload is enough).
2. **API token** (My Profile > API Tokens > Create Token): custom, with only
   `Account > Cloudflare Pages > Edit` for your account. Copy the token and
   your Account ID (Workers & Pages overview).
3. **GitHub** (`luizbizzio/lh2` > Settings):
   - Secrets and variables > Actions > New repository secret:
     `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`.
     Paste them there only, never into a chat or a file.
   - Environments > New environment `cloudflare-production` > Required
     reviewers: add yourself. (Every run then waits for your click.)
4. **Domain**: in the Pages project, Custom domains > `local-https.luizbizzio.com`.
   If `luizbizzio.com` is on Cloudflare the DNS record is created for you;
   otherwise add a CNAME to `local-https.pages.dev`.

## Each publication

Actions > "Website (Cloudflare Pages)" > Run workflow (branch `main`; fill
`check_url` with `https://local-https.luizbizzio.com` to also check the
headers afterwards). Approve it when it asks. Run it on a commit whose CI is
green.

## After it

- `curl -sI https://local-https.luizbizzio.com/connect/` shows the
  `Content-Security-Policy` and `Referrer-Policy: no-referrer` headers;
  `/connect/connect.wasm` is `application/wasm` (the workflow checks both).
- Open the link printed by `local-https --connect` and compare the page's
  fingerprint with the terminal's. The page never sends the certificate
  anywhere, but a changed site could lie, which is why the fingerprint must be
  checked against the terminal or the device ([threat model](../security/threat-model.md)).

## Rotating or removing access

Delete the token in Cloudflare and the secrets in GitHub; nothing else holds
the credential. To take the site down, delete the Pages project.
