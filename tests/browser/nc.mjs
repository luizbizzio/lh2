// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Real-browser name-constraint test (CI only, disposable runners).
// Usage: node nc.mjs <browser> [--channel chrome|msedge] [--profile DIR] [--skip-local-ip]
// Prints one JSON line per case and exits non-zero if a browser accepts
// an out-of-scope certificate or rejects an in-scope one. The in-scope
// cases prove the test root is trusted, so rejections are not trust errors.

import { chromium, firefox, webkit } from 'playwright';

const args = process.argv.slice(2);
const engineName = args[0];
const opt = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : undefined; };
const channel = opt('--channel');
const profile = opt('--profile');
const skipLocalIP = args.includes('--skip-local-ip');
const engines = { chromium, firefox, webkit };
const engine = engines[engineName];
if (!engine) { console.error(`unknown browser ${engineName}`); process.exit(2); }

const cases = [
  { name: 'good', url: 'https://pi.hole:8441/', expect: 'accept' },
  { name: 'good-ip4', url: 'https://192.168.250.1:8441/', expect: 'accept', localIP: true },
  { name: 'ctrl', url: 'https://pi.hole:8442/', expect: 'accept' },
  { name: 'dns', url: 'https://bank.example.com:8443/', expect: 'reject' },
  { name: 'ip4', url: 'https://127.0.0.2:8444/', expect: 'reject' },
  { name: 'ip6', url: 'https://[::1]:8445/', expect: 'reject' },
];

const launchOpts = { headless: true };
if (channel) launchOpts.channel = channel;
let browser, context;
if (profile) {
  context = await engine.launchPersistentContext(profile, launchOpts);
} else {
  browser = await engine.launch(launchOpts);
  context = await browser.newContext();
}
const version = browser ? browser.version() : (context.browser()?.version() ?? 'persistent');
let failed = false;
for (const c of cases) {
  if (c.localIP && skipLocalIP) continue;
  const page = await context.newPage();
  let outcome, detail = '';
  try {
    const resp = await page.goto(c.url, { timeout: 20000 });
    const body = await page.textContent('body');
    outcome = body && body.startsWith('ok-') ? 'accept' : 'reject';
    detail = `HTTP ${resp?.status()} ${body}`;
  } catch (e) {
    detail = String(e.message).split('\n')[0];
    // Only a certificate error counts as a rejection. Anything else
    // (connection refused, DNS failure, timeout) means the test setup is
    // broken and must not be mistaken for enforcement.
    outcome = /CERT|SEC_ERROR|SSL_ERROR|MOZILLA_PKIX|certificate/i.test(detail) ? 'reject' : 'error';
  }
  await page.close();
  const ok = outcome === c.expect;
  failed ||= !ok;
  console.log(JSON.stringify({ browser: engineName, channel: channel ?? null, version, case: c.name, expect: c.expect, outcome, ok, detail }));
}
await context.close();
if (browser) await browser.close();
process.exit(failed ? 1 : 0);
