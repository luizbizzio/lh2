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

// Each case runs against the critical (844x) and the non-critical (845x)
// name-constraint variant served by tools/nctest.
const baseCases = [
  { name: 'good', host: 'pi.hole', port: 1, expect: 'accept' },
  { name: 'good-ip4', host: '192.168.250.1', port: 1, expect: 'accept', localIP: true },
  { name: 'ctrl', host: 'pi.hole', port: 2, expect: 'accept' },
  { name: 'dns', host: 'bank.example.com', port: 3, expect: 'reject' },
  { name: 'ip4', host: '127.0.0.2', port: 4, expect: 'reject' },
  { name: 'ip6', host: '[::1]', port: 5, expect: 'reject' },
];
const cases = [];
for (const [variant, base] of [['critical', 8440], ['noncritical', 8450]]) {
  for (const c of baseCases) cases.push({ ...c, variant, url: 'https://' + c.host + ':' + (base + c.port) + '/' });
}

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
  let outcome, detail = '';
  // A navigation that fails without a certificate error (WebKit sometimes
  // reports "Operation was cancelled") is retried in a fresh context; the
  // request-failure text, where WebKit reports the TLS error, is checked
  // too. Only certificate errors count as rejections.
  for (let attempt = 1; attempt <= 5; attempt++) {
    const ctx = attempt === 1 || profile ? context : await browser.newContext();
    const page = await ctx.newPage();
    let failText = '';
    page.on('requestfailed', (r) => { if (r.url() === c.url) failText = r.failure()?.errorText ?? ''; });
    try {
      const resp = await page.goto(c.url, { timeout: 20000 });
      const body = await page.textContent('body');
      outcome = body && body.startsWith('ok-') ? 'accept' : 'reject';
      detail = 'HTTP ' + resp?.status() + ' ' + body;
    } catch (e) {
      detail = String(e.message).split('\n')[0];
      if (failText && !detail.includes(failText)) detail += ' [request failed: ' + failText + ']';
      // Anything other than a certificate error (connection refused, DNS
      // failure, timeout) means the setup is broken and must not be
      // mistaken for enforcement.
      outcome = /CERT|SEC_ERROR|SSL_ERROR|MOZILLA_PKIX|certificate/i.test(detail) ? 'reject' : 'error';
    }
    await page.close();
    if (ctx !== context) await ctx.close();
    if (outcome !== 'error') break;
    await new Promise((r) => setTimeout(r, 1000));
  }
  const ok = outcome === c.expect;
  failed ||= !ok;
  console.log(JSON.stringify({ browser: engineName, channel: channel ?? null, version, variant: c.variant, case: c.name, expect: c.expect, outcome, ok, detail }));
}
await context.close();
if (browser) await browser.close();
process.exit(failed ? 1 : 0);
