// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// /connect end to end in a real browser (ADR 0008), against the built site
// served by tools/sitepreview with the real _headers:
//   - the fingerprint shown matches; the fragment leaves the address bar;
//   - .crt, .cer and .mobileconfig downloads are byte-correct;
//   - file import works and refuses a file holding a private key;
//   - hostile fragments (XSS names, keys, garbage) render inert;
//   - zero CSP violations, and the wasm is served as application/wasm;
//   - NETWORK CAPTURE: only GETs of a fixed list of same-origin assets
//     without query strings, nothing at all after parsing starts, and no
//     request URL, header or body containing any 16-character piece of the
//     certificate (base64, base64url, hex) or of its fingerprint.
// Usage: node connect.mjs <chromium|firefox|webkit> <base URL> <fixture dir>
import { chromium, firefox, webkit } from 'playwright';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const [engineName, base, fixDir] = process.argv.slice(2);
const engine = { chromium, firefox, webkit }[engineName];
if (!engine || !base || !fixDir) { console.error('usage: node connect.mjs <engine> <base> <fixture dir>'); process.exit(2); }
const fix = JSON.parse(readFileSync(join(fixDir, 'fixture.json'), 'utf8'));
const origin = new URL(base).origin;
const allowed = new Set(['/connect/', '/assets/style.css', '/assets/theme.js', '/connect/wasm_exec.js', '/connect/connect.js', '/connect/connect.wasm']);

const secrets = [fix.derB64, fix.derB64url, fix.sha256hex, fix.sha256hex.toUpperCase(), fix.sha256, fix.sha256.replaceAll(':', '')];
const pieces = new Set();
for (const s of secrets) for (let i = 0; i + 16 <= s.length; i++) pieces.add(s.slice(i, i + 16));

let failed = false;
// A hung browser call must fail the run, not stall CI.
setTimeout(() => {
  console.log(JSON.stringify({ engine: engineName, ok: false, check: 'run finished within 5 minutes' }));
  process.exit(1);
}, 5 * 60 * 1000);
// Some protocol calls have no timeout of their own.
const within = (p, ms) => Promise.race([p, new Promise((resolve) => setTimeout(() => resolve(undefined), ms))]);
const check = (cond, what, detail = '') => {
  console.log(JSON.stringify({ engine: engineName, ok: !!cond, check: what, detail: cond ? undefined : String(detail).slice(0, 300) }));
  if (!cond) failed = true;
};

const browser = await engine.launch({ headless: true });
// Every request any context makes, including service workers and beacons
// sent while a page closes.
const everything = [];
const contexts = [];

// Each scenario gets a fresh browser context, like a link opened anew.
async function open(fragment) {
  const context = await browser.newContext({ acceptDownloads: true });
  contexts.push(context);
  context.on('request', (r) => everything.push(r));
  await context.addInitScript(() => {
    window.__csp = [];
    document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(e.violatedDirective + ' ' + e.blockedURI));
  });
  const page = await context.newPage();
  const log = { requests: [], errors: [], dialogs: 0, parsedAt: -1 };
  page.on('request', (r) => log.requests.push(r));
  page.on('console', (m) => { if (m.type() === 'error') log.errors.push(m.text()); });
  page.on('pageerror', (e) => log.errors.push(String(e)));
  page.on('dialog', async (d) => { log.dialogs++; await d.dismiss(); });
  const resp = await page.goto(base + '/connect/' + fragment, { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => document.documentElement.dataset.state, null, { timeout: 30000 });
  log.parsedAt = log.requests.length;
  return { page, log, resp };
}

async function auditNetwork(log, what) {
  const http = log.requests.filter((r) => /^https?:/.test(r.url()));
  check(http.every((r) => r.method() === 'GET'), `${what}: only GET requests`, http.map((r) => r.method() + ' ' + r.url()));
  check(http.every((r) => new URL(r.url()).origin === origin), `${what}: only same-origin requests`, http.map((r) => r.url()));
  check(http.every((r) => !new URL(r.url()).search && allowed.has(new URL(r.url()).pathname)), `${what}: only the fixed asset list, no query strings`, http.map((r) => r.url()));
  check(log.requests.slice(log.parsedAt).filter((r) => /^https?:/.test(r.url())).length === 0, `${what}: no request after parsing`, log.requests.slice(log.parsedAt).map((r) => r.url()));
  const leaks = [];
  for (const r of log.requests) {
    // The headers the browser put on the request; the raw set when the
    // browser reports it in time (it may never for blob: downloads or
    // closed pages).
    let headers = r.headers();
    if (/^https?:/.test(r.url())) {
      try { headers = (await within(r.allHeaders(), 2000)) || headers; } catch { /* page closed */ }
    }
    const hay = r.url() + JSON.stringify(headers) + (r.postData() || '');
    for (const p of pieces) if (hay.includes(p)) { leaks.push(r.url()); break; }
  }
  check(leaks.length === 0, `${what}: no certificate or fingerprint data in any request`, leaks);
}

// 1. A valid link.
{
  const { page, log, resp } = await open(fix.fragment);
  const h = resp.headers();
  check((h['content-security-policy'] || '').includes("script-src 'self' 'wasm-unsafe-eval'") && !(h['content-security-policy'] || '').includes("'unsafe-eval'"), 'CSP header served, without unsafe-eval', h['content-security-policy']);
  const wasm = log.requests.find((r) => r.url().endsWith('/connect/connect.wasm'));
  const wresp = wasm && await wasm.response();
  check(wresp && wresp.headers()['content-type'] === 'application/wasm', 'wasm served as application/wasm', wresp && wresp.headers()['content-type']);
  check(await page.evaluate(() => document.documentElement.dataset.state) === 'parsed', 'valid link is parsed');
  check(await page.textContent('#fp') === fix.sha256, 'fingerprint matches the server', await page.textContent('#fp'));
  check(await page.evaluate(() => location.hash) === '', 'fragment removed from the address bar', await page.evaluate(() => location.href));
  const want = { '#dl-crt': Buffer.from(fix.pem), '#dl-cer': Buffer.from(fix.derB64, 'base64'), '#dl-mc': Buffer.from(fix.mobileconfig) };
  for (const [sel, bytes] of Object.entries(want)) {
    const [dl] = await Promise.all([page.waitForEvent('download'), page.click(sel)]);
    const got = readFileSync(await dl.path());
    check(Buffer.compare(got, bytes) === 0, `download ${sel} is byte-correct`, `${got.length} vs ${bytes.length} bytes`);
  }
  await page.setInputFiles('#file', join(fixDir, 'root.crt'));
  await page.waitForFunction((fp) => document.getElementById('fp').textContent === fp, fix.sha256);
  check(true, 'file import shows the same fingerprint');
  await page.setInputFiles('#file', join(fixDir, 'withkey.pem'));
  await page.waitForFunction(() => document.documentElement.dataset.state === 'error');
  check((await page.textContent('#error-text')).includes('private key'), 'a file with a private key is refused', await page.textContent('#error-text'));
  check((await page.evaluate(() => window.__csp)).length === 0, 'no CSP violations', await page.evaluate(() => window.__csp));
  check(log.errors.length === 0, 'no console errors', log.errors);
  await page.waitForTimeout(500);
  await auditNetwork(log, 'valid link');
  await page.close();
}

// 2. A root whose name is HTML: shown as text, nothing runs.
{
  const { page, log } = await open(fix.xssFragment);
  check(await page.textContent('#subject') === fix.xssSubject, 'hostile subject shown as plain text', await page.textContent('#subject'));
  check(await page.$('#subject img') === null && log.dialogs === 0, 'hostile subject does not create elements or run script');
  check((await page.evaluate(() => window.__csp)).length === 0, 'no CSP violations (hostile subject)', await page.evaluate(() => window.__csp));
  await auditNetwork(log, 'hostile subject');
  await page.close();
}

// 3. A private key in the link, and malformed links.
for (const [name, frag] of [['private key', fix.keyFragment], ...fix.badFragments.map((f, i) => ['malformed ' + i, f])]) {
  const { page, log } = await open(frag);
  check(await page.evaluate(() => document.documentElement.dataset.state) === 'error', `${name}: refused`);
  check(log.dialogs === 0 && await page.isHidden('#result'), `${name}: nothing shown, nothing run`);
  if (name === 'private key') check((await page.textContent('#error-text')).includes('private key'), 'private key: explained', await page.textContent('#error-text'));
  await page.close();
}

// 4. No link at all, then a link opened in the same tab (only the hash
// changes, the page does not reload): it is read and removed as well, with
// no request.
{
  const { page, log } = await open('');
  check(await page.evaluate(() => document.documentElement.dataset.state) === 'no-link', 'without a link, the page says what to do');
  await page.goto(base + '/connect/' + fix.fragment, { waitUntil: 'commit' });
  await page.waitForFunction(() => document.documentElement.dataset.state === 'parsed');
  check(await page.textContent('#fp') === fix.sha256, 'a link opened in the same tab is read', await page.textContent('#fp'));
  check(await page.evaluate(() => location.hash) === '', 'a link opened in the same tab leaves the address bar', await page.evaluate(() => location.href));
  await page.goto(base + '/connect/' + fix.keyFragment, { waitUntil: 'commit' });
  await page.waitForFunction(() => document.documentElement.dataset.state === 'error');
  check(await page.isHidden('#result'), 'a bad link after a good one hides the previous result');
  await auditNetwork(log, 'same-tab links');
  const sw = await page.evaluate(async () => navigator.serviceWorker ? (await navigator.serviceWorker.getRegistrations()).length : 0);
  check(sw === 0, 'no service worker registered', sw);
  await page.close();
}

// 5. Everything the browser sent, pages closed (beacons on unload count).
await new Promise((r) => setTimeout(r, 1000));
await auditNetwork({ requests: everything, parsedAt: everything.length }, 'whole run');

for (const c of contexts) await within(c.close(), 10000);
await within(browser.close(), 10000);
console.log(JSON.stringify({ engine: engineName, version: browser.version(), result: failed ? 'FAIL' : 'PASS' }));
process.exit(failed ? 1 : 0);
