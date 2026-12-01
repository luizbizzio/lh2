// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// /connect (ADR 0008). Order matters: the parser (connect.wasm) is loaded
// FIRST; after that this page makes no network request at all. The
// certificate comes from location.hash, which browsers never send to the
// server, and the hash is removed from the address bar once read. The DOM
// is only written with textContent and safe attributes, and downloads are
// built locally from Blobs.
'use strict';
(function () {
  const $ = (id) => document.getElementById(id);
  const show = (id) => { $(id).hidden = false; };
  const hide = (id) => { $(id).hidden = true; };
  const urls = [];

  function download(id, data, type) {
    const url = URL.createObjectURL(new Blob([data], { type: type }));
    urls.push(url);
    $(id).setAttribute('href', url);
  }

  function render(res) {
    hide('error');
    hide('no-link');
    urls.splice(0).forEach((u) => URL.revokeObjectURL(u));
    if (!res || !res.ok) {
      hide('result');
      $('error-text').textContent = res && res.error ? res.error : 'unreadable data';
      show('error');
      document.documentElement.dataset.state = 'error';
      return;
    }
    $('fp').textContent = res.sha256;
    $('subject').textContent = res.subject || '(no name)';
    $('org').textContent = res.organization || '(none)';
    $('from').textContent = new Date(res.notBefore).toUTCString();
    $('until').textContent = new Date(res.notAfter).toUTCString();
    download('dl-crt', res.pem, 'application/x-pem-file');
    download('dl-cer', res.der, 'application/pkix-cert');
    download('dl-mc', res.mobileconfig, 'application/x-apple-aspen-config');
    show('result');
    openForThisDevice();
    document.documentElement.dataset.state = 'parsed';
  }

  // Best effort: open the instructions for this device; all stay available.
  function openForThisDevice() {
    const ua = navigator.userAgent;
    let id = null;
    if (/iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) id = 'os-ios';
    else if (/Android/.test(ua)) id = 'os-android';
    else if (/Windows/.test(ua)) id = 'os-windows';
    else if (/Macintosh/.test(ua)) id = 'os-mac';
    else if (/Linux|X11/.test(ua)) id = 'os-linux';
    if (id) $(id).setAttribute('open', '');
    if (/Firefox\//.test(ua)) $('os-firefox').setAttribute('open', '');
  }

  async function start() {
    if (typeof WebAssembly !== 'object' || typeof WebAssembly.instantiateStreaming !== 'function' || typeof Go !== 'function') {
      hide('loading');
      show('old-browser');
      return;
    }
    let api;
    try {
      const go = new Go();
      const r = await WebAssembly.instantiateStreaming(fetch('/connect/connect.wasm'), go.importObject);
      go.run(r.instance); // never resolves: the parser stays loaded
      api = globalThis.localHttpsConnect;
      if (!api) throw new Error('parser not registered');
    } catch (e) {
      hide('loading');
      show('load-error');
      return;
    }
    hide('loading');
    // From here on, nothing is fetched.
    document.documentElement.dataset.ready = '1';
    // Read the link and take it out of the address bar. A second link
    // opened in this tab only changes the hash (no reload), so the same
    // happens on hashchange.
    const readFragment = () => {
      const fragment = location.hash;
      if (fragment.length <= 1) return false;
      history.replaceState(null, '', location.pathname);
      render(api.parseFragment(fragment));
      return true;
    };
    window.addEventListener('hashchange', readFragment);
    if (!readFragment()) {
      show('no-link');
      document.documentElement.dataset.state = 'no-link';
    }
    $('file').addEventListener('change', async (ev) => {
      const f = ev.target.files && ev.target.files[0];
      if (!f) return;
      if (f.size > 16384) {
        render({ ok: false, error: 'the file is too large to be a Root CA certificate' });
        return;
      }
      render(api.parseFile(new Uint8Array(await f.arrayBuffer())));
    });
  }

  document.addEventListener('DOMContentLoaded', start);
})();
