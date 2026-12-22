/* JWT Studio - app logic */
(function () {
  'use strict';

  const { decodeJwt, signJwt, verifyJwt } = window.JWT;
  const { describe, isTimestampClaim } = window.JWTClaims;
  const I18N = window.I18N;
  const t = (key, vars) => I18N.t(key, vars);

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  /* ---------------- storage (chrome.storage with localStorage fallback) ---------------- */
  const hasChrome = typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local;
  const store = {
    async get(key, fallback) {
      if (hasChrome) {
        const res = await chrome.storage.local.get(key);
        return res[key] === undefined ? fallback : res[key];
      }
      const raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    },
    async set(key, value) {
      if (hasChrome) return chrome.storage.local.set({ [key]: value });
      localStorage.setItem(key, JSON.stringify(value));
    }
  };

  /* ---------------- helpers ---------------- */
  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  const OIDC_CORE_URL = 'https://openid.net/specs/openid-connect-core-1_0.html';
  const OIDC_ANCHORS = {
    '2': '#IDToken',
    '3.1.3.6': '#IDToken',
    '5.1': '#StandardClaims',
    '5.7': '#ClaimStability'
  };

  function makeAnchor(href, text) {
    return '<a href="' + href + '" target="_blank" rel="noopener noreferrer">' + text + '</a>';
  }

  /* Turn RFC / OIDC / ISO references inside a note into clickable links. */
  function linkifyNote(text) {
    if (!text) return '';
    let s = escapeHtml(text);
    const store = [];
    const stash = (html) => {
      store.push(html);
      return '\u0000' + (store.length - 1) + '\u0000';
    };

    // Bracketed RFC references, e.g. [RFC 7519, Section 4.1.3]
    s = s.replace(/\[(RFC\s*(\d+)[^\]]*)\]/g, (m, content, num) => {
      const sec = /Section\s*([0-9.]+)/.exec(content);
      const href = 'https://www.rfc-editor.org/rfc/rfc' + num + (sec ? '#section-' + sec[1] : '');
      return stash(makeAnchor(href, m));
    });

    // Bracketed OpenID Connect references
    s = s.replace(/\[(OpenID Connect[^\]]*)\]/g, (m, content) => {
      let href = OIDC_CORE_URL;
      if (/Front-Channel/i.test(content)) {
        href = 'https://openid.net/specs/openid-connect-frontchannel-1_0.html';
      } else if (/Session Management/i.test(content)) {
        href = 'https://openid.net/specs/openid-connect-session-1_0.html';
      } else {
        const sec = /Section\s*([0-9.]+)/.exec(content);
        if (sec && OIDC_ANCHORS[sec[1]]) href = OIDC_CORE_URL + OIDC_ANCHORS[sec[1]];
      }
      return stash(makeAnchor(href, m));
    });

    // ISO/IEC 29115
    s = s.replace(/\[(?:ISO\/IEC\s*29115|ISO29115)\]/g, (m) =>
      stash(makeAnchor('https://www.iso.org/standard/45138.html', m))
    );

    // Inline RFC references without brackets, e.g. "RFC 5322"
    s = s.replace(/\bRFC\s*(\d+)\b/g, (m, num) =>
      stash(makeAnchor('https://www.rfc-editor.org/rfc/rfc' + num, m))
    );

    s = s.replace(/\u0000(\d+)\u0000/g, (m, i) => store[Number(i)]);
    return s;
  }

  /* ---------------- shared utilities ---------------- */
  function pad2(n) {
    return String(n).padStart(2, '0');
  }

  // Compact summary of a JWK for key listings.
  function keyMeta(k) {
    return [k.kty, k.alg, k.use, k.crv].filter(Boolean).join(' · ');
  }

  // Build a key row (kid + type summary) used by STS and the Verify picker.
  function buildKeyRow(k) {
    const row = document.createElement('div');
    row.className = 'sts-key';
    row.innerHTML = '<span class="sk">' + (k.kid ? escapeHtml(k.kid) : escapeHtml(t('js.noKid'))) + '</span>' +
      '<span class="sv">' + escapeHtml(keyMeta(k)) + '</span>';
    return row;
  }

  // Fetch JSON, preferring a plain CORS request and only requesting a host
  // permission (which triggers a browser prompt) if the fetch itself fails.
  async function fetchJson(url, opts) {
    const options = opts || { headers: { Accept: 'application/json' } };
    let res;
    try {
      res = await fetch(url, options);
    } catch (err) {
      // Likely blocked by CORS or missing host permission - ask and retry once.
      if (!(await requestHostPermission(url))) throw err;
      res = await fetch(url, options);
    }
    if (!res.ok) throw new Error('HTTP ' + res.status + ' ' + res.statusText);
    return res.json();
  }

  // Wire open/close behaviour (overlay click + Escape) for a modal overlay.
  function modalController(selector) {
    const el = $(selector);
    const close = () => el.classList.add('is-hidden');
    const open = () => el.classList.remove('is-hidden');
    el.addEventListener('click', (e) => { if (e.target === el) close(); });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !el.classList.contains('is-hidden')) close();
    });
    return { el, open, close };
  }

  /* ---------------- JWKS cache (issuer -> keys, kid -> key) ---------------- */
  const JWKS_CACHE_KEY = 'jwksCache';
  const jwksByIssuer = new Map();
  const jwksByKid = new Map();
  const pemByKeyId = new Map();

  function indexJwks(keys) {
    (keys || []).forEach((k) => { if (k && k.kid) jwksByKid.set(k.kid, k); });
  }

  async function loadJwksCache() {
    const data = await store.get(JWKS_CACHE_KEY, {});
    Object.keys(data || {}).forEach((iss) => {
      const keys = data[iss];
      if (Array.isArray(keys) && keys.length) {
        jwksByIssuer.set(iss, keys);
        indexJwks(keys);
      }
    });
  }

  async function cacheJwks(issuer, keys) {
    if (!Array.isArray(keys) || !keys.length) return;
    indexJwks(keys);
    if (!issuer) return;
    jwksByIssuer.set(issuer, keys);
    const obj = {};
    jwksByIssuer.forEach((v, k) => { obj[k] = v; });
    await store.set(JWKS_CACHE_KEY, obj);
  }

  async function pemForJwk(jwk) {
    if (!jwk) return null;
    const cacheKey = jwk.kid || JSON.stringify(jwk);
    if (pemByKeyId.has(cacheKey)) return pemByKeyId.get(cacheKey);
    const pem = await jwkToPem(jwk);
    pemByKeyId.set(cacheKey, pem);
    return pem;
  }

  function highlightJson(obj) {
    const json = JSON.stringify(obj, null, 2);
    return escapeHtml(json).replace(
      /("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false)\b|\bnull\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g,
      (match) => {
        let cls = 'tok-num';
        if (/^"/.test(match)) {
          cls = /:$/.test(match) ? 'tok-key' : 'tok-str';
        } else if (/true|false/.test(match)) {
          cls = 'tok-bool';
        } else if (/null/.test(match)) {
          cls = 'tok-null';
        }
        return '<span class="' + cls + '">' + match + '</span>';
      }
    );
  }

  function fmtTime(seconds) {
    const d = new Date(seconds * 1000);
    if (isNaN(d.getTime())) return String(seconds);
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) +
      ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  function tzOffset(ms) {
    const off = -new Date(ms).getTimezoneOffset();
    const sign = off >= 0 ? '+' : '-';
    const abs = Math.abs(off);
    return sign + pad2(Math.floor(abs / 60)) + ':' + pad2(abs % 60);
  }

  function relative(seconds) {
    const diff = seconds * 1000 - Date.now();
    const abs = Math.abs(diff);
    const units = [
      ['day', 86400000], ['hour', 3600000], ['minute', 60000], ['second', 1000]
    ];
    for (const [name, ms] of units) {
      if (abs >= ms || name === 'second') {
        const val = Math.round(abs / ms);
        const unit = t('time.' + name + (val === 1 ? '' : 'Plural'));
        return t(diff >= 0 ? 'js.relativeFuture' : 'js.relativePast', { value: val, unit: unit });
      }
    }
    return '';
  }

  let toastTimer;
  function toast(msg, type) {
    const el = $('#toast');
    el.textContent = msg;
    el.className = 'toast show ' + (type || '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.className = 'toast ' + (type || ''); }, 1900);
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      toast(t('js.copied'), 'ok');
    } catch (e) {
      toast(t('js.copyFailed'), 'error');
    }
  }

  function valuePreview(v) {
    if (Array.isArray(v)) return v.length ? v.join(', ') : t('js.emptyArray');
    if (v && typeof v === 'object') return JSON.stringify(v);
    return String(v);
  }

  function renderClaims(container, obj) {
    container.innerHTML = '';
    if (!obj || typeof obj !== 'object') return;
    const entries = Object.entries(obj);
    if (!entries.length) return;
    for (const [key, value] of entries) {
      const row = document.createElement('div');
      row.className = 'claim';
      const desc = describe(key);
      let valueHtml = '<b>' + escapeHtml(valuePreview(value)) + '</b>';
      if (isTimestampClaim(key) && typeof value === 'number') {
        valueHtml += ' <span class="ctime">' + escapeHtml(fmtTime(value)) + ' (' + escapeHtml(relative(value)) + ')</span>';
      }
      if (desc) valueHtml += '<span class="note">' + linkifyNote(desc) + '</span>';
      row.innerHTML = '<span class="ck">' + escapeHtml(key) + '</span><span class="cv">' + valueHtml + '</span>';
      container.appendChild(row);
    }
  }

  /* ---------------- tabs ---------------- */
  const TABS = ['decode', 'encode', 'verify', 'sts', 'keys', 'history'];

  function tabFromHash() {
    const name = (location.hash || '').replace(/^#/, '').toLowerCase();
    return TABS.indexOf(name) !== -1 ? name : 'decode';
  }

  function activateTab(name) {
    if (TABS.indexOf(name) === -1) name = 'decode';
    $$('.tab').forEach((t) => t.classList.toggle('active', t.dataset.tab === name));
    $$('.panel').forEach((p) => p.classList.toggle('active', p.id === 'panel-' + name));
    if (name === 'history') renderHistory();
    if (name === 'keys') renderKeysStore();
    if (name === 'sts') renderSts();
  }

  function goToTab(name) {
    if (TABS.indexOf(name) === -1) name = 'decode';
    activateTab(name);
    if (location.hash !== '#' + name) location.hash = name;
  }

  $$('.tab').forEach((t) => t.addEventListener('click', () => goToTab(t.dataset.tab)));
  window.addEventListener('hashchange', () => activateTab(tabFromHash()));

  /* ---------------- decode ---------------- */
  const decodeInput = $('#decode-input');
  const decodeStatus = $('#decode-status');
  const decodeHighlight = $('#decode-highlight');
  const headerJson = $('#header-json');
  const payloadJson = $('#payload-json');
  const signatureOut = $('#signature-out');
  const headerClaims = $('#header-claims');
  const payloadClaims = $('#payload-claims');
  const headerAlg = $('#header-alg');

  let decodeTimer;

  function autoResizeField(el) {
    el.style.height = 'auto';
    el.style.height = (el.scrollHeight + 2) + 'px';
  }

  function renderTokenHighlightInto(text, el) {
    if (!text) { el.innerHTML = ''; return; }
    const parts = text.split('.');
    const classes = ['tok-seg-header', 'tok-seg-payload', 'tok-seg-signature'];
    let html = '';
    parts.forEach((part, i) => {
      if (i > 0) html += '<span class="tok-seg-dot">.</span>';
      const cls = classes[i];
      html += cls ? '<span class="' + cls + '">' + escapeHtml(part) + '</span>' : escapeHtml(part);
    });
    el.innerHTML = html;
  }

  function clearDecoded() {
    headerJson.innerHTML = '';
    payloadJson.innerHTML = '';
    signatureOut.textContent = '';
    headerClaims.innerHTML = '';
    payloadClaims.innerHTML = '';
    headerAlg.textContent = '';
    decodeStatus.textContent = '';
    decodeStatus.className = 'status';
    setVerifyBadge(null);
  }

  function setVerifyBadge(state, text) {
    const el = $('#decode-verify');
    if (!el) return;
    if (!state) {
      el.className = 'verify-pill is-hidden';
      el.textContent = '';
      return;
    }
    el.className = 'verify-pill ' + state;
    el.textContent = text;
  }

  function updateAutoFetchButton(decoded) {
    const btn = $('#verify-auto-fetch');
    if (!btn) return;
    const kid = decoded && decoded.ok && decoded.header && decoded.header.kid;
    btn.classList.toggle('is-hidden', !kid);
    if (kid) btn.title = t('js.autoFetchTitleForKid', { kid: kid });
  }

  function setVerifyBadgeFromResult(decoded, res) {
    if (!(res && res.ok && res.valid)) {
      setVerifyBadge('error', t('js.signatureInvalidShort'));
      return;
    }
    const now = Math.floor(Date.now() / 1000);
    const p = decoded.payload || {};
    if (typeof p.exp === 'number' && p.exp < now) { setVerifyBadge('warn', t('js.expired')); return; }
    if (typeof p.nbf === 'number' && p.nbf > now) { setVerifyBadge('warn', t('js.notYetValid')); return; }
    setVerifyBadge('ok', t('js.signatureValidShort'));
  }

  async function verifyTokenWithJwk(token, jwk) {
    try {
      const pem = await pemForJwk(jwk);
      if (!pem) return null;
      return await verifyJwt(token, pem);
    } catch (e) {
      return null;
    }
  }

  let decodeVerifyTimer;
  function scheduleDecodeVerify(token) {
    clearTimeout(decodeVerifyTimer);
    decodeVerifyTimer = setTimeout(() => autoVerifyFromCache(token), 200);
  }

  // Verify silently using cached JWKS (by kid, else by issuer). No network here.
  async function autoVerifyFromCache(token) {
    if (decodeInput.value.trim() !== token) return;
    const decoded = decodeJwt(token);
    if (!decoded.ok) { setVerifyBadge(null); return; }
    const alg = (decoded.header && decoded.header.alg) || '';
    if (!alg || alg === 'none' || /^HS/i.test(alg)) { setVerifyBadge(null); return; }

    const kid = decoded.header.kid;
    const iss = decoded.payload && decoded.payload.iss;
    let candidates = [];
    if (kid && jwksByKid.has(kid)) candidates = [jwksByKid.get(kid)];
    else if (iss && jwksByIssuer.has(iss)) candidates = jwksByIssuer.get(iss);
    if (!candidates.length) { setVerifyBadge(null); return; }

    for (const k of candidates) {
      const res = await verifyTokenWithJwk(token, k);
      if (decodeInput.value.trim() !== token) return;
      if (!res) continue;
      if (res.ok && res.valid) { setVerifyBadgeFromResult(decoded, res); return; }
      if (kid && k.kid === kid) { setVerifyBadgeFromResult(decoded, res); return; }
    }
    setVerifyBadge(null);
  }

  async function applyJwkToVerify(jwk) {
    let pem;
    try {
      pem = await pemForJwk(jwk);
    } catch (e) {
      toast(t('js.unableUseKey', { message: e.message }), 'error');
      return;
    }
    verifyKey.value = pem;
    autoResizeField(verifyKey);
    toast(t('js.keyLoadedForKid', { kid: jwk.kid || '' }), 'ok');
    if (verifyToken.value.trim()) await runVerification();
  }

  async function lookupCurrentKid() {
    const token = verifyToken.value.trim();
    const decoded = decodeJwt(token);
    if (!decoded || !decoded.ok) { toast(t('js.pasteValidTokenFirst'), 'error'); return; }
    const kid = decoded.header && decoded.header.kid;
    if (!kid) { toast(t('js.tokenNoKid'), 'error'); return; }

    if (jwksByKid.has(kid)) {
      await applyJwkToVerify(jwksByKid.get(kid));
      return;
    }
    const endpoints = await getStsEndpoints();
    if (!endpoints.length) { toast(t('js.noStsEndpoints'), 'error'); return; }
    toast(t('js.lookingUpKid', { kid: kid }), 'ok');

    for (const url of endpoints) {
      try {
        const cfg = await fetchJson(url);
        if (!cfg.jwks_uri) continue;
        const jwks = await fetchJson(cfg.jwks_uri);
        const keys = jwks.keys || [];
        await cacheJwks(cfg.issuer, keys);
        const match = keys.find((k) => k.kid === kid);
        if (match) { await applyJwkToVerify(match); return; }
      } catch (e) { /* try the next endpoint */ }
    }
    toast(t('js.kidNotFound'), 'error');
  }

  function runDecode() {
    const token = decodeInput.value.trim();
    renderTokenHighlightInto(decodeInput.value, decodeHighlight);
    autoResizeField(decodeInput);
    setVerifyBadge(null);
    if (!token) { clearDecoded(); decodeHighlight.innerHTML = ''; return; }
    const decoded = decodeJwt(token);
    if (!decoded.ok) {
      clearDecoded();
      decodeStatus.textContent = decoded.error;
      decodeStatus.className = 'status error';
      return;
    }

    headerJson.innerHTML = highlightJson(decoded.header);
    payloadJson.innerHTML = highlightJson(decoded.payload);
    signatureOut.textContent = decoded.signature || t('js.none');
    headerAlg.textContent = decoded.algorithm || '';

    renderClaims(headerClaims, decoded.header);
    renderClaims(payloadClaims, decoded.payload);

    const now = Math.floor(Date.now() / 1000);
    let msg = t(decoded.signature ? 'js.validStructurePresent' : 'js.validStructureMissing');
    let cls = 'status ok';
    if (typeof decoded.payload.exp === 'number' && decoded.payload.exp < now) {
      msg = t('js.tokenExpired', { time: fmtTime(decoded.payload.exp) });
      cls = 'status warn';
    } else if (typeof decoded.payload.nbf === 'number' && decoded.payload.nbf > now) {
      msg = t('js.tokenNotYetValid');
      cls = 'status warn';
    }
    decodeStatus.className = cls;
    decodeStatus.textContent = msg;

    addHistory(token);
    scheduleDecodeVerify(token);
  }

  decodeInput.addEventListener('input', () => {
    renderTokenHighlightInto(decodeInput.value, decodeHighlight);
    autoResizeField(decodeInput);
    clearTimeout(decodeTimer);
    decodeTimer = setTimeout(runDecode, 220);
  });

  $('#decode-clear').addEventListener('click', () => {
    decodeInput.value = '';
    clearDecoded();
    renderTokenHighlightInto('', decodeHighlight);
    autoResizeField(decodeInput);
  });

  function setupViewToggle(btnSel, claimsEl, jsonEl) {
    const btn = $(btnSel);
    btn.addEventListener('click', () => {
      const showing = !claimsEl.classList.toggle('is-hidden');
      jsonEl.classList.toggle('is-hidden', showing);
      btn.classList.toggle('active', showing);
      btn.setAttribute('aria-expanded', String(showing));
    });
  }
  setupViewToggle('#header-desc-toggle', headerClaims, headerJson);
  setupViewToggle('#payload-desc-toggle', payloadClaims, payloadJson);
  $('#decode-sample').addEventListener('click', () => {
    decodeInput.value = SAMPLE_TOKEN;
    runDecode();
  });
  $('#decode-paste').addEventListener('click', async () => {
    let text;
    try {
      text = await navigator.clipboard.readText();
    } catch (e) {
      toast(t('js.clipboardDenied'), 'error');
      return;
    }
    if (!text) { toast(t('js.clipboardEmpty'), 'error'); return; }
    decodeInput.value = text.trim().replace(/^Bearer\s+/i, '');
    runDecode();
  });

  $('#verify-auto-fetch').addEventListener('click', lookupCurrentKid);

  /* ---------------- copy buttons ---------------- */
  $$('.copy-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = document.getElementById(btn.dataset.copyTarget);
      if (!target) return;
      const text = target.textContent || '';
      if (!text.trim()) { toast(t('js.nothingToCopy'), 'error'); return; }
      copyText(text);
    });
  });

  /* ---------------- encode ---------------- */
  const encodeHeader = $('#encode-header');
  const encodePayload = $('#encode-payload');
  const encodeAlg = $('#encode-alg');
  const encodeKey = $('#encode-key');
  const encodeOutput = $('#encode-output');
  const encodeStatus = $('#encode-status');

  function setEncodeSample() {
    encodeHeader.value = JSON.stringify({ alg: 'HS256', typ: 'JWT' }, null, 2);
    encodePayload.value = JSON.stringify(
      { sub: '1234567890', name: 'John Doe', iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 3600 },
      null, 2
    );
    encodeKey.value = 'your-256-bit-secret';
    encodeAlg.value = 'HS256';
    encodeOutput.textContent = '';
    encodeStatus.textContent = '';
  }

  encodeAlg.addEventListener('change', () => {
    try {
      const header = JSON.parse(encodeHeader.value);
      header.alg = encodeAlg.value;
      encodeHeader.value = JSON.stringify(header, null, 2);
    } catch (e) { /* ignore */ }
  });

  $('#encode-sample').addEventListener('click', setEncodeSample);

  $('#encode-run').addEventListener('click', async () => {
    encodeStatus.className = 'status';
    encodeStatus.textContent = '';
    let header, payload;
    try { header = JSON.parse(encodeHeader.value); }
    catch (e) { encodeStatus.className = 'status error'; encodeStatus.textContent = t('js.headerJsonError', { message: e.message }); return; }
    try { payload = JSON.parse(encodePayload.value); }
    catch (e) { encodeStatus.className = 'status error'; encodeStatus.textContent = t('js.payloadJsonError', { message: e.message }); return; }

    header.alg = encodeAlg.value;
    const key = encodeKey.value;
    if (header.alg !== 'none' && !key) {
      encodeStatus.className = 'status error';
      encodeStatus.textContent = t('js.provideKeyFor', { alg: header.alg });
      return;
    }

    try {
      const token = await signJwt(header, payload, key);
      encodeOutput.textContent = token;
      encodeStatus.className = 'status ok';
      encodeStatus.textContent = t('js.tokenGenerated', { alg: header.alg });
      addHistory(token);
    } catch (e) {
      encodeStatus.className = 'status error';
      encodeStatus.textContent = t('js.signingFailed', { message: e.message });
    }
  });

  /* ---------------- verify ---------------- */
  const verifyToken = $('#verify-token');
  const verifyHighlight = $('#verify-highlight');
  const verifyKey = $('#verify-key');
  const verifyStatus = $('#verify-status');
  const verifyOutput = $('#verify-output');
  const verifyHeaderJson = $('#verify-header-json');
  const verifyHeaderAlg = $('#verify-header-alg');

  function updateVerifyHeader() {
    const token = verifyToken.value.trim();
    const decoded = token ? decodeJwt(token) : null;
    if (decoded && decoded.ok) {
      verifyHeaderJson.innerHTML = highlightJson(decoded.header);
      verifyHeaderAlg.textContent = decoded.algorithm || '';
    } else {
      verifyHeaderJson.innerHTML = '';
      verifyHeaderAlg.textContent = '';
    }
    updateAutoFetchButton(decoded);
  }

  function syncVerifyToken() {
    renderTokenHighlightInto(verifyToken.value, verifyHighlight);
    autoResizeField(verifyToken);
    updateVerifyHeader();
  }

  verifyToken.addEventListener('input', syncVerifyToken);

  verifyKey.addEventListener('input', () => autoResizeField(verifyKey));

  $('#verify-use-decode').addEventListener('click', () => {
    verifyToken.value = decodeInput.value.trim();
    if (!verifyToken.value) {
      toast(t('js.noTokenInDecode'), 'error');
    } else {
      syncVerifyToken();
    }
  });

  $('#verify-paste').addEventListener('click', async () => {
    let text;
    try {
      text = await navigator.clipboard.readText();
    } catch (e) {
      toast(t('js.clipboardDenied'), 'error');
      return;
    }
    if (!text) { toast(t('js.clipboardEmpty'), 'error'); return; }
    verifyToken.value = text.trim().replace(/^Bearer\s+/i, '');
    syncVerifyToken();
  });

  async function runVerification() {
    const token = verifyToken.value.trim();
    verifyOutput.className = 'code';
    if (!token) {
      verifyOutput.textContent = '';
      verifyStatus.className = 'status error';
      verifyStatus.textContent = t('js.pasteTokenToVerify');
      return;
    }
    verifyStatus.className = 'status';
    verifyStatus.textContent = t('js.verifying');
    verifyOutput.textContent = '';
    const res = await verifyJwt(token, verifyKey.value);
    verifyStatus.className = 'status';
    verifyStatus.textContent = '';
    if (res.ok && res.valid) {
      verifyOutput.className = 'code ok';
      verifyOutput.textContent = t('js.signatureValid');
    } else {
      verifyOutput.className = 'code error';
      verifyOutput.textContent = (res.ok && !res.valid) ? t('js.signatureInvalid') : res.reason;
    }
  }

  $('#verify-run').addEventListener('click', runVerification);

  /* ---------------- history ---------------- */
  async function addHistory(token) {
    if (!token) return;
    let list = await store.get('history', []);
    const existing = list.find((t) => t.token === token);
    list = list.filter((t) => t.token !== token);
    list.unshift({ token, time: Date.now(), pinned: existing ? !!existing.pinned : false });
    list = list.slice(0, 20);
    await store.set('history', list);
  }

  const HISTORY_CARET = '<svg class="hcaret" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 6 15 12 9 18"></polyline></svg>';

  let historyQuery = '';

  function historyMatches(item, q) {
    const needle = q.toLowerCase();
    if (item.token.toLowerCase().indexOf(needle) !== -1) return true;
    const d = decodeJwt(item.token);
    if (!d.ok) return false;
    const parts = [];
    [d.header, d.payload].forEach((obj) => {
      Object.keys(obj || {}).forEach((k) => {
        parts.push(k);
        const v = obj[k];
        parts.push(typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v));
      });
    });
    return parts.join(' ').toLowerCase().indexOf(needle) !== -1;
  }

  function appendHistoryGroup(container, label, items) {
    const section = document.createElement('div');
    section.className = 'history-group';
    const head = document.createElement('div');
    head.className = 'history-group-head';
    head.innerHTML = '<span>' + escapeHtml(label) + '</span>' +
      '<span class="hcount">' + items.length + '</span>';
    section.appendChild(head);
    items.forEach((item) => section.appendChild(buildHistoryItem(item)));
    container.appendChild(section);
  }

  async function renderHistory() {
    const all = await store.get('history', []);
    const container = $('#history-list');
    container.innerHTML = '';
    if (!all.length) {
      container.innerHTML = '<div class="empty">' + escapeHtml(t('js.noTokensYet')) + '</div>';
      return;
    }
    const q = historyQuery.trim();
    const list = q ? all.filter((item) => historyMatches(item, q)) : all;
    if (!list.length) {
      container.innerHTML = '<div class="empty">' + escapeHtml(t('js.noMatchingTokens')) + '</div>';
      return;
    }

    const pinned = list.filter((item) => item.pinned);
    if (pinned.length) appendHistoryGroup(container, t('js.pinned'), pinned);

    const rest = list.filter((item) => !item.pinned);
    const groups = [];
    const map = {};
    rest.forEach((item) => {
      const key = dayKey(item.time);
      if (!map[key]) {
        map[key] = { key, time: item.time, items: [] };
        groups.push(map[key]);
      }
      map[key].items.push(item);
    });
    groups.forEach((group) => appendHistoryGroup(container, dayLabel(group.time), group.items));
  }

  function dayKey(ts) {
    const d = new Date(ts);
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate());
  }

  function dayLabel(ts) {
    const key = dayKey(ts);
    if (key === dayKey(Date.now())) return t('js.today');
    if (key === dayKey(Date.now() - 86400000)) return t('js.yesterday');
    return key;
  }

  function buildHistoryItem(item) {
    const decoded = decodeJwt(item.token);
    const row = document.createElement('div');
    row.className = 'history-item';

    const head = document.createElement('div');
    head.className = 'history-head';

    const main = document.createElement('button');
    main.type = 'button';
    main.className = 'hmain';
    main.setAttribute('aria-expanded', 'false');

    let title = item.token.slice(0, 28) + '…';
    if (decoded.ok) {
      const p = decoded.payload || {};
      const names = [p.name, p.unique_name, p.upn, p.preferred_username, p.email].filter(Boolean);
      const uniqueNames = Array.from(new Set(names));
      title = uniqueNames.length
        ? uniqueNames.slice(0, 2).join(' · ')
        : (p.sub || p.appid || p.oid || p.azp || 'JWT');
    }
    const sub = new Date(item.time).toLocaleString();
    main.innerHTML = HISTORY_CARET +
      '<span class="hmain-text">' +
        '<span class="htitle">' + escapeHtml(title) + '</span>' +
        '<span class="hsub">' + escapeHtml(sub) + '</span>' +
      '</span>';

    const pinBtn = document.createElement('button');
    pinBtn.className = 'btn ghost sm';
    pinBtn.textContent = t(item.pinned ? 'js.unpin' : 'js.pin');
    pinBtn.addEventListener('click', async () => {
      const items = await store.get('history', []);
      const found = items.find((t) => t.token === item.token);
      if (found) found.pinned = !found.pinned;
      await store.set('history', items);
      renderHistory();
    });

    const loadBtn = document.createElement('button');
    loadBtn.className = 'btn ghost sm';
    loadBtn.textContent = t('js.load');
    loadBtn.addEventListener('click', () => {
      decodeInput.value = item.token;
      goToTab('decode');
      runDecode();
    });

    const clearBtn = document.createElement('button');
    clearBtn.className = 'btn ghost sm';
    clearBtn.textContent = t('js.delete');
    clearBtn.addEventListener('click', async () => {
      let items = await store.get('history', []);
      items = items.filter((t) => t.token !== item.token);
      await store.set('history', items);
      renderHistory();
      toast(t('js.tokenDeleted'), 'ok');
    });

    head.appendChild(main);
    head.appendChild(pinBtn);
    head.appendChild(loadBtn);
    head.appendChild(clearBtn);

    const details = document.createElement('div');
    details.className = 'hdetails is-hidden';
    details.innerHTML = decoded.ok
      ? '<pre class="code">' + highlightJson(decoded.payload) + '</pre>'
      : '<pre class="code">' + escapeHtml(decoded.error || item.token) + '</pre>';

    main.addEventListener('click', () => {
      const hidden = details.classList.toggle('is-hidden');
      main.classList.toggle('active', !hidden);
      main.setAttribute('aria-expanded', String(!hidden));
    });

    row.appendChild(head);
    row.appendChild(details);
    return row;
  }

  $('#history-clear').addEventListener('click', async () => {
    await store.set('history', []);
    renderHistory();
    toast(t('js.allTokensDeleted'), 'ok');
  });

  $('#history-search').addEventListener('input', (e) => {
    historyQuery = e.target.value;
    renderHistory();
  });

  $('#history-export').addEventListener('click', async () => {
    const list = await store.get('history', []);
    if (!list.length) { toast(t('js.nothingToExport'), 'error'); return; }
    const payload = { exportedAt: new Date().toISOString(), tokens: list };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'jwt-studio-history.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast(t('js.historyExported'), 'ok');
  });

  /* ---------------- STS ---------------- */
  const STS_KEY = 'stsEndpoints';
  const STS_DEFAULTS = [
    'https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration',
    'https://sts.windows.net/microsoft.com/.well-known/openid-configuration',
    'https://accounts.google.com/.well-known/openid-configuration',
    'https://appleid.apple.com/.well-known/openid-configuration'
  ];
  const STS_REMOVED = [
    'https://login.microsoftonline.com/organizations/v2.0/.well-known/openid-configuration',
    'https://login.microsoftonline.com/consumers/v2.0/.well-known/openid-configuration',
    'https://login.salesforce.com/.well-known/openid-configuration',
    'https://www.paypal.com/.well-known/openid-configuration',
    'https://api.login.yahoo.com/.well-known/openid-configuration',
    'https://www.linkedin.com/oauth/.well-known/openid-configuration',
    'https://slack.com/.well-known/openid-configuration'
  ];

  const STS_TTL = 5 * 60 * 1000;
  const stsMetaCache = new Map();
  const stsKeysCache = new Map();

  async function getStsEndpoints() {
    const stored = await store.get(STS_KEY, null);
    const prev = Array.isArray(stored) ? stored : [];
    const userItems = prev.filter((u) =>
      STS_DEFAULTS.indexOf(u) === -1 && STS_REMOVED.indexOf(u) === -1
    ).filter((u, i, arr) => arr.indexOf(u) === i);
    const list = userItems.concat(STS_DEFAULTS);
    if (JSON.stringify(list) !== JSON.stringify(prev)) {
      await store.set(STS_KEY, list);
    }
    return list;
  }

  async function saveStsEndpoints(list) {
    await store.set(STS_KEY, list);
  }

  async function addStsEndpoint(url) {
    const list = await getStsEndpoints();
    if (list.indexOf(url) === -1) {
      list.unshift(url);
      await saveStsEndpoints(list);
    }
    renderSts();
  }

  async function removeStsEndpoint(url) {
    if (STS_DEFAULTS.indexOf(url) !== -1) return;
    let list = await getStsEndpoints();
    list = list.filter((u) => u !== url);
    await saveStsEndpoints(list);
    await clearStsCachesForEndpoint(url);
    renderSts();
  }

  const STS_META_INDEX_KEY = 'stsEndpointMeta';

  function urlHost(u) {
    try { return new URL(u).host; } catch (e) { return ''; }
  }

  async function recordStsEndpointMeta(configUrl, issuer, jwksUri) {
    try {
      const map = await store.get(STS_META_INDEX_KEY, {});
      map[configUrl] = { issuer: issuer || '', jwks_uri: jwksUri || '' };
      await store.set(STS_META_INDEX_KEY, map);
    } catch (e) { /* ignore */ }
  }

  async function clearJwksForIssuer(issuer) {
    const keys = jwksByIssuer.get(issuer) || [];
    keys.forEach((k) => {
      if (k && k.kid) { jwksByKid.delete(k.kid); pemByKeyId.delete(k.kid); }
    });
    jwksByIssuer.delete(issuer);
  }

  // Remove cached metadata / keys / JWKS that belong to a deleted STS endpoint.
  async function clearStsCachesForEndpoint(url) {
    const host = urlHost(url);
    const index = await store.get(STS_META_INDEX_KEY, {});
    const info = index[url];
    delete index[url];
    await store.set(STS_META_INDEX_KEY, index);

    stsMetaCache.delete(url);

    if (info && info.jwks_uri) stsKeysCache.delete(info.jwks_uri);
    if (host) {
      Array.from(stsKeysCache.keys()).forEach((k) => {
        if (urlHost(k) === host) stsKeysCache.delete(k);
      });
    }

    const issuers = new Set();
    if (info && info.issuer) issuers.add(info.issuer);
    if (host) {
      Array.from(jwksByIssuer.keys()).forEach((iss) => {
        if (urlHost(iss) === host) issuers.add(iss);
      });
    }
    for (const iss of issuers) await clearJwksForIssuer(iss);

    if (issuers.size) {
      const obj = {};
      jwksByIssuer.forEach((v, k) => { obj[k] = v; });
      await store.set(JWKS_CACHE_KEY, obj);
    }
  }

  async function renderSts() {
    const list = await getStsEndpoints();
    const container = $('#sts-list');
    container.innerHTML = '';
    if (!list.length) {
      container.innerHTML = '<div class="empty">' + escapeHtml(t('js.noStsEndpointsAdd')) + '</div>';
      return;
    }
    list.forEach((url) => container.appendChild(buildStsItem(url)));
  }

  function buildStsItem(url) {
    const row = document.createElement('div');
    row.className = 'sts-item';

    const head = document.createElement('div');
    head.className = 'sts-head';

    const main = document.createElement('button');
    main.type = 'button';
    main.className = 'hmain';
    main.setAttribute('aria-expanded', 'false');
    main.innerHTML = HISTORY_CARET +
      '<span class="hmain-text"><span class="htitle">' + escapeHtml(url) + '</span></span>';

    const isPreset = STS_DEFAULTS.indexOf(url) !== -1;
    let loaded = false;

    const details = document.createElement('div');
    details.className = 'sts-details is-hidden';
    details.innerHTML = '<div class="sts-meta"></div>';

    async function doLoad(force) {
      loaded = true;
      const target = details.querySelector('.sts-meta');
      target.innerHTML = '<div class="status">' + escapeHtml(t('js.loading')) + '</div>';
      const ok = await fetchStsMetadata(url, target, force);
      if (!ok) loaded = false;
    }

    main.addEventListener('click', () => {
      const hidden = details.classList.toggle('is-hidden');
      main.classList.toggle('active', !hidden);
      main.setAttribute('aria-expanded', String(!hidden));
      if (!hidden && !loaded) doLoad(false);
    });

    head.appendChild(main);
    if (!isPreset) {
      const removeBtn = document.createElement('button');
      removeBtn.className = 'btn ghost sm';
      removeBtn.textContent = t('js.delete');
      removeBtn.addEventListener('click', () => removeStsEndpoint(url));
      head.appendChild(removeBtn);
    }
    row.appendChild(head);
    row.appendChild(details);
    return row;
  }

  async function requestHostPermission(url) {
    if (typeof chrome === 'undefined' || !chrome.permissions) return true;
    try {
      const origin = new URL(url).origin + '/*';
      return await chrome.permissions.request({ origins: [origin] });
    } catch (e) {
      return true;
    }
  }

  function isHttpUrl(v) {
    return typeof v === 'string' && /^https?:\/\//i.test(v);
  }

  function stsValueHtml(value) {
    if (Array.isArray(value)) {
      return value.map((v) => (isHttpUrl(v)
        ? '<a href="' + escapeHtml(v) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(v) + '</a>'
        : escapeHtml(String(v)))).join(', ');
    }
    if (isHttpUrl(value)) {
      return '<a href="' + escapeHtml(value) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(value) + '</a>';
    }
    return escapeHtml(String(value));
  }

  async function fetchStsMetadata(configUrl, target, force) {
    try {
      let data;
      const cached = stsMetaCache.get(configUrl);
      if (!force && cached && (Date.now() - cached.time) < STS_TTL) {
        data = cached.data;
      } else {
        data = await fetchJson(configUrl);
        stsMetaCache.set(configUrl, { data, time: Date.now() });
      }
      await recordStsEndpointMeta(configUrl, data.issuer, data.jwks_uri);

      const fields = ['issuer', 'authorization_endpoint', 'token_endpoint', 'userinfo_endpoint',
        'end_session_endpoint', 'jwks_uri', 'registration_endpoint', 'revocation_endpoint',
        'introspection_endpoint', 'device_authorization_endpoint', 'service_documentation',
        'op_policy_uri', 'op_tos_uri'];

      let urlsHtml = '';
      fields.forEach((f) => {
        if (data[f]) urlsHtml += '<div class="sts-field"><span class="sk">' + f + '</span><span class="sv">' + stsValueHtml(data[f]) + '</span></div>';
      });

      let html = '<div class="sts-subcards">';
      html += '<div class="sts-subcard"><div class="sts-subcard-head">' + escapeHtml(t('js.urls')) + '</div>' +
        '<div class="sts-fields">' + (urlsHtml || '<div class="status">' + escapeHtml(t('js.noUrlFields')) + '</div>') + '</div></div>';

      html += '<div class="sts-subcard"><div class="sts-subcard-head">' + escapeHtml(t('js.signingKeys')) +
        '<span class="hcount" data-keys-count>0</span>' +
        '<span class="sts-cache-time" data-keys-time></span>' +
        '<button class="btn ghost sm sts-keys-refresh" data-keys-refresh type="button">' + escapeHtml(t('common.refresh')) + '</button>' +
        '</div>' +
        '<div class="sts-keys">' + (data.jwks_uri ? '<div class="status">' + escapeHtml(t('js.loadingSigningKeys')) + '</div>' : '<div class="status">' + escapeHtml(t('js.noJwksUri')) + '</div>') + '</div></div>';

      html += '<div class="sts-subcard sts-raw-card"><div class="sts-subcard-head">' + escapeHtml(t('js.rawMetadata')) +
        '<span class="sts-head-actions">' +
          '<button class="btn ghost sm" data-raw-toggle>' + escapeHtml(t('js.expand')) + '</button>' +
          '<button class="btn ghost sm" data-raw-open>' + escapeHtml(t('js.openInBrowser')) + '</button>' +
        '</span></div>' +
        '<pre class="code sts-raw-json is-hidden">' + escapeHtml(JSON.stringify(data, null, 2)) + '</pre></div>';
      html += '</div>';
      target.innerHTML = html;

      const rawPre = target.querySelector('.sts-raw-json');
      const toggleBtn = target.querySelector('[data-raw-toggle]');
      toggleBtn.addEventListener('click', () => {
        const hidden = rawPre.classList.toggle('is-hidden');
        toggleBtn.textContent = hidden ? t('js.expand') : t('js.collapse');
      });
      target.querySelector('[data-raw-open]').addEventListener('click', () => {
        if (typeof chrome !== 'undefined' && chrome.tabs) {
          chrome.tabs.create({ url: configUrl });
        } else {
          window.open(configUrl, '_blank', 'noopener');
        }
      });

      const refreshBtn = target.querySelector('[data-keys-refresh]');
      if (data.jwks_uri) {
        const box = target.querySelector('.sts-keys');
        const countEl = target.querySelector('[data-keys-count]');
        const timeEl = target.querySelector('[data-keys-time]');
        const load = (f) => loadStsKeys(data.jwks_uri, box, countEl, data.issuer, f, timeEl);
        refreshBtn.addEventListener('click', () => load(true));
        load(force);
      } else if (refreshBtn) {
        refreshBtn.disabled = true;
      }
      return true;
    } catch (e) {
      target.innerHTML = '<div class="status error">' + escapeHtml(t('js.failedToLoad', { message: e.message })) + '</div>';
      return false;
    }
  }

  async function loadStsKeys(jwksUrl, box, countEl, issuer, force, timeEl) {
    try {
      let data, cachedAt;
      const cached = stsKeysCache.get(jwksUrl);
      if (!force && cached && (Date.now() - cached.time) < STS_TTL) {
        data = cached.data;
        cachedAt = cached.time;
      } else {
        data = await fetchJson(jwksUrl);
        cachedAt = Date.now();
        stsKeysCache.set(jwksUrl, { data, time: cachedAt });
      }
      const keys = data.keys || [];
      if (countEl) countEl.textContent = keys.length;
      if (timeEl) {
        timeEl.textContent = t('js.cachedAt', { time: fmtTime(Math.floor(cachedAt / 1000)), offset: tzOffset(cachedAt) });
      }
      await cacheJwks(issuer, keys);
      if (!keys.length) {
        box.innerHTML = '<div class="status">' + escapeHtml(t('js.noKeysFound')) + '</div>';
        return;
      }
      const list = document.createElement('div');
      list.className = 'sts-keylist';

      for (const k of keys) {
        const item = document.createElement('div');
        item.className = 'sts-key-item';

        const row = document.createElement('div');
        row.className = 'sts-key-row';

        const head = document.createElement('button');
        head.type = 'button';
        head.className = 'sts-key-head';
        head.setAttribute('aria-expanded', 'false');
        head.innerHTML = HISTORY_CARET +
          '<span class="sk">' + (k.kid ? escapeHtml(k.kid) : escapeHtml(t('js.noKid'))) + '</span>' +
          '<span class="sv">' + escapeHtml(keyMeta(k)) + '</span>';

        let pem = '';
        try { pem = await jwkToPem(k); } catch (e) { pem = ''; }

        if (pem) {
          const copyBtn = document.createElement('button');
          copyBtn.type = 'button';
          copyBtn.className = 'btn ghost sm sts-key-copy is-hidden';
          copyBtn.textContent = t('common.copy');
          copyBtn.addEventListener('click', () => copyText(pem));

          const expand = document.createElement('div');
          expand.className = 'sts-key-expand is-hidden';
          const pre = document.createElement('pre');
          pre.className = 'code sts-key-pem';
          pre.textContent = pem;
          expand.appendChild(pre);

          head.addEventListener('click', () => {
            const hidden = expand.classList.toggle('is-hidden');
            copyBtn.classList.toggle('is-hidden', hidden);
            head.classList.toggle('active', !hidden);
            head.setAttribute('aria-expanded', String(!hidden));
          });

          row.appendChild(head);
          row.appendChild(copyBtn);
          item.appendChild(row);
          item.appendChild(expand);
        } else {
          head.disabled = true;
          row.appendChild(head);
          item.appendChild(row);
        }
        list.appendChild(item);
      }

      box.innerHTML = '';
      box.appendChild(list);
    } catch (e) {
      if (timeEl) timeEl.textContent = '';
      box.innerHTML = '<div class="status error">' + escapeHtml(t('js.failedToLoadKeys', { message: e.message })) + '</div>';
    }
  }

  /* ---- Add endpoint dialog ---- */
  const stsModalCtl = modalController('#sts-modal');
  const stsCatInput = $('#sts-cat-input');
  const stsFieldLabel = $('#sts-field-label');
  const stsPreview = $('#sts-preview');
  let stsCat = 'azure';

  const STS_CAT_META = {
    azure: { label: 'stsModal.tenantLabel', placeholder: 'stsModal.placeholderCommon', hint: 'https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration' },
    custom: { label: 'stsModal.baseUrl', placeholder: 'stsModal.baseUrlPlaceholder', hint: 'stsModal.baseUrlHint' }
  };

  function buildStsUrl() {
    const val = stsCatInput.value.trim();
    if (stsCat === 'azure') {
      const tenant = val || 'common';
      if (/[\/\s]/.test(tenant)) return null;
      return 'https://login.microsoftonline.com/' + tenant + '/v2.0/.well-known/openid-configuration';
    }
    if (!val) return null;
    let url = /^https?:\/\//i.test(val) ? val : 'https://' + val;
    if (/\/\.well-known\/openid-configuration\/?$/i.test(url)) {
      return url.replace(/\/$/, '');
    }
    return url.replace(/\/+$/, '') + '/.well-known/openid-configuration';
  }

  function updateStsPreview() {
    const meta = STS_CAT_META[stsCat];
    stsFieldLabel.textContent = t(meta.label);
    stsCatInput.placeholder = t(meta.placeholder);
    const url = buildStsUrl();
    const hint = meta.hint.indexOf('http') === 0 ? meta.hint : t(meta.hint);
    stsPreview.textContent = url || hint;
  }

  function setStsCat(cat) {
    stsCat = cat;
    $$('.seg-btn').forEach((b) => b.classList.toggle('active', b.dataset.cat === cat));
    updateStsPreview();
  }

  function openStsModal() {
    stsModalCtl.open();
    stsCatInput.value = '';
    setStsCat('azure');
    stsCatInput.focus();
  }

  function closeStsModal() {
    stsModalCtl.close();
  }

  function submitSts() {
    const url = buildStsUrl();
    if (!url) { toast(t('js.pleaseValidValue'), 'error'); return; }
    try {
      const u = new URL(url);
      if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('bad');
    } catch (e) {
      toast(t('js.pleaseValidUrl'), 'error');
      return;
    }
    addStsEndpoint(url);
    closeStsModal();
  }

  $('#sts-add-open').addEventListener('click', openStsModal);
  $('#sts-modal-close').addEventListener('click', closeStsModal);
  $('#sts-modal-cancel').addEventListener('click', closeStsModal);
  $('#sts-modal-add').addEventListener('click', submitSts);
  stsCatInput.addEventListener('input', updateStsPreview);
  stsCatInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') submitSts(); });
  $$('.seg-btn').forEach((b) => b.addEventListener('click', () => setStsCat(b.dataset.cat)));

  /* ---- Signing keys from STS (for Verify) ---- */
  const keysModalCtl = modalController('#keys-modal');
  const keysSelect = $('#keys-sts-select');
  const keysStatus = $('#keys-status');
  const keysList = $('#keys-list');

  async function openKeysModal() {
    keysModalCtl.open();
    keysStatus.className = 'status';
    keysStatus.textContent = '';
    keysList.innerHTML = '';

    const endpoints = await getStsEndpoints();
    keysSelect.innerHTML = '';
    endpoints.forEach((u) => {
      const opt = document.createElement('option');
      opt.value = u;
      opt.textContent = u;
      keysSelect.appendChild(opt);
    });
    if (!endpoints.length) {
      keysStatus.className = 'status error';
      keysStatus.textContent = t('js.noStsConfigured');
      return;
    }
    loadKeysForEndpoint(endpoints[0]);
  }

  function closeKeysModal() {
    keysModalCtl.close();
  }

  async function loadKeysForEndpoint(configUrl) {
    keysStatus.className = 'status';
    keysStatus.textContent = t('js.loading');
    keysList.innerHTML = '';
    $('#keys-pager').classList.add('is-hidden');
    try {
      const cfg = await fetchJson(configUrl);
      if (!cfg.jwks_uri) throw new Error(t('js.noJwksUriError'));
      const jwks = await fetchJson(cfg.jwks_uri);
      const keys = jwks.keys || [];
      if (!keys.length) throw new Error(t('js.noSigningKeysFound'));
      await cacheJwks(cfg.issuer, keys);
      keysStatus.className = 'status ok';
      keysStatus.textContent = t('js.keysFrom', { count: keys.length, issuer: cfg.issuer || configUrl });
      renderKeys(keys);
    } catch (e) {
      keysStatus.className = 'status error';
      keysStatus.textContent = t('js.failedToLoadKeys', { message: e.message });
    }
  }

  const KEYS_PAGE_SIZE = 5;
  let keysCache = [];
  let keysPage = 0;

  function renderKeys(keys) {
    keysCache = keys;
    keysPage = 0;
    renderKeysPage();
  }

  function renderKeysPage() {
    keysList.innerHTML = '';
    const start = keysPage * KEYS_PAGE_SIZE;
    keysCache.slice(start, start + KEYS_PAGE_SIZE).forEach((k) => {
      const row = buildKeyRow(k);

      const useBtn = document.createElement('button');
      useBtn.className = 'btn ghost sm key-use';
      useBtn.textContent = t('js.use');
      useBtn.addEventListener('click', async () => {
        try {
          const pem = await jwkToPem(k);
          verifyKey.value = pem;
          autoResizeField(verifyKey);
          updateVerifyHeader();
          closeKeysModal();
          toast(t('js.keyLoadedIntoVerifyField'), 'ok');
        } catch (e) {
          toast(t('js.unableUseKey', { message: e.message }), 'error');
        }
      });
      row.appendChild(useBtn);
      keysList.appendChild(row);
    });

    const total = Math.max(1, Math.ceil(keysCache.length / KEYS_PAGE_SIZE));
    const pager = $('#keys-pager');
    pager.classList.toggle('is-hidden', keysCache.length <= KEYS_PAGE_SIZE);
    $('#keys-page').textContent = (keysPage + 1) + ' / ' + total;
    $('#keys-prev').disabled = keysPage <= 0;
    $('#keys-next').disabled = keysPage >= total - 1;
  }

  $('#keys-prev').addEventListener('click', () => {
    if (keysPage > 0) { keysPage -= 1; renderKeysPage(); }
  });
  $('#keys-next').addEventListener('click', () => {
    const total = Math.ceil(keysCache.length / KEYS_PAGE_SIZE);
    if (keysPage < total - 1) { keysPage += 1; renderKeysPage(); }
  });

  function derToPem(buf, label) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    bytes.forEach((b) => { bin += String.fromCharCode(b); });
    const b64 = btoa(bin).replace(/(.{64})/g, '$1\n').trim();
    return '-----BEGIN ' + label + '-----\n' + b64 + '\n-----END ' + label + '-----';
  }

  async function jwkToPem(jwk) {
    if (jwk.kty === 'RSA') {
      const key = await crypto.subtle.importKey(
        'jwk', { kty: 'RSA', n: jwk.n, e: jwk.e, ext: true },
        { name: 'RSASSA-PKCS1-v1_5', hash: { name: 'SHA-256' } },
        true, ['verify']
      );
      const der = await crypto.subtle.exportKey('spki', key);
      return derToPem(der, 'PUBLIC KEY');
    }
    if (jwk.kty === 'EC') {
      const key = await crypto.subtle.importKey(
        'jwk', { kty: 'EC', crv: jwk.crv, x: jwk.x, y: jwk.y, ext: true },
        { name: 'ECDSA', namedCurve: jwk.crv },
        true, ['verify']
      );
      const der = await crypto.subtle.exportKey('spki', key);
      return derToPem(der, 'PUBLIC KEY');
    }
    if (jwk.kty === 'OKP') {
      const key = await crypto.subtle.importKey(
        'jwk', { kty: 'OKP', crv: jwk.crv, x: jwk.x, ext: true },
        { name: 'Ed25519' },
        true, ['verify']
      );
      const der = await crypto.subtle.exportKey('spki', key);
      return derToPem(der, 'PUBLIC KEY');
    }
    throw new Error(t('js.unsupportedKeyType', { kty: jwk.kty }));
  }

  $('#verify-from-sts').addEventListener('click', openKeysModal);
  $('#keys-modal-close').addEventListener('click', closeKeysModal);
  keysSelect.addEventListener('change', () => loadKeysForEndpoint(keysSelect.value));

  /* ---------------- key management ---------------- */
  const KEY_STORE_KEY = 'managedKeys';
  const keysStoreEl = $('#keys-store');

  function newKeyId() {
    return 'k_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
  }

  function randomKid() {
    const bytes = new Uint8Array(9);
    crypto.getRandomValues(bytes);
    return window.JWT.bytesToBase64url(bytes);
  }

  function pemToDer(pem) {
    const body = String(pem)
      .replace(/-----BEGIN [^-]+-----/g, '')
      .replace(/-----END [^-]+-----/g, '')
      .replace(/\s+/g, '');
    const bin = atob(body);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }

  async function getStoredKeys() {
    const list = await store.get(KEY_STORE_KEY, []);
    return Array.isArray(list) ? list : [];
  }
  async function saveStoredKeys(list) {
    await store.set(KEY_STORE_KEY, list);
  }

  async function derivePublicPem(privatePem, type, alg) {
    const der = pemToDer(privatePem);
    let key;
    if (/^Ed/.test(alg)) {
      key = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, true, ['sign']);
    } else if (type === 'ec') {
      for (const crv of ['P-256', 'P-384', 'P-521']) {
        try {
          key = await crypto.subtle.importKey('pkcs8', der, { name: 'ECDSA', namedCurve: crv }, true, ['sign']);
          break;
        } catch (e) { /* try next curve */ }
      }
      if (!key) throw new Error(t('js.unsupportedEcPrivateKey'));
    } else {
      key = await crypto.subtle.importKey('pkcs8', der, { name: 'RSASSA-PKCS1-v1_5', hash: { name: 'SHA-256' } }, true, ['sign']);
    }
    const jwk = await crypto.subtle.exportKey('jwk', key);
    let pub;
    if (jwk.kty === 'OKP') pub = { kty: 'OKP', crv: jwk.crv, x: jwk.x, ext: true };
    else if (jwk.kty === 'EC') pub = { kty: 'EC', crv: jwk.crv, x: jwk.x, y: jwk.y, ext: true };
    else pub = { kty: 'RSA', n: jwk.n, e: jwk.e, ext: true };
    return jwkToPem(pub);
  }

  async function exportPrivateJwkToPem(jwk, alg) {
    const meta = window.JWT.ALGS[alg] || {};
    let algorithm, jwkIn;
    if (jwk.kty === 'RSA') {
      algorithm = { name: 'RSASSA-PKCS1-v1_5', hash: { name: meta.hash || 'SHA-256' } };
      jwkIn = { kty: 'RSA', n: jwk.n, e: jwk.e, d: jwk.d, p: jwk.p, q: jwk.q, dp: jwk.dp, dq: jwk.dq, qi: jwk.qi, ext: true };
    } else if (jwk.kty === 'OKP') {
      algorithm = { name: 'Ed25519' };
      jwkIn = { kty: 'OKP', crv: jwk.crv, x: jwk.x, d: jwk.d, ext: true };
    } else {
      algorithm = { name: 'ECDSA', namedCurve: jwk.crv };
      jwkIn = { kty: 'EC', crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d, ext: true };
    }
    const key = await crypto.subtle.importKey('jwk', jwkIn, algorithm, true, ['sign']);
    const der = await crypto.subtle.exportKey('pkcs8', key);
    return derToPem(der, 'PRIVATE KEY');
  }

  async function generateKeyMaterial(type, size) {
    if (type === 'oct') {
      const len = Number(size) || 32;
      const bytes = new Uint8Array(len);
      crypto.getRandomValues(bytes);
      return {
        type: 'oct', secret: window.JWT.bytesToBase64url(bytes),
        alg: len === 48 ? 'HS384' : len === 64 ? 'HS512' : 'HS256', kid: randomKid()
      };
    }
    if (type === 'rsa') {
      const kp = await crypto.subtle.generateKey(
        { name: 'RSASSA-PKCS1-v1_5', modulusLength: Number(size) || 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: { name: 'SHA-256' } },
        true, ['sign', 'verify']
      );
      const spki = await crypto.subtle.exportKey('spki', kp.publicKey);
      const pkcs8 = await crypto.subtle.exportKey('pkcs8', kp.privateKey);
      const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
      const kid = randomKid();
      jwk.kid = kid;
      return { type: 'rsa', publicPem: derToPem(spki, 'PUBLIC KEY'), privatePem: derToPem(pkcs8, 'PRIVATE KEY'), jwk, kid, alg: 'RS256' };
    }
    if (size === 'Ed25519') {
      const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
      const spki = await crypto.subtle.exportKey('spki', kp.publicKey);
      const pkcs8 = await crypto.subtle.exportKey('pkcs8', kp.privateKey);
      const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
      const kid = randomKid();
      jwk.kid = kid;
      return { type: 'ec', publicPem: derToPem(spki, 'PUBLIC KEY'), privatePem: derToPem(pkcs8, 'PRIVATE KEY'), jwk, kid, alg: 'EdDSA' };
    }
    const crv = size || 'P-256';
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: crv }, true, ['sign', 'verify']);
    const spki = await crypto.subtle.exportKey('spki', kp.publicKey);
    const pkcs8 = await crypto.subtle.exportKey('pkcs8', kp.privateKey);
    const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
    const kid = randomKid();
    jwk.kid = kid;
    const alg = crv === 'P-384' ? 'ES384' : crv === 'P-521' ? 'ES512' : 'ES256';
    return { type: 'ec', publicPem: derToPem(spki, 'PUBLIC KEY'), privatePem: derToPem(pkcs8, 'PRIVATE KEY'), jwk, kid, alg };
  }

  async function importKeyMaterial(data, alg) {
    data = (data || '').trim();
    if (!data) throw new Error(t('js.pasteKeyFirst'));

    if (data[0] === '{') {
      let jwk;
      try { jwk = JSON.parse(data); } catch (e) { throw new Error(t('js.invalidJwkJson')); }
      if (!jwk || !jwk.kty) throw new Error(t('js.notJwk'));
      const kid = jwk.kid || randomKid();
      if (jwk.kty === 'oct') {
        return { type: 'oct', secret: jwk.k || '', alg: /^HS/.test(alg) ? alg : 'HS256', kid };
      }
      if (jwk.kty === 'RSA' || jwk.kty === 'EC' || jwk.kty === 'OKP') {
        const pubJwk = jwk.kty === 'OKP'
          ? { kty: 'OKP', crv: jwk.crv, x: jwk.x, ext: true }
          : { kty: jwk.kty, n: jwk.n, e: jwk.e, crv: jwk.crv, x: jwk.x, y: jwk.y, ext: true };
        const publicPem = await jwkToPem(pubJwk);
        const useAlg = jwk.kty === 'OKP' ? (/^Ed/.test(alg) ? alg : 'EdDSA') : alg;
        const privatePem = jwk.d ? await exportPrivateJwkToPem(jwk, useAlg) : '';
        return { type: jwk.kty === 'RSA' ? 'rsa' : 'ec', publicPem, privatePem, jwk: pubJwk, kid, alg: useAlg };
      }
      throw new Error(t('js.unsupportedJwkKty', { kty: jwk.kty }));
    }

    if (/-----BEGIN [^-]+-----/.test(data)) {
      const label = (/-----BEGIN ([^-]+)-----/.exec(data) || [])[1] || '';
      const isPrivate = /PRIVATE KEY/.test(label);
      const type = /^(ES|Ed)/.test(alg) ? 'ec' : 'rsa';
      const kid = randomKid();
      if (isPrivate) {
        const publicPem = await derivePublicPem(data, type, alg);
        return { type, publicPem, privatePem: data, kid, alg };
      }
      return { type, publicPem: data, privatePem: '', kid, alg };
    }

    return { type: 'oct', secret: data, alg: /^HS/.test(alg) ? alg : 'HS256', kid: randomKid() };
  }

  async function renderKeysStore() {
    const list = await getStoredKeys();
    keysStoreEl.innerHTML = '';
    if (!list.length) {
      keysStoreEl.innerHTML = '<div class="empty">' + escapeHtml(t('js.noKeysYet')) + '</div>';
      return;
    }
    list.forEach((key) => {
      const item = document.createElement('div');
      item.className = 'key-store-item';

      const row = document.createElement('div');
      row.className = 'key-store-row';

      const typeLabel = key.type === 'oct' ? 'HMAC' : key.alg === 'EdDSA' ? 'Ed25519' : key.type === 'ec' ? 'ECC' : key.type.toUpperCase();
      const kidText = key.kid ? ' · kid ' + key.kid : '';

      const head = document.createElement('button');
      head.type = 'button';
      head.className = 'key-store-head';
      head.setAttribute('aria-expanded', 'false');
      head.innerHTML = HISTORY_CARET +
        '<span class="key-store-main">' +
          '<span class="key-store-name">' + escapeHtml(key.name) + '</span>' +
          '<span class="key-store-sub">' + escapeHtml(typeLabel + ' · ' + key.alg + kidText) + '</span>' +
        '</span>';

      const actions = document.createElement('div');
      actions.className = 'key-store-actions';

      const addBtn = (label, fn) => {
        const b = document.createElement('button');
        b.className = 'btn ghost sm';
        b.textContent = label;
        b.addEventListener('click', fn);
        actions.appendChild(b);
      };

      if (key.type === 'oct' || key.privatePem) addBtn(t('nav.encode'), () => useKeyInEncode(key));
      addBtn(t('nav.verify'), () => useKeyInVerify(key));
      addBtn(t('js.delete'), async () => {
        const rest = (await getStoredKeys()).filter((k) => k.id !== key.id);
        await saveStoredKeys(rest);
        renderKeysStore();
        toast(t('js.keyDeleted'), 'ok');
      });

      row.appendChild(head);
      row.appendChild(actions);
      item.appendChild(row);

      const creds = document.createElement('div');
      creds.className = 'key-store-creds is-hidden';

      const addCred = (label, value) => {
        if (!value) return;
        const cred = document.createElement('div');
        cred.className = 'sts-key-item';

        const credRow = document.createElement('div');
        credRow.className = 'sts-key-row';
        credRow.innerHTML = '<span class="sk cred-label">' + escapeHtml(label) + '</span>';

        const copyBtn = document.createElement('button');
        copyBtn.type = 'button';
        copyBtn.className = 'btn ghost sm sts-key-copy';
        copyBtn.textContent = t('common.copy');
        copyBtn.addEventListener('click', () => copyText(value));
        credRow.appendChild(copyBtn);

        const expand = document.createElement('div');
        expand.className = 'sts-key-expand';
        const pre = document.createElement('pre');
        pre.className = 'code sts-key-pem';
        pre.textContent = value;
        expand.appendChild(pre);

        cred.appendChild(credRow);
        cred.appendChild(expand);
        creds.appendChild(cred);
      };

      if (key.type === 'oct') {
        addCred(t('js.secret'), key.secret);
      } else {
        addCred(t('js.publicKey'), key.publicPem);
        addCred(t('js.privateKey'), key.privatePem);
      }

      head.addEventListener('click', () => {
        const hidden = creds.classList.toggle('is-hidden');
        head.classList.toggle('active', !hidden);
        head.setAttribute('aria-expanded', String(!hidden));
      });

      item.appendChild(creds);
      keysStoreEl.appendChild(item);
    });
  }

  function useKeyInEncode(key) {
    let header;
    try { header = JSON.parse(encodeHeader.value); } catch (e) { header = { typ: 'JWT' }; }
    header.alg = key.alg;
    if (key.kid) header.kid = key.kid;
    encodeHeader.value = JSON.stringify(header, null, 2);
    encodeAlg.value = key.alg;
    encodeKey.value = key.type === 'oct' ? key.secret : key.privatePem;
    goToTab('encode');
    autoResizeField(encodeKey);
    toast(t('js.keyLoadedIntoEncode'), 'ok');
  }

  function useKeyInVerify(key) {
    verifyKey.value = key.type === 'oct' ? key.secret : key.publicPem;
    goToTab('verify');
    autoResizeField(verifyKey);
    toast(t('js.keyLoadedIntoVerify'), 'ok');
  }

  /* ---- Generate dialog ---- */
  const keygenCtl = modalController('#keygen-modal');
  const KEYGEN_OPTIONS = {
    rsa: [['2048', '2048-bit'], ['3072', '3072-bit'], ['4096', '4096-bit']],
    ec: [['P-256', 'P-256 (ES256)'], ['P-384', 'P-384 (ES384)'], ['P-521', 'P-521 (ES512)'], ['Ed25519', 'Ed25519 (EdDSA)']],
    oct: [['32', '256-bit (HS256)'], ['48', '384-bit (HS384)'], ['64', '512-bit (HS512)']]
  };
  let keygenType = 'rsa';

  function setKeygenType(type) {
    keygenType = type;
    $$('#keygen-type .seg-btn').forEach((b) => b.classList.toggle('active', b.dataset.type === type));
    const sel = $('#keygen-size');
    sel.innerHTML = '';
    KEYGEN_OPTIONS[type].forEach(([value, label]) => {
      const opt = document.createElement('option');
      opt.value = value;
      opt.textContent = label;
      sel.appendChild(opt);
    });
  }

  function openKeygen() {
    keygenCtl.open();
    $('#keygen-name').value = '';
    $('#keygen-status').className = 'status';
    $('#keygen-status').textContent = '';
    setKeygenType('rsa');
    $('#keygen-name').focus();
  }

  $$('#keygen-type .seg-btn').forEach((b) => b.addEventListener('click', () => setKeygenType(b.dataset.type)));
  $('#key-generate-open').addEventListener('click', openKeygen);
  $('#keygen-close').addEventListener('click', keygenCtl.close);
  $('#keygen-cancel').addEventListener('click', keygenCtl.close);
  $('#keygen-run').addEventListener('click', async () => {
    const status = $('#keygen-status');
    status.className = 'status';
    status.textContent = t('js.generating');
    try {
      const name = $('#keygen-name').value.trim() || t(keygenType === 'oct' ? 'js.hmacSecretDefault' : keygenType === 'ec' ? 'js.ecKeyDefault' : 'js.rsaKeyDefault');
      const size = $('#keygen-size').value;
      const material = await generateKeyMaterial(keygenType, size);
      const list = await getStoredKeys();
      list.unshift(Object.assign({ id: newKeyId(), name, createdAt: Date.now() }, material));
      await saveStoredKeys(list);
      renderKeysStore();
      keygenCtl.close();
      toast(t('js.keyGenerated'), 'ok');
    } catch (e) {
      status.className = 'status error';
      status.textContent = t('js.generationFailed', { message: e.message });
    }
  });

  /* ---- Import dialog ---- */
  const keyimportCtl = modalController('#keyimport-modal');

  function openKeyimport() {
    keyimportCtl.open();
    $('#keyimport-name').value = '';
    $('#keyimport-data').value = '';
    $('#keyimport-alg').value = 'RS256';
    $('#keyimport-status').className = 'status';
    $('#keyimport-status').textContent = '';
    $('#keyimport-data').focus();
  }

  $('#key-import-open').addEventListener('click', openKeyimport);
  $('#keyimport-close').addEventListener('click', keyimportCtl.close);
  $('#keyimport-cancel').addEventListener('click', keyimportCtl.close);
  $('#keyimport-run').addEventListener('click', async () => {
    const status = $('#keyimport-status');
    status.className = 'status';
    status.textContent = t('js.importing');
    try {
      const alg = $('#keyimport-alg').value;
      const material = await importKeyMaterial($('#keyimport-data').value, alg);
      const name = $('#keyimport-name').value.trim() || t('js.importedKeyName');
      const list = await getStoredKeys();
      list.unshift(Object.assign({ id: newKeyId(), name, createdAt: Date.now() }, material));
      await saveStoredKeys(list);
      renderKeysStore();
      keyimportCtl.close();
      toast(t('js.keyImported'), 'ok');
    } catch (e) {
      status.className = 'status error';
      status.textContent = t('js.importFailed', { message: e.message });
    }
  });

  /* ---------------- about ---------------- */
  const aboutCtl = modalController('#about-modal');
  $('#about-open').addEventListener('click', aboutCtl.open);
  $('#about-close').addEventListener('click', aboutCtl.close);
  try {
    const version = chrome.runtime.getManifest().version;
    $('#about-version').textContent = 'v' + version;
  } catch (e) { /* ignore */ }

  /* ---------------- sample token ---------------- */
  const SAMPLE_TOKEN =
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
    'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.' +
    'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

  /* ---------------- language switch ---------------- */
  document.addEventListener('jwt-lang-change', () => {
    updateStsPreview();
    if (decodeInput.value.trim()) runDecode();
    if (verifyToken.value.trim()) {
      updateVerifyHeader();
      if (verifyOutput.textContent) runVerification();
    } else {
      updateVerifyHeader();
    }
    renderHistory();
    renderSts();
    renderKeysStore();
  });

  /* ---------------- init ---------------- */
  function init() {
    setEncodeSample();
    autoResizeField(decodeInput);
    autoResizeField(verifyToken);
    autoResizeField(verifyKey);
    loadJwksCache();

    const initial = tabFromHash();
    activateTab(initial);
    if (location.hash !== '#' + initial) {
      history.replaceState(null, '', '#' + initial);
    }
  }

  init();
})();