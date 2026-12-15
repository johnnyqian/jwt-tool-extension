/* JWT Studio - token utilities (base64url, decode, sign, verify) */
(function (global) {
  'use strict';

  const te = new TextEncoder();
  const td = new TextDecoder('utf-8', { fatal: false });

  function bytesToBase64url(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function base64urlToBytes(str) {
    let s = String(str).replace(/-/g, '+').replace(/_/g, '/').trim();
    const pad = s.length % 4;
    if (pad) s += '='.repeat(4 - pad);
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function base64urlDecodeToString(str) {
    return td.decode(base64urlToBytes(str));
  }

  function base64urlEncodeString(str) {
    return bytesToBase64url(te.encode(str));
  }

  function safeJsonParse(text) {
    try {
      return { ok: true, value: JSON.parse(text) };
    } catch (e) {
      return { ok: false, error: e.message };
    }
  }

  /**
   * Decode a JWT into its parts without verifying the signature.
   * Returns { ok, header, payload, signature, parts, error }
   */
  function decodeJwt(token) {
    const result = { ok: false };
    if (!token || typeof token !== 'string') {
      result.error = 'No token provided.';
      return result;
    }
    // Be lenient: allow "Bearer <token>" and surrounding whitespace.
    const trimmed = token.trim().replace(/^Bearer\s+/i, '').trim();
    const parts = trimmed.split('.');
    if (parts.length < 2 || parts.length > 3) {
      result.error = 'Not a valid JWT: expected 2 or 3 segments separated by dots.';
      return result;
    }

    let headerText, payloadText;
    try {
      headerText = base64urlDecodeToString(parts[0]);
    } catch (e) {
      result.error = 'Invalid header encoding: not valid base64url.';
      return result;
    }
    try {
      payloadText = base64urlDecodeToString(parts[1]);
    } catch (e) {
      result.error = 'Invalid payload encoding: not valid base64url.';
      return result;
    }

    const headerRes = safeJsonParse(headerText);
    if (!headerRes.ok) {
      result.error = 'Invalid header: ' + headerRes.error;
      return result;
    }
    const payloadRes = safeJsonParse(payloadText);
    if (!payloadRes.ok) {
      result.error = 'Invalid payload: ' + payloadRes.error;
      return result;
    }

    result.ok = true;
    result.parts = parts;
    result.header = headerRes.value;
    result.payload = payloadRes.value;
    result.signature = parts[2] || '';
    result.rawHeader = parts[0];
    result.rawPayload = parts[1];
    result.algorithm = headerRes.value && headerRes.value.alg;
    return result;
  }

  const ALGS = {
    HS256: { family: 'HMAC', hash: 'SHA-256' },
    HS384: { family: 'HMAC', hash: 'SHA-384' },
    HS512: { family: 'HMAC', hash: 'SHA-512' },
    RS256: { family: 'RSASSA', hash: 'SHA-256' },
    RS384: { family: 'RSASSA', hash: 'SHA-384' },
    RS512: { family: 'RSASSA', hash: 'SHA-512' },
    PS256: { family: 'RSA-PSS', hash: 'SHA-256' },
    PS384: { family: 'RSA-PSS', hash: 'SHA-384' },
    PS512: { family: 'RSA-PSS', hash: 'SHA-512' },
    ES256: { family: 'ECDSA', hash: 'SHA-256', crv: 'P-256' },
    ES384: { family: 'ECDSA', hash: 'SHA-384', crv: 'P-384' },
    ES512: { family: 'ECDSA', hash: 'SHA-512', crv: 'P-521' },
    EdDSA: { family: 'Ed25519' },
    none: { family: 'none' }
  };

  function isPem(value) {
    return /-----BEGIN [^-]+-----/.test(String(value));
  }

  function pemLabel(pem) {
    const m = /-----BEGIN ([^-]+)-----/.exec(String(pem));
    return m ? m[1].trim() : '';
  }

  function pemBodyToBytes(pem) {
    const body = String(pem)
      .replace(/-----BEGIN [^-]+-----/g, '')
      .replace(/-----END [^-]+-----/g, '')
      .replace(/\s+/g, '');
    const bin = atob(body);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  /* ---- minimal DER encoding to wrap PKCS#1 / SEC1 keys into PKCS#8 ---- */
  function encodeDerLen(len) {
    if (len < 0x80) return [len];
    const b = [];
    let n = len;
    while (n > 0) { b.unshift(n & 0xff); n = Math.floor(n / 256); }
    return [0x80 | b.length, ...b];
  }
  function der(tag, content) {
    const c = Array.from(content);
    return new Uint8Array([tag, ...encodeDerLen(c.length), ...c]);
  }
  function derSeq() {
    const c = [];
    for (let i = 0; i < arguments.length; i++) c.push.apply(c, Array.from(arguments[i]));
    return der(0x30, c);
  }
  function derOctet(bytes) { return der(0x04, bytes); }
  function derBitString(bytes) { return der(0x03, [0x00, ...Array.from(bytes)]); }
  const DER_INT_ZERO = [0x02, 0x01, 0x00];
  const DER_NULL = [0x05, 0x00];
  const OID_RSA = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
  const OID_EC = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
  const CURVE_OID = {
    'P-256': [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
    'P-384': [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22],
    'P-521': [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23]
  };

  function wrapPkcs1Private(derBytes) {
    return derSeq(DER_INT_ZERO, derSeq(OID_RSA, DER_NULL), derOctet(derBytes));
  }
  function wrapPkcs1Public(derBytes) {
    return derSeq(derSeq(OID_RSA, DER_NULL), derBitString(derBytes));
  }
  function wrapSec1Private(derBytes, curveOid) {
    return derSeq(DER_INT_ZERO, derSeq(OID_EC, curveOid), derOctet(derBytes));
  }

  /**
   * Normalise a PEM key into Web Crypto import data.
   * Supports PKCS#8, SPKI, PKCS#1 (RSA) and SEC1 (EC) private keys.
   */
  function toWebCryptoKeyData(pem, crv) {
    const label = pemLabel(pem);
    const derBytes = pemBodyToBytes(pem);
    switch (label) {
      case 'PRIVATE KEY':
        return { format: 'pkcs8', isPrivate: true, data: derBytes };
      case 'PUBLIC KEY':
        return { format: 'spki', isPrivate: false, data: derBytes };
      case 'RSA PRIVATE KEY':
        return { format: 'pkcs8', isPrivate: true, data: wrapPkcs1Private(derBytes) };
      case 'RSA PUBLIC KEY':
        return { format: 'spki', isPrivate: false, data: wrapPkcs1Public(derBytes) };
      case 'EC PRIVATE KEY': {
        const curveOid = CURVE_OID[crv];
        if (!curveOid) throw new Error('Unknown EC curve for this key.');
        return { format: 'pkcs8', isPrivate: true, data: wrapSec1Private(derBytes, curveOid) };
      }
      default:
        throw new Error('Unsupported key format ("' + (label || 'unknown') + '"). Use a PEM key.');
    }
  }

  function checkUsage(keyData, usage) {
    if (keyData.isPrivate && usage === 'verify') {
      throw new Error('A private key cannot be used to verify. Provide the public key.');
    }
    if (!keyData.isPrivate && usage === 'sign') {
      throw new Error('A public key cannot be used to sign. Provide the private key.');
    }
  }

  async function importHmacKey(secret, hash) {
    return crypto.subtle.importKey(
      'raw',
      te.encode(secret),
      { name: 'HMAC', hash: { name: hash } },
      false,
      ['sign', 'verify']
    );
  }

  async function importPemKey(pem, algorithm, usage, crv) {
    const kd = toWebCryptoKeyData(pem, crv);
    checkUsage(kd, usage);
    return crypto.subtle.importKey(kd.format, kd.data, algorithm, false, [usage]);
  }

  async function getKey(alg, key, usage) {
    const meta = ALGS[alg];
    if (!meta) throw new Error('Unsupported algorithm: ' + alg);
    switch (meta.family) {
      case 'HMAC':
        return { key: await importHmacKey(key, meta.hash), algorithm: { name: 'HMAC', hash: { name: meta.hash } } };
      case 'RSASSA':
        return {
          key: await importPemKey(key, { name: 'RSASSA-PKCS1-v1_5', hash: { name: meta.hash } }, usage),
          algorithm: { name: 'RSASSA-PKCS1-v1_5' }
        };
      case 'RSA-PSS':
        return {
          key: await importPemKey(key, { name: 'RSA-PSS', hash: { name: meta.hash } }, usage),
          algorithm: { name: 'RSA-PSS', saltLength: { 'SHA-256': 32, 'SHA-384': 48, 'SHA-512': 64 }[meta.hash] }
        };
      case 'ECDSA':
        return {
          key: await importPemKey(key, { name: 'ECDSA', namedCurve: meta.crv }, usage, meta.crv),
          algorithm: { name: 'ECDSA', hash: { name: meta.hash } }
        };
      case 'Ed25519':
        return {
          key: await importPemKey(key, { name: 'Ed25519' }, usage),
          algorithm: { name: 'Ed25519' }
        };
      default:
        throw new Error('Unsupported algorithm family.');
    }
  }

  /**
   * Sign a JWT given header/payload objects and a key (secret or PEM).
   */
  async function signJwt(headerObj, payloadObj, key) {
    const alg = headerObj.alg || 'HS256';
    const header = base64urlEncodeString(JSON.stringify(headerObj));
    const payload = base64urlEncodeString(JSON.stringify(payloadObj));
    const signingInput = header + '.' + payload;

    if (alg === 'none') {
      return signingInput + '.';
    }

    const { key: cryptoKey, algorithm } = await getKey(alg, key, 'sign');
    const signatureBuffer = await crypto.subtle.sign(algorithm, cryptoKey, te.encode(signingInput));
    return signingInput + '.' + bytesToBase64url(new Uint8Array(signatureBuffer));
  }

  /**
   * Verify a JWT signature with the given key.
   * Returns { ok, valid, reason }
   */
  async function verifyJwt(token, key) {
    const decoded = decodeJwt(token);
    if (!decoded.ok) return { ok: false, valid: false, reason: decoded.error };
    const alg = decoded.algorithm;
    if (!alg || !ALGS[alg]) {
      return { ok: false, valid: false, reason: 'Unsupported or missing "alg" in header.' };
    }
    const signingInput = decoded.parts[0] + '.' + decoded.parts[1];

    if (alg === 'none') {
      const valid = !decoded.parts[2];
      return { ok: true, valid, reason: valid ? 'Token is unsigned (alg=none).' : 'alg=none token must have an empty signature.' };
    }
    if (!decoded.parts[2]) {
      return { ok: false, valid: false, reason: 'Token has no signature to verify.' };
    }
    if (!key) {
      return { ok: false, valid: false, reason: 'Provide a secret or key to verify.' };
    }
    if (/^HS/.test(alg) && isPem(key)) {
      return { ok: false, valid: false, reason: 'HMAC algorithms expect a text secret, not a PEM key.' };
    }
    if (/^(RS|PS|ES|EdDSA)/.test(alg) && !isPem(key)) {
      return { ok: false, valid: false, reason: 'This algorithm expects a PEM public key.' };
    }

    try {
      const { key: cryptoKey, algorithm } = await getKey(alg, key, 'verify');
      const sigBytes = base64urlToBytes(decoded.parts[2]);
      const valid = await crypto.subtle.verify(algorithm, cryptoKey, sigBytes, te.encode(signingInput));
      return { ok: true, valid, reason: valid ? 'Signature is valid.' : 'Signature is invalid.' };
    } catch (e) {
      let detail;
      if (e && e.name === 'DataError') {
        detail = 'invalid public key (could not parse the PEM/DER data)';
      } else {
        detail = (e && (e.message || e.name)) || String(e) || 'unknown error';
      }
      return { ok: false, valid: false, reason: 'Verification error: ' + detail };
    }
  }

  global.JWT = {
    ALGS,
    bytesToBase64url,
    base64urlToBytes,
    base64urlDecodeToString,
    base64urlEncodeString,
    decodeJwt,
    signJwt,
    verifyJwt
  };
})(typeof window !== 'undefined' ? window : self);