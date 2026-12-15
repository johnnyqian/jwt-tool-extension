# JWT Studio

Decode, encode and verify JSON Web Tokens (JWT) — a [jwt.ms](https://jwt.ms) inspired browser extension for Chrome / Edge.

Everything runs locally in your browser; tokens are never sent to any server.

## Features

- **Decode** — paste a JWT to see the header / payload / signature with colored segments, syntax-highlighted claims, claim explanations (RFC / OpenID Connect notes), human-readable timestamps, and a signature verification badge.
- **Encode** — edit header & payload, choose the algorithm (HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512, EdDSA, none) and sign with a secret or PEM key.
- **Verify** — verify a signature with an HMAC secret or public/private PEM. Shows the decoded header, supports **Auto Fetch** (look up the signing key by the token's `kid` from configured STS endpoints) and manual key selection.
- **STS** — manage OpenID Connect discovery endpoints (Azure AD / Custom), view metadata and signing keys with local caching.
- **Keys** — generate RSA / ECC (incl. Ed25519) / HMAC keys, import PEM / JWK / secrets, and push keys straight into Encode or Verify. Keys are stored locally.
- **History** — recent tokens grouped by day, with search, pinning and JSON export.
- **Light / dark** theme and hash-based navigation (`#decode`, `#encode`, `#verify`, `#sts`, `#keys`, `#history`).

## Install (unpacked)

1. Open `chrome://extensions` (or `edge://extensions`) and enable **Developer mode**.
2. Click **Load unpacked** and select this `jwt-tool-extension` folder.
3. Click the toolbar icon to open the full view (shortcut: `Ctrl/Cmd + Shift + J`).

## Packaging

```bash
./pack.sh
```

Produces `dist/jwt-studio-v<version>_<timestamp>.zip` and prints `Generated <filename>`.

- macOS / Linux: uses `zip`.
- Windows (Git Bash): uses PowerShell `Compress-Archive` directly.

## Privacy

All decoding, signing, verification and key generation happen client-side. Network access is only used when loading STS metadata / JWKS from endpoints you configure; host permissions are requested on demand via optional permissions.

## License

MIT — see [LICENSE](LICENSE). © Johnny Qian