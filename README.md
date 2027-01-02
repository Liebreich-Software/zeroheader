# ZeroHeader — Provably Zero-Network HTTP Header Studio (Chrome & Edge MV3)

Unminified, reproducible Manifest V3 extension for modifying HTTP request and response headers with **0 install-time `host_permissions`**, **CSP `connect-src 'none'`**, and **0 telemetry**.

## Verify It Yourself (Reproducible Build + Static Audit)

```bash
python3 build.py
node --test tests/test_core.mjs
./VERIFY_ZERO_NETWORK.sh dist/zeroheader-chrome-1.0.0.zip
./VERIFY_ZERO_NETWORK.sh dist/zeroheader-edge-1.0.0.zip
(cd dist && sha256sum -c SHA256SUMS.txt)
```

## Security Guarantees

- **Zero install-time host permissions:** Uses `optional_host_permissions` (`http://*/*`, `https://*/*`) — grant strictly per origin or manage via IT `ExtensionSettings`.
- **Hard browser-enforced network block:** `content_security_policy.extension_pages` enforces `script-src 'self'; object-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none';`.
- **Zero outbound APIs:** Audited fail-closed by `VERIFY_ZERO_NETWORK.sh` (rejects `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `sendBeacon`, `importScripts`, `eval`, `new Function`, `innerHTML`, inline `<script>`, and inline `style=`).
- **Enterprise policy isolation:** Under `PolicyEnabled: true`, `buildDnrRules()` enforces Chromium C++-level `condition.requestDomains` and `condition.excludedRequestDomains`, `|`/`^` URL anchoring, and strict hostname validation. `AllowImportExport: false` and `AllowCustomProfiles: false` lock both plain JSON and encrypted team bundle controls.
- **Offline Ed25519 licensing:** Optional `LZH1` license keys verify 100% locally via WebCrypto Ed25519 against Liebreich Software's pinned public key (`https://liebreichsoftware.com/.well-known/jwks.json`).

## Release Checksums (`v1.0.0`)

- `zeroheader-chrome-1.0.0.zip`: `a9e2a2c63509f741cff8f6ea2e880b57eff54fc8f9d2cf05c14ce18b15ed78db`
- `zeroheader-edge-1.0.0.zip`: `b9a57acb85937a6a930d49964dd91579cbaa8a8e5ffcf068fa4204ab0347e88a`
- `sourceTreeSha256`: `7e1a9aca49f361179d569556261ed176c2b2f25fdb3ce724224d6fa9428f67ad`

## Editions (One-Time Final Prices under § 19 UStG — No Subscription, No Cloud)

- **Free Core (`€0`, MIT):** Unlimited local header rules, profiles, Side Panel, URL tester, plain JSON backup, and Zero-Network Self-Audit tab.
- **Dev Pro (`€19` one-time):** Offline `LZH1` key unlocking AES-256-GCM encrypted backup bundles + local HAR secret redactor.
- **Team Pro (`€49` one-time):** Share encrypted PBKDF2/AES-256-GCM team profile bundles over Git, SharePoint, or S3.
- **Enterprise IT Pack (`€149` one-time):** Offline `LZH1` key **plus** commercial Chrome & Microsoft Edge ADMX/ADML (`en-US`/`de-DE`), Microsoft Intune OMA-URI, macOS `.mobileconfig`, Linux managed policy JSON, and SecOps attestation pack (sold separately — never bundled in this public repo).

- **Publisher & Verification Hub:** [https://liebreichsoftware.com/verify/](https://liebreichsoftware.com/verify/)
- **Pricing & Instant Checkout:** [https://liebreichsoftware.com/pricing/](https://liebreichsoftware.com/pricing/)
- **Privacy Policy:** [https://liebreichsoftware.com/privacy.html](https://liebreichsoftware.com/privacy.html)

---

## Enterprise Security, Zero-Egress Trust Pack & B2B Partner Kit

- **Security & Disclosure Policy:** [SECURITY.md](SECURITY.md) (`support@liebreichsoftware.com` · `<= 24h` acknowledgment / `<= 72h` triage SLA)
- **Art. 28 GDPR AVV & Zero-Egress Security Pack (PDF):** [liebreich-zero-egress-security-avv-2027.pdf](https://liebreichsoftware.com/assets/docs/liebreich-zero-egress-security-avv-2027.pdf)
- **Enterprise CAIQ-Lite v4.0.3 Security Questionnaire (PDF):** [liebreich-enterprise-caiq-lite-2027.pdf](https://liebreichsoftware.com/assets/docs/liebreich-enterprise-caiq-lite-2027.pdf)
- **CycloneDX 1.5 Portfolio SBOM Index (JSON):** [liebreich-sbom-index-2027.json](https://liebreichsoftware.com/assets/docs/liebreich-sbom-index-2027.json)
- **B2B2B Agency, Steuerberater & ERP White-Label Partner Kit (PDF):** [liebreich-b2b2b-agency-api-partner-kit-2027.pdf](https://liebreichsoftware.com/assets/docs/liebreich-b2b2b-agency-api-partner-kit-2027.pdf)
- **Trust Center & Pricing:** [liebreichsoftware.com/trust/](https://liebreichsoftware.com/trust/) · [liebreichsoftware.com/pricing/](https://liebreichsoftware.com/pricing/)

© 2027 Liebreich Software. All rights reserved.
