# Contributing to text2others

Contributions are welcome, especially new RFC, cryptographic, firmware, or wire-protocol formats, edge-case bug fixes, and accessibility improvements.

## Non-Negotiable Constraints

1. **Single-file and air-gapped**: All application code, styles, and icons live inside `index.html`. External stylesheets, fonts, CDN scripts, `fetch`, `XMLHttpRequest`, and `WebSocket` calls are prohibited and fail the CI air-gap gate.
2. **Strict Content-Security-Policy**: Keep `default-src 'none'` and `connect-src 'none'` intact in `<head>`.
3. **Zero external runtime dependencies**: Every encoder, decoder, hash, and checksum must be implemented in pure, readable JavaScript that runs offline over `file://`.
4. **No filler formats**: Only real, documented specifications (RFC, BIP, FIPS, IEEE, firmware, embedded, wire protocol, or established developer encodings).

## Adding a Format

1. Implement the encoder (and decoder, if bidirectional) inside `<script id="t2o-engine">` in `index.html`.
2. Register the format in `FORMATS` with accurate metadata (`category`, `bidirectional`, `usesDelimiter`, `usesPrefix`, `usesCase`).
3. Update `test.mjs`:
   - Add round-trip coverage (Unicode and arbitrary binary bytes where applicable).
   - Add reference test vectors for hashes, checksums, or RFC formats.
   - Add at least one negative or checksum-tamper test for formats that validate integrity.
4. Update the format count and table in `README.md`.

## Local Verification

Run the automated suite before opening a pull request:

```bash
node test.mjs
```

All checks must pass without warnings or skipped assertions.

## Commit Hygiene

Use Conventional Commits with a clear scope and a subject describing the resulting behavior:

- `feat(formats): add Bech32m BIP-350 encoder and decoder`
- `fix(punycode): preserve leading ASCII whitespace during decode`
- `docs(readme): document Intel HEX checksum validation`
- `chore(ci): pin actions/checkout digest`
