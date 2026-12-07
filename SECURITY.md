# Security Policy

## Threat Model and Air-Gap Guarantees

`text2others` is designed to process sensitive strings, keys, certificates, and binary payloads locally without network exposure:

- All conversions run client-side inside `index.html` with zero runtime dependencies.
- A strict meta Content-Security-Policy (`default-src 'none'; connect-src 'none'; font-src 'none'; object-src 'none'; frame-src 'none'`) blocks outbound subresource and network requests at the browser level.
- The CI test suite (`node test.mjs`) statically verifies that `index.html` contains no external scripts, stylesheets, network APIs, or unauthorized URLs.
- No cookies, analytics, telemetry, or `localStorage` identifiers are written.

## Reporting a Vulnerability

If you discover a security issue (such as a CSP bypass, XSS vector, denial-of-service in a decoder, or cryptographic digest mismatch), please report it privately rather than opening a public issue:

- Email: fabrizio.salmi@gmail.com
- Include a minimal reproduction input and the expected versus observed behavior.
