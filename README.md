# text2others

Self-contained, air-gapped universal text and binary data converter delivered as a single HTML file. Runs entirely in the browser over `file://` or GitHub Pages with zero external dependencies, zero network calls, and a browser-enforced Content-Security-Policy.

Live deployment: https://fabriziosalmi.github.io/text2others/

## Why text2others

- **Provably air-gapped**: single `index.html` file with `default-src 'none'; connect-src 'none'` CSP. Copy it onto an offline workstation and open it directly in any modern browser.
- **100 real formats**: 84 bidirectional formats (7,056 bidirectional pairs, 8,400 total `From -> To` combinations) plus 16 pure-JS cryptographic hashes and checksums that work even over `file://` where `crypto.subtle` is unavailable.
- **Universal byte pipeline**: every bidirectional format decodes to and encodes from raw `Uint8Array` bytes, supporting multi-byte UTF-8, UTF-16 BE/LE, ISO-8859-1, 7-bit ASCII, and arbitrary binary files.
- **Built for daily engineering work**: live `All Formats` side-by-side matrix with instant search (`Cmd/Ctrl + K`), live `Character & Byte Inspector`, `Find selection` byte highlighting, drag-and-drop file loading, and `.txt` / raw `.bin` export.

## Supported Formats (100)

| Category | Count | Formats | Direction |
| :--- | ---: | :--- | :--- |
| Text | 1 | Plain Text (UTF-8, 7-bit ASCII, ISO-8859-1, UTF-16 BE/LE) | Bidirectional |
| Numeric Bases | 10 | Binary (Base 2), Binary (LSB-First), Gray Code (8-bit), Hexadecimal (Base 16), Hexadecimal (Little-Endian), Decimal (Base 10), Signed Int8 (-128..127), Octal (Base 8), Base36 (Per-Byte), BCD (Binary-Coded Decimal) | Bidirectional |
| Binary-to-Text | 16 | Base64 (RFC 4648), Base64URL, Base64URL (Padded), Base32 (RFC 4648), Base32hex, Base32 (Crockford), z-base-32, Base45 (RFC 9285 / QR), Base58 (Bitcoin), Base62, basE91, Ascii85 / Base85 (Adobe), Z85 (ZeroMQ), Base16 (RFC 4648), Quoted-Printable (MIME), UUencode | Bidirectional |
| RFC & Firmware | 10 | Bech32 (BIP-173), Bech32m (BIP-350), Base58Check (SHA256d), Base32 (Geohash), Base85 (RFC 1924), yEnc (Usenet), XXencode (Unix), OpenSSL Colon Hex (`XX:YY`), Intel HEX (`.hex`), Motorola S-Record (`S19`) | Bidirectional |
| Wire & Embedded | 10 | ULEB128 (Varint Hex), SLEB128 (Signed Varint), DJB Netstring, COBS (Consistent Overhead Byte Stuffing), SLIP Framing (RFC 1055), TLV Frame, Uint16 BE/LE, Uint32 BE/LE | Bidirectional |
| Web & Code | 11 | URL / Percent-Encoding, HTML Entities (Hex), XML Decimal Entities, Unicode Code Points (`U+`), JS / JSON Unicode Escape, Java / Strict JSON `\uXXXX` Surrogates, C / Python Hex Escape (`\x`), CSS Escape Sequence, Punycode (RFC 3492), Byte Array, Hex Dump (Canonical `xxd`) | Bidirectional |
| Dev & Infra | 13 | Data URI (Base64), JSON String Literal, Python Bytes (`b'...'`), C / C++ String Literal, Bash / Zsh ANSI-C (`$'...'`), PowerShell `-EncodedCommand` (UTF-16LE Base64), Go Byte Slice (`[]byte`), Rust Byte Slice (`&[u8]`), SQL Hex Literal (`X'...'`), Base64 MIME (76-char wrap), PEM Block (64-char wrap), YAML `!!binary` Block, x86 / ARM Assembly (`db`) | Bidirectional |
| Classical & Telecom | 13 | Morse Code (ITU), NATO Phonetic Alphabet, Braille Unicode (8-dot Bytes), Bacon's Cipher (A/B), Tap Code (Polybius 5x5), A1Z26, Caesar Cipher (+3), ROT13, ROT47, Atbash, Reversed Text, Zero-Width Steganography, Brainfuck Program | Bidirectional |
| Hashes & Checksums | 16 | SHA3-512 (FIPS 202), SHA3-256 (FIPS 202), Keccak-256 (Ethereum), BLAKE2s-256 (RFC 7693), SHA-512, SHA-384, SHA-256, SHA-224, SHA-1, MD5, CRC32 (IEEE 802.3), CRC-16/CCITT-FALSE, CRC-16/MODBUS, Adler-32, FNV-1a (32-bit), DJB2 (32-bit) | One-way (pure JS) |

## Quick Start

### Offline (Air-Gapped)

Download or copy `index.html` and open it directly in any browser:

```bash
open index.html
```

### Local Static Server

```bash
python3 -m http.server 8765 --bind 127.0.0.1
```

### Keyboard Shortcuts

- `Cmd/Ctrl + Shift + S`: swap `From` and `To` formats and feed output back as input.
- `Cmd/Ctrl + K`: switch to `All Formats` and focus the format filter.

## Verification

Run the automated test suite with Node.js 18+:

```bash
node test.mjs
```

The test suite extracts `<script id="t2o-engine">` directly from `index.html` and verifies:

- Static air-gap compliance (strict CSP present, zero network APIs, zero external scripts/stylesheets/assets).
- 591 bidirectional round-trip assertions across ASCII, multi-byte UTF-8, raw binary bytes, delimiters, prefixes, and character encodings.
- All 16 pure-JS hashes and checksums against `node:crypto` and official NIST/IEEE/Ethereum reference vectors.
- 12 negative and checksum-tamper checks (including Bech32, Base58Check, Intel HEX, and Motorola S-Record integrity failures).

## Privacy and Security

This tool runs 100% client-side with zero telemetry, zero cookies, and a strict Content-Security-Policy. When accessed via GitHub Pages, the canonical [Privacy & Legal Notice](https://fabriziosalmi.github.io/privacy.html) applies. See [SECURITY.md](SECURITY.md) for the threat model and vulnerability reporting.

## Contributing and License

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines. Licensed under the [MIT License](LICENSE).
