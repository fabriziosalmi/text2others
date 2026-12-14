import fs from 'node:fs';
import vm from 'node:vm';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';

const html = fs.readFileSync(new URL('./index.html', import.meta.url), 'utf8');

// 1. Air-gap static audit
const allowedUrls = new Set(['https://fabriziosalmi.github.io/privacy.html']);
const foundUrls = html.match(/https?:\/\/[^\s"'<>]+/gi) || [];
const disallowedUrls = foundUrls.filter(u => !allowedUrls.has(u));
assert.deepEqual(disallowedUrls, [], `index.html contains disallowed external URLs: ${disallowedUrls.join(', ')}`);
assert.equal(/<script[^>]+src=/i.test(html), false, 'index.html must contain zero external script tags');
assert.equal(/<link[^>]+href=/i.test(html), false, 'index.html must contain zero external link tags');
assert.equal(/\bfetch\s*\(|XMLHttpRequest|WebSocket\s*\(/i.test(html), false, 'index.html must contain zero network APIs');
assert.ok(html.includes("default-src 'none'") && html.includes("connect-src 'none'"), 'index.html must include strict air-gap CSP');
console.log('[PASS] Air-gap check: strict CSP enforced, zero network APIs, zero external assets');

// 2. Load exact engine from index.html
const match = html.match(/<script id="t2o-engine">([\s\S]*?)<\/script>/);
assert.ok(match, 'Could not find <script id="t2o-engine"> in index.html');

const sandbox = {
  TextEncoder,
  TextDecoder,
  btoa,
  atob,
  Uint8Array,
  Uint32Array,
  DataView,
  BigInt,
  JSON,
  Map,
  Set,
  Object,
  Array,
  String,
  Number,
  Math,
  Error,
  parseInt,
  globalThis: {}
};
sandbox.window = sandbox;
vm.runInNewContext(match[1], sandbox);

const { FORMATS, FORMAT_MAP, convert, inspectBytes, stringToBytes } = sandbox.Text2OthersEngine;
assert.equal(FORMATS.length, 100, `Expected 100 formats, got ${FORMATS.length}`);
console.log(`[PASS] Engine loaded: ${FORMATS.length} formats (${FORMATS.filter(f => f.bidirectional).length} bidirectional, ${FORMATS.filter(f => !f.bidirectional).length} hashes/checksums)`);

// 3. Round-trip tests for all 84 bidirectional formats
const lossyCaseFormats = new Set(['morse', 'nato', 'bacon', 'tap-code', 'a1z26']);
const fixedWordFormats = new Set(['uint16-be', 'uint16-le', 'uint32-be', 'uint32-le']);
const asciiOnlySamples = ['Hi', 'HELLO WORLD'];
const alignedSamples = ['', 'Hi!!', 'Hello, World!   '];
const unicodeSamples = ['', 'Hi', 'Hello, World!', 'café', '😀', '日本語 & €100'];

let passed = 0;

for (const fmt of FORMATS.filter(f => f.bidirectional)) {
  if (lossyCaseFormats.has(fmt.id)) {
    for (const sample of asciiOnlySamples) {
      const enc = convert(sample, 'text', fmt.id).output;
      const dec = convert(enc, fmt.id, 'text').output;
      assert.equal(dec, sample.toUpperCase(), `${fmt.id} round-trip failed for "${sample}" (encoded: ${enc})`);
      passed++;
    }
    continue;
  }

  if (fixedWordFormats.has(fmt.id)) {
    for (const sample of alignedSamples) {
      const enc = convert(sample, 'text', fmt.id).output;
      const dec = convert(enc, fmt.id, 'text').output;
      assert.equal(dec, sample, `${fmt.id} aligned round-trip failed for "${sample}" (encoded: ${enc})`);
      passed++;
    }
    continue;
  }

  for (const sample of unicodeSamples) {
    const enc = convert(sample, 'text', fmt.id).output;
    const dec = convert(enc, fmt.id, 'text').output;
    assert.equal(dec, sample, `${fmt.id} round-trip failed for "${sample}" (encoded: ${enc})`);
    passed++;
  }
}

// Arbitrary 12-byte binary round-trip for all byte-safe formats (divisible by 2 and 4)
const rawByteFormats = [
  'binary', 'hex', 'decimal', 'octal', 'base36', 'bcd',
  'gray-code', 'int8', 'hex-le', 'binary-lsb',
  'base64', 'base64url', 'base64url-padded', 'base32', 'base32hex', 'base32-crockford',
  'zbase32', 'base32-geohash', 'base45', 'base58', 'base58check', 'base62', 'base91',
  'ascii85', 'z85', 'rfc1924-base85', 'bech32', 'bech32m',
  'base16', 'quoted-printable', 'uuencode', 'xxencode', 'yenc', 'url', 'c-hex',
  'hex-colon', 'intel-hex', 'srec',
  'uleb128', 'sleb128', 'cobs', 'slip', 'tlv-hex',
  'uint16-be', 'uint16-le', 'uint32-be', 'uint32-le',
  'byte-array', 'hexdump', 'data-uri', 'python-bytes', 'c-string', 'shell-ansi-c',
  'go-bytes', 'rust-bytes', 'sql-hex', 'base64-mime', 'pem-block', 'yaml-binary', 'asm-db',
  'braille', 'zero-width', 'brainfuck'
];
const rawBytes = new Uint8Array([0x00, 0x00, 0x01, 0x0a, 0x20, 0x7f, 0x80, 0xc0, 0xdb, 0xde, 0xad, 0xff]);
for (const id of rawByteFormats) {
  const fmt = FORMAT_MAP[id];
  const encoded = fmt.encode(rawBytes, { encoding: 'utf-8', delimiter: 'space', prefix: 'none', letterCase: 'lower' });
  const decoded = fmt.decode(encoded, { encoding: 'utf-8' });
  assert.deepEqual(Array.from(decoded), Array.from(rawBytes), `Raw bytes round-trip failed for ${id}`);
  passed++;
}

// Delimiters & Prefixes
for (const delimiter of ['space', 'none', 'comma', 'newline', 'dash', 'colon', 'custom']) {
  for (const prefix of ['none', 'standard']) {
    for (const id of ['binary', 'hex', 'octal', 'hex-le']) {
      if (delimiter === 'none' && prefix === 'standard') continue;
      const opts = { encoding: 'utf-8', delimiter, customDelimiter: ' | ', prefix, letterCase: 'upper' };
      const enc = convert('Hello, é!', 'text', id, opts).output;
      const dec = convert(enc, id, 'text', opts).output;
      assert.equal(dec, 'Hello, é!', `${id} failed with delimiter=${delimiter} prefix=${prefix}`);
      passed++;
    }
  }
}

// Character Encodings
for (const enc of ['utf-8', 'utf-16be', 'utf-16le', 'iso-8859-1']) {
  const sample = enc === 'iso-8859-1' ? 'café 123' : 'Hello café 😀';
  const hex = convert(sample, 'text', 'hex', { encoding: enc }).output;
  const back = convert(hex, 'hex', 'text', { encoding: enc }).output;
  assert.equal(back, sample, `Encoding ${enc} round-trip failed`);
  passed++;
}

console.log(`[PASS] ${passed} bidirectional round-trip assertions passed`);

// 4. Hash & Checksum test vectors (all 16 pure-JS hashes/checksums)
const hashInputs = ['', 'abc', '123456789', 'Hello, World!', 'café 😀', 'a'.repeat(200)];
for (const s of hashInputs) {
  const buf = Buffer.from(s, 'utf8');
  for (const [id, alg] of [
    ['sha3-512', 'sha3-512'],
    ['sha3-256', 'sha3-256'],
    ['blake2s-256', 'blake2s256'],
    ['sha512', 'sha512'],
    ['sha384', 'sha384'],
    ['sha256', 'sha256'],
    ['sha224', 'sha224'],
    ['sha1', 'sha1'],
    ['md5', 'md5']
  ]) {
    assert.equal(
      convert(s, 'text', id).output,
      crypto.createHash(alg).update(buf).digest('hex'),
      `${id} mismatch for length ${s.length}`
    );
  }
}
// Ethereum Keccak-256 reference vectors
assert.equal(
  convert('', 'text', 'keccak-256').output,
  'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
  'Keccak-256 empty vector mismatch'
);
assert.equal(
  convert('abc', 'text', 'keccak-256').output,
  '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45',
  'Keccak-256 "abc" vector mismatch'
);
// Standard CRC / non-crypto checksum check values
assert.equal(convert('123456789', 'text', 'crc32').output, 'cbf43926', 'CRC32 check value mismatch');
assert.equal(convert('123456789', 'text', 'crc16-ccitt').output, '29b1', 'CRC-16/CCITT-FALSE check value mismatch');
assert.equal(convert('123456789', 'text', 'crc16-modbus').output, '4b37', 'CRC-16/MODBUS check value mismatch');
assert.equal(convert('Wikipedia', 'text', 'adler32').output, '11e60398', 'Adler-32 check value mismatch');
assert.equal(convert('foobar', 'text', 'fnv1a').output, 'bf9cf968', 'FNV-1a check value mismatch');
assert.equal(convert('hello', 'text', 'djb2').output, '0f923099', 'DJB2 check value mismatch');
console.log('[PASS] All 16 pure-JS hashes & checksums match reference vectors');

// 5. Negative / Error & Checksum Tamper tests
assert.throws(() => convert('0102', 'binary', 'text'), /Invalid binary/);
assert.throws(() => convert('abc', 'hex', 'text'), /odd length/);
assert.throws(() => convert('!!!', 'base64', 'text'), /Invalid Base64/);
assert.throws(() => convert('0OIl', 'base58', 'text'), /Invalid Base58/);
assert.throws(() => convert('é', 'text', 'binary', { encoding: 'ascii' }), /Non-ASCII/);
assert.throws(() => convert('+[]', 'brainfuck', 'text'), /limit exceeded/);
assert.throws(() => convert('200', 'int8', 'text'), /out of range/);
assert.throws(() => convert('not-a-uri', 'data-uri', 'text'), /Invalid Data URI/);

// Tampered checksums MUST fail
const b32 = convert('Hello', 'text', 'bech32').output;
const tamperedB32 = b32.slice(0, -1) + (b32.endsWith('q') ? 'p' : 'q');
assert.throws(() => convert(tamperedB32, 'bech32', 'text'), /checksum/);

const b58c = convert('Hello', 'text', 'base58check').output;
const tamperedB58c = b58c.slice(0, -1) + (b58c.endsWith('1') ? '2' : '1');
assert.throws(() => convert(tamperedB58c, 'base58check', 'text'), /checksum/);

const ihex = convert('Hello', 'text', 'intel-hex').output;
assert.throws(() => convert(ihex.replace('4865', '4866'), 'intel-hex', 'text'), /checksum/);

const srec = convert('Hello', 'text', 'srec').output;
assert.throws(() => convert(srec.replace('4865', '4866'), 'srec', 'text'), /checksum/);

console.log('[PASS] All 12 negative / checksum tamper checks passed');

// 6. Byte inspector units point at the real bytes
const units = (bytes, encoding) => Array.from(inspectBytes(bytes, encoding), u => ({ ...u }));
const unitBytes = (bytes, encoding) => units(bytes, encoding).map(u =>
  Array.from(bytes.subarray(u.start, u.start + u.length), b => b.toString(16).padStart(2, '0')).join(' '));

const ffA = convert('ff 41', 'hex', 'text').bytes;
assert.deepEqual(unitBytes(ffA, 'utf-8'), ['ff', '41'], 'Inspector must show ff and 41 for invalid UTF-8');
assert.deepEqual(units(ffA, 'utf-8').map(u => [u.cp, u.valid]), [[0xfffd, false], [0x41, true]]);

const cut = stringToBytes('a'.repeat(255) + 'é', 'utf-8').subarray(0, 256);
const cutUnits = unitBytes(cut, 'utf-8');
assert.equal(cutUnits.length, 256);
assert.equal(cutUnits[255], 'c3', 'A character cut by the display limit must show only its bytes in the data');

for (const bad of [[0xc0, 0x80], [0xe0, 0x80, 0x80], [0xed, 0xa0, 0x80], [0xf4, 0x90, 0x80, 0x80], [0xe2, 0x82], [0x80]]) {
  const bytes = new Uint8Array(bad);
  const badUnits = units(bytes, 'utf-8');
  assert.ok(badUnits.every(u => !u.valid && u.length === 1), `Invalid sequence ${bad} must be split into single bytes`);
  assert.equal(badUnits.reduce((sum, u) => sum + u.length, 0), bytes.length);
}

// Valid text is grouped exactly like decoding and re-encoding each character
for (const [text, encoding] of [['café 😀', 'utf-8'], ['日本語 & €100\n', 'utf-8'], ['Hello', 'ascii'], ['café ÿ', 'iso-8859-1']]) {
  const bytes = stringToBytes(text, encoding);
  const expected = Array.from(text, ch => Array.from(stringToBytes(ch, encoding), b => b.toString(16).padStart(2, '0')).join(' '));
  assert.deepEqual(unitBytes(bytes, encoding), expected, `Inspector grouping changed for valid ${encoding} text "${text}"`);
  assert.deepEqual(units(bytes, encoding).map(u => u.cp), Array.from(text, ch => ch.codePointAt(0)));
}

assert.deepEqual(unitBytes(new Uint8Array([0x41, 0xc1]), 'ascii'), ['41', 'c1'], 'ASCII inspector must show the real byte');
console.log('[PASS] Byte inspector shows only bytes present in the data');
