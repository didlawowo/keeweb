'use strict';
// Test-only deterministic synthetic KDBX envelopes. Never reuse these
// fixed salts, IVs, password or low KDF rounds for real databases.
// Node's built-in crypto implements every cryptographic primitive.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64 = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const hex = s => Buffer.from(s, 'hex');
const sha = (alg, ...parts) => crypto.createHash(alg).update(Buffer.concat(parts)).digest();
const mac = (key, ...parts) => crypto.createHmac('sha256', key).update(Buffer.concat(parts)).digest();
const field = (id, value) => Buffer.concat([Buffer.from([id]), u32(value.length), value]);
const variant = (type, key, value) => Buffer.concat([Buffer.from([type]), u32(Buffer.byteLength(key)), Buffer.from(key), u32(value.length), value]);
const salt = Buffer.alloc(32, 0x11), master = Buffer.alloc(32, 0x22), iv = Buffer.alloc(16, 0x33);
const rounds = 100;
const kdf = Buffer.concat([hex('0001'), variant(0x42, '$UUID', hex('c9d9f39a628a4460bf740d08c18a4fea')), variant(0x42, 'S', salt), variant(0x05, 'R', u64(rounds)), Buffer.from([0])]);
const header = Buffer.concat([hex('03d9a29a67fb4bb501000400'), field(2, hex('31c1f2e6bf714350be5805216afc5aff')), field(3, u32(0)), field(4, master), field(7, iv), field(11, kdf), field(0, Buffer.alloc(0))]);
const composite = sha('sha256', sha('sha256', Buffer.from('synthetic-fixture-only')));
let transformed = composite;
for (let i = 0; i < rounds; i++) {
    const cipher = crypto.createCipheriv('aes-256-ecb', salt, null);
    cipher.setAutoPadding(false);
    transformed = Buffer.concat([cipher.update(transformed), cipher.final()]);
}
transformed = sha('sha256', transformed);
const encryptionKey = sha('sha256', master, transformed);
const hmacKey = sha('sha512', master, transformed, Buffer.from([1]));
const blockKey = index => sha('sha512', u64(index), hmacKey);
const block = (index, data) => Buffer.concat([mac(blockKey(index), u64(index), u32(data.length), data), u32(data.length), data]);
const inner = Buffer.concat([field(1, u32(3)), field(2, Buffer.alloc(64, 0x44)), field(0, Buffer.alloc(0))]);
function wrap(xml) {
    const cipher = crypto.createCipheriv('aes-256-cbc', encryptionKey, iv);
    const encrypted = Buffer.concat([cipher.update(Buffer.concat([inner, Buffer.from(xml)])), cipher.final()]);
    return Buffer.concat([header, sha('sha256', header), mac(blockKey(0xffffffffffffffffn), header), block(0, encrypted), block(1, Buffer.alloc(0))]);
}
const base = '<KeePassFile><Meta/><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>Synthetic group</Name><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID><String><Key>Title</Key><Value>Synthetic title</Value></String><String><Key>VendorField</Key><Value>synthetic &amp; custom</Value></String><CustomData><Item><Key>VendorData</Key><Value>synthetic metadata</Value></Item></CustomData></Entry></Group></Root></KeePassFile>';
// The inner stream is shared by protected fields in document order.
// OpenSSL's ChaCha20 IV contains the little-endian counter followed by the
// 96-bit nonce. The fixed key is the same synthetic key in the inner header.
const innerHash = sha('sha512', Buffer.alloc(64, 0x44));
const stream = crypto.createCipheriv('chacha20', innerHash.subarray(0, 32),
    Buffer.concat([Buffer.alloc(4), innerHash.subarray(32, 44)]));
const protect = value => stream.update(Buffer.from(value)).toString('base64');
const current = protect('current-fake-password');
const historical = protect('old-fake-password');
const patchXml = base
    .replace('<CustomData>', '<String><Key>Password</Key><Value Protected="True">' + current + '</Value></String><CustomData>')
    .replace('</Entry>', '<History><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID><String><Key>Title</Key><Value>Historical title</Value></String><String><Key>Password</Key><Value Protected="True">' + historical + '</Value></String></Entry></History></Entry><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID><String><Key>Title</Key><Value>Sibling</Value></String></Entry>');
const cases = {
    patch: patchXml,
    patch_unknown: patchXml.replace('</CustomData>', '<Item><Key>Other</Key><Value>synthetic</Value><VendorExtra/></Item></CustomData>'),
    representable: base,
    unknown_element: base.replace('</Entry>', '<VendorExtension>synthetic extra</VendorExtension></Entry>'),
    unknown_attribute: base.replace('<Value>Synthetic title', '<Value VendorFlag="synthetic">Synthetic title'),
    unknown_custom_data: base.replace('</Item>', '<VendorExtra>synthetic extra</VendorExtra></Item>'),
    lost_value: base.replace('</Entry>', '<AutoType><Enabled>True</Enabled><DataTransferObfuscation>99</DataTransferObfuscation></AutoType></Entry>'),
};
// Without an argument, refresh the ignored directory read by the Rust tests.
// An explicit directory is never overwritten.
const explicit = process.argv[2];
const output = explicit || path.join(__dirname, '../../fixtures/generated-roundtrip');
if (!explicit) fs.mkdirSync(output, { recursive: true });
for (const [name, xml] of Object.entries(cases)) {
    fs.writeFileSync(path.join(output, name + '.kdbx'), wrap(xml), { flag: explicit ? 'wx' : 'w' });
}
