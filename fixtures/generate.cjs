'use strict';

// Test tooling only: use the existing KDBX library rather than implementing crypto.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { Kdbx, Credentials, ProtectedValue, Consts } = require('kdbxweb');

const OUTPUT = path.join(__dirname, 'generated');
// Public, deliberately fake test values. Never use these for a real vault.
const TEST_PASSWORD = 'synthetic-fixture-only';
const ENTRY_TITLE = 'Synthetic example';
const ENTRY_USERNAME = 'fixture@example.invalid';
const ENTRY_PASSWORD = 'not-a-real-password';

function credentials() {
    return new Credentials(ProtectedValue.fromString(TEST_PASSWORD));
}

async function generate(major, minor) {
    const db = Kdbx.create(credentials(), 'Synthetic fixture');
    db.setVersion(major);
    // Select the minor version before serialization, including the authenticated header.
    db.header.versionMinor = minor;
    if (major === 4) {
        db.setKdf(Consts.KdfId.Aes);
    }

    const entry = db.createEntry(db.getDefaultGroup());
    entry.fields.set('Title', ENTRY_TITLE);
    entry.fields.set('UserName', ENTRY_USERNAME);
    entry.fields.set('Password', ProtectedValue.fromString(ENTRY_PASSWORD));
    entry.fields.set('URL', 'https://example.invalid');

    const serialized = await db.save();
    const bytes = Buffer.from(serialized);
    assert.ok(bytes.length > 12 && bytes.length < 64 * 1024, 'fixture size');
    assert.equal(bytes.readUInt32LE(0), 0x9aa2d903);
    assert.equal(bytes.readUInt32LE(4), 0xb54bfb67);
    assert.equal(bytes.readUInt16LE(8), minor);
    assert.equal(bytes.readUInt16LE(10), major);

    // Check that each generated database really decrypts and contains the fake entry.
    const reopened = await Kdbx.load(serialized, credentials());
    const entries = reopened.getDefaultGroup().entries;
    assert.equal(entries.length, 1);
    assert.equal(entries[0].fields.get('Title'), ENTRY_TITLE);
    assert.equal(entries[0].fields.get('UserName'), ENTRY_USERNAME);
    assert.equal(entries[0].fields.get('Password').getText(), ENTRY_PASSWORD);

    const filename = 'synthetic-' + major + '.' + minor + '.kdbx';
    await fs.writeFile(path.join(OUTPUT, filename), bytes);
    console.log(filename + ': ' + bytes.length + ' bytes; verified');
}

async function main() {
    await fs.mkdir(OUTPUT, { recursive: true });
    for (const [major, minor] of [[3, 1], [4, 0], [4, 1]]) {
        await generate(major, minor);
    }
}

main().catch((error) => {
    console.error('Synthetic fixture generation failed:', error);
    process.exitCode = 1;
});
