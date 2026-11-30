'use strict';

// Independent on-disk checks; no KDBX library or credentials required.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');

const OUTPUT = path.join(__dirname, 'generated');
const VERSIONS = [[3, 1], [4, 0], [4, 1]];

async function main() {
    const expected = VERSIONS.map(([major, minor]) => 'synthetic-' + major + '.' + minor + '.kdbx');
    const actual = await fs.readdir(OUTPUT);
    assert.deepEqual(actual.sort(), expected.slice().sort(), 'exact generated file set');

    for (const [major, minor] of VERSIONS) {
        const name = 'synthetic-' + major + '.' + minor + '.kdbx';
        const filename = path.join(OUTPUT, name);
        const stat = await fs.lstat(filename);
        assert.ok(stat.isFile(), name + ': must be a regular file');
        assert.ok(stat.size > 12 && stat.size < 64 * 1024, name + ': size out of bounds');

        const bytes = await fs.readFile(filename);
        assert.equal(bytes.length, stat.size, name + ': file size mismatch');
        assert.equal(bytes.readUInt32LE(0), 0x9aa2d903, name + ': first signature');
        assert.equal(bytes.readUInt32LE(4), 0xb54bfb67, name + ': second signature');
        assert.equal(bytes.readUInt16LE(8), minor, name + ': minor version');
        assert.equal(bytes.readUInt16LE(10), major, name + ': major version');
        console.log(name + ': ' + bytes.length + ' bytes; on-disk checks passed');
    }
}

main().catch((error) => {
    console.error('Synthetic fixture verification failed:', error);
    process.exitCode = 1;
});
