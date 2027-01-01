# Synthetic KDBX fixtures (T1)

This directory contains test-only tooling, not product code. No input database,
real credentials, or external vault is required or accepted by the generator.

Run from the repository root with Node.js 22, npm and Git:

```sh
npm install --prefix fixtures --ignore-scripts --no-package-lock --no-audit --no-fund
node fixtures/generate.cjs
node fixtures/verify.cjs
node tests/roundtrip/generate.cjs
```

Run these commands before `cargo test`: the Rust tests never start npm or node,
and fail with a pointer to this file when a fixture is missing. The last command
needs no npm package and writes the round-trip vaults to
`fixtures/generated-roundtrip/`, also ignored by Git.

The exact `kdbxweb@2.0.4` version is the library declared in the original
KeeWeb reference. Its two upstream Git dependencies are pinned by commit in its
package manifest. They may require GitHub HTTPS access. If SSH is unavailable,
configure Git to use HTTPS for GitHub Git URLs. No legacy application dependency
installation is needed.

Output (ignored by Git):

| File | Version | KDF |
| --- | --- | --- |
| `generated/synthetic-3.1.kdbx` | 3.1 | AES-KDF |
| `generated/synthetic-4.0.kdbx` | 4.0 | AES-KDF |
| `generated/synthetic-4.1.kdbx` | 4.1 | AES-KDF |

All files contain one fake entry and use the public test password
`synthetic-fixture-only`. The generator checks the file signature, exact version,
size and successful reopening with the expected entry in memory. The separate
verifier checks the exact three output filenames, regular files (no symlinks),
file lengths (>12 and <64 KiB), signatures and major/minor versions directly on
disk, including ignored files. Exact byte sizes are not fixed because the
serialized data includes randomness. The verifier is not an independent KDBX
decryption or integrity check. CI runs both scripts on pull requests targeting
and pushes to `rewrite/rust`. The output is reproducible
in structure and content, not byte-for-byte (random salts, IVs and UUIDs).
Do not use these credentials or databases outside tests. The broader fixtures
matrix and independent KeePassXC interoperability/round-trip tests belong to
subsequent KDBX work; T1 only provides the three required small fixtures.
