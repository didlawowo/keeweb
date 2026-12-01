# T3 — synthetic KDBX round-trip

The normal workspace test suite runs the tests in `roundtrip.rs` through the
writer module. They create synthetic KDBX 4.1 files in a temporary directory,
modify a protected field, verify the entire parsed database and check custom
fields, attachment bytes/protection, history, and the original file. No real
vault or credential is needed.

## Independent KeePassXC check (not executed in the worker)

Run at the repository root on a machine with Rust 1.92, Node/npm and
`keepassxc-cli` installed. Use a fresh output directory:

```sh
npm install --prefix fixtures --ignore-scripts --no-package-lock --no-audit --no-fund
node fixtures/generate.cjs
node fixtures/verify.cjs
export KEEWEB_T3_OUTPUT="$(mktemp -d)"
cargo test -p vault-core --locked export_for_keepassxc -- --ignored
keepassxc-cli --version
for v in 4.0 4.1; do
    printf '%s\n' synthetic-fixture-only | keepassxc-cli show -q -a Title -a UserName -a URL "$KEEWEB_T3_OUTPUT/roundtrip-$v.kdbx" 'Synthetic example'
done
printf '%s\n' synthetic-fixture-only | keepassxc-cli show -q -a Title -a UnknownVendorField "$KEEWEB_T3_OUTPUT/rich-4.1.kdbx" 'Synthetic group/Synthetic example'
```

Record the CLI version, exit codes, and compare the title, username, URL and
custom field against the synthetic generator. In KeePassXC's GUI, also check
the rich fixture's history (old fake password), protected attachment (bytes
01 02 03), and protected current field. The exports contain only synthetic
values. Remove the temporary output directory after checking.

## Remaining compatibility gate

The pinned keepass 0.18.5 supports saving only KDBX 4.1. KDBX 4.0 inputs are
upgraded explicitly; writing a 4.0 output is not implemented. KDBX 3.1 input
is refused by the writer.

The semantic comparison uses the full keepass database, not the T2 projection.
Arbitrary XML elements that the upstream parser does not represent can be
silently discarded before this comparison. Unknown *named entry fields* are
covered, but this is not proof of opaque extension preservation. Independent
verification and an upstream fix or an approved alternative are required
before integrating this writer into the application or publishing real vaults.
The candidate API deliberately does not rename over the destination; storage
(T4) owns the external-change check, locking and atomic publication.
