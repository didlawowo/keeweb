# T3 / T3b — synthetic KDBX round-trip

The normal workspace test suite runs the tests in `roundtrip.rs` through the
writer module. They create synthetic KDBX 4.1 files in a temporary directory,
modify protected and unprotected fields, verify the entire parsed database,
and check custom fields, attachment bytes/protection, history and the original
file. No real vault or credential is needed.

## Fail-closed XML gate (T3b)

The writer obtains authenticated source and candidate XML using
`Database::get_xml`. It compares the source elements, attributes and leaf
values to the candidate before staging any file. The comparison retains
multiplicity, the order of repeated non-map elements and the relative order
of groups and entries. Entry string/binary
fields and custom data, custom icons and deleted objects are matched by their
keys/UUIDs rather than map iteration order. Attribute ordering, entity spelling,
indentation between elements and serializer-added defaults are not treated as
data loss. Only the requested entry fields may change or be added. The encrypted
inner stream changes on each save: the known protection flag's equivalent
boolean spellings are normalized; known protected String/Value text is
checked via the full reopened database's plaintext model rather than comparing
randomized ciphertext. Ambiguous replacement characters in protected source
values are refused because keepass decodes these with UTF-8 loss replacement.
A history preceding protected current fields is also refused if it contains
protected data: keepass consumes the current fields first, so that ordering
cannot safely use its decrypted model as proof.

An original node, attribute or value that cannot be matched yields
`WriteError::XmlLoss`, with the structural path (element/attribute names,
not field values). This check occurs entirely in memory, before the
same-directory encrypted temporary candidate is created. The original is
never modified here. Unsupported XML syntax is rejected, not skipped. This
is a deliberately restricted XML reader, not a general XML canonicalization
implementation: for example, comments, CDATA, processing instructions other
than the initial XML declaration and DTDs are refused; lexical changes in
values that cannot be proven equivalent may also cause conservative refusal.
The original parser's input and decompression limitations still apply.
The independent KeePassXC check remains necessary; no contribution to or fork
of keepass is planned.

The test generator `generate.cjs` uses only Node's built-in crypto and FS
modules (no npm install, no network). It constructs deterministic authenticated
KDBX 4.1 synthetic envelopes around XML containing a supported custom field
and custom data item, unknown element, unknown attribute, additional unknown
custom data child, and a known enum value that keepass normalizes. The tests
prove these files authenticate and are readable before checking refusal,
the named error, unchanged original bytes and no leftover candidate.
The generator's fixed test salts, IVs, password and cheap KDF are intentionally
unsafe for real vaults and never used by product code.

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

Record the CLI version, exit codes and compare the title, username, URL and
custom field against the synthetic generator. If a T1 vault is refused, record
the XML path; do not bypass the guard. In KeePassXC's GUI, also check the rich
fixture's history (old fake password), protected attachment (bytes 01 02 03),
and protected current field. Remove the temporary output directory afterwards.

## Limits

The pinned keepass 0.18.5 supports saving only KDBX 4.1. KDBX 4.0 inputs are
upgraded explicitly if preservation can be verified; writing a 4.0 output is
not implemented. KDBX 3.1 input is refused. Vaults that cannot be verified
against the rewritten XML cannot be saved using this writer. Files rejected
by the upstream parser are also refused. The candidate API deliberately does
not rename over the destination; storage owns the external-change check,
locking and atomic publication. An alternative backend must meet the same
preservation requirement before staging.
