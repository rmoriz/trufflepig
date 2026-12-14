# trufflepig

Credential detection in byte blobs for Rust with declarative rules. No
filesystem traversal, no network verification, no CLI: one keyword-gated scan
over `&[u8]`.

## Usage

```rust
let hits = trufflepig::scan(blob);        // Vec<Finding<'_>>, capped at 1000
let blocked = trufflepig::contains(blob); // early exit at the first finding
let info = trufflepig::detector("stripe");

for hit in &hits {
    println!("{} at {:?}", hit.detector, hit.span()); // do not log hit.secret()
}
```

`Finding` carries named `Part`s. Single rules have one part with role
`"secret"`; pair rules (e.g. `aws_access_keys`) have several (e.g.
`access_key_id`, `secret_access_key`) and only match when all parts occur
within `max_distance` bytes (1024 by default).
`hit.secret()` and `hit.span()` are shortcuts for the first part.

Policies such as "off / warn / error" belong to the caller; the crate only
reports findings. Decompress gzip/tar before scanning if the upload is
compressed, and do not log secret bytes.

The shared engine over the active rules is compiled lazily on first use
(`trufflepig::engine()`); `Engine::new()` and `Engine::new_all()` build
explicit engines over the active or all extracted rules.

## Rules

- `rules/rules.json` — the rule meta format: id, name, keywords, expanded
  regexes, secret groups, declarative filters (entropy, requires_digit,
  false-positive literals), single/pair kind and an extraction status. Only
  rules marked `auto` are compiled into the crate; `manual` and `unsupported`
  entries stay in the file with a reason.
- `rules/vectors.json` — golden regex results used by the tests.
- `rules/samples.json` — one deterministic dummy string per regex slot: a
  matching, realistic-looking positive sample with the expected secret.
- `src/generated/rules.rs` — generated from `rules.json`; `auto` rules only.
- The rule data is functional only (keywords, regexes, filter parameters,
  provider names) and contains no prose or code from the reference scanner.
  License: MIT, see `LICENSE`.

## Rule tooling

```bash
cargo run -p xtask -- gen       # regenerate src/generated/rules.rs from rules/rules.json
cargo run -p xtask -- samples   # regenerate rules/samples.json dummy samples
cargo run -p xtask -- check     # fail if rules.rs or samples.json are out of sync
cargo run -p xtask -- validate  # every auto regex translates to Rust and compiles
cargo run -p xtask -- report    # coverage by status/kind plus every gap with reason
cargo test
```

## Limits

- No verification against provider APIs and no decoding layers (gzip, base64,
  hex) inside the crate.
- The whole blob is scanned. The upstream reference scanner only hands a
  detector a ±512-byte window around each keyword hit; scanning everything is
  a superset.
- The reference scanner's global English-word false-positive list is not
  shipped; only detector-specific false-positive literals are applied.
- Rules without test vectors are covered only by compile checks.
- 893 of 1007 active rules (89%) are `auto`; the rest are listed by
  `xtask report` as manual/unsupported.

## Performance check

```bash
cargo test --release --test perf -- --ignored --nocapture
cargo run --release --example bench -- path/to/cookbook-directory
```
