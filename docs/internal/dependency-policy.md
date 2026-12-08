# Dependency Policy

## Goals

Keep the core cryptographic crates small, auditable, and fast to build.
Every new dependency in a core crate is a piece of the trusted computing
base for anyone who later relies on this library for real secrets, so
additions should be deliberate.

## Core crates

`phantom-utils`, `phantom-ring`, `phantom-lattice`, `phantom-schemes`,
`phantom-circuits`, `phantom-bootstrapping`, `phantom-multiparty`, and the
`phantom-fhe` facade.

Allowed today:

- `rand_core` - RNG trait surface, no-default-features where possible.
- `rand_chacha` - the only concrete RNG the workspace ships; deterministic
  and audit-friendly. `phantom-utils` gates it behind `std`/`test-utils`
  rather than requiring it unconditionally.
- `thiserror` - error-type ergonomics; does not affect the public API shape
  beyond `std::error::Error` implementations.
- `sha2` (`default-features = false`) - `phantom-multiparty` only, for
  `common::transcript::stable_hash_256`. Replaces a hand-rolled,
  no-cryptanalysis mixer that `SECURITY.md` and `docs/technical-manual.md`
  both flagged as unsuitable for anything relying on collision or preimage
  resistance (Workstream 7 item 3). RustCrypto's `sha2`: pure Rust, MIT/Apache-2.0,
  the same license terms already in use elsewhere in this workspace, `rust-version`
  matching the workspace's own `1.85`. `default-features = false` drops the
  `alloc`/`oid` features (this crate only ever calls `Sha256::digest` on a
  borrowed slice into a fixed `[u8; 32]`, no allocation or ASN.1 OID encoding
  needed) - pulls in `digest`, `block-buffer`, `crypto-common`,
  `hybrid-array`, `typenum`, and `cpufeatures` transitively, all from the
  same RustCrypto organization already vetted for this addition. Also used
  for `Sha512` (`vss::generators::hash_to_point`, Workstream 7 item 4/5
  Stage 1) - no Cargo.toml change needed, `Sha512` is part of `sha2`'s own
  base API, not gated behind an extra feature.
- `curve25519-dalek` (`default-features = false`, `features = ["alloc",
  "rand_core"]`) - `phantom-multiparty::vss` only, for Pedersen vector
  commitments underlying real distributed key generation with verifiable
  secret sharing (Workstream 7 item 4/5 Stage 1 - see
  `crates/phantom-multiparty/src/vss/mod.rs`'s own module doc comment). No
  discrete-log-hard group exists anywhere else in this workspace
  (grep-confirmed before adding this), and RLWE ring moduli aren't usable as
  a Shamir-sharing field for this purpose (`Modulus::new` doesn't check
  primality). Ristretto255 via `curve25519-dalek`: pure Rust (with an
  optional platform-specific `curve25519-dalek-derive`/`fiat-crypto`
  backend, standard for this crate), BSD-3-Clause (permissive, compatible
  with this workspace's Apache-2.0), from the same `dalek-cryptography`
  organization as the widely-used `ed25519-dalek`, `rust-version` matching
  this workspace's own `1.85`. `alloc` is required (`RistrettoPoint::
  multiscalar_mul`/`vartime_multiscalar_mul`, used for every commit/verify,
  are `alloc`-gated); `rand_core` is required for `Scalar::random`, pinned
  to `rand_core = "0.6.4"`, satisfied by this workspace's existing
  `rand_core = "0.6"`. `precomputed-tables` (default-on upstream) is
  dropped - it only accelerates fixed-basepoint multiplication, which this
  crate never performs (every generator is a custom hash-derived point, see
  `vss::generators`). `digest` (default-off upstream, so no action needed to
  exclude it, but must never be enabled) pins `digest = "0.10"`, incompatible
  with this workspace's `sha2 = "0.11"` (which needs `digest ^0.11`) - two
  different major versions of the same trait, not implementable for the same
  type at once; generator derivation instead hashes with `sha2::Sha512`
  directly into `RistrettoPoint::from_uniform_bytes`, which needs no
  `Digest` trait bound at all. `zeroize` (default-on upstream) is dropped,
  consistent with this file's own "not used" stance below - new
  secret-bearing VSS types (`vss::polynomial::VectorPolynomial`) use a
  manual `Drop`, matching `phantom_lattice::rlwe::secret_key::SecretKey`'s
  own precedent.

Not currently a dependency of any core crate, with a standing decision
below:

- `serde` - a `serde` feature flag already exists on `phantom-utils` (and is
  plumbed through the `phantom-fhe` facade) but adds no dependency yet.
  When it is wired up, it must stay optional and off by default, and
  secret-bearing types (`SecretKey`, RLWE/RGSW key material, multiparty
  shares) must **not** derive `Serialize`/`Deserialize` even when the
  feature is enabled - use the workspace's own versioned binary encodings
  in each crate's `serialization.rs` for anything secret-adjacent - see
  [`serialization-compatibility-policy.md`](serialization-compatibility-policy.md)
  for the full policy and its one documented exception (`vss::VssShare`).
- `zeroize` - not used. Secret-bearing types currently implement `Drop`
  manually (see `phantom-lattice::rlwe::secret_key::SecretKey`). Adopting
  `zeroize` is worth revisiting during Workstream 4 (production RLWE/RGSW)
  if manual `Drop` impls become inconsistent or hard to audit, but it is
  not required to add the dependency preemptively.
- `rayon` `1.10` - optional, behind the `parallel` feature of
  `phantom-circuits` and the facade, and off by default, since it pulls in a
  thread pool that not every embedder wants. Used only by `tfhe`, to run the
  independent bootstraps of one integer operation together; see
  `docs/technical-manual.md#tfhe-integers` for the measured effect. Extend it
  to other hot paths only with benchmark evidence.

## `phantom-gpu`

Optional, and not a core crate: nothing depends on it unless the `gpu` feature
of the `phantom-fhe` facade is on. It is the only library crate with `unsafe`
code, all of it in `src/vulkan.rs`, and it handles only evaluation keys and
ciphertexts.

- `ash` `0.38` (`default-features = false`, `features = ["loaded", "std"]`) -
  Vulkan bindings, MIT/Apache-2.0. `loaded` opens the system's Vulkan library
  at run time, so building needs no SDK and machines without a driver fall
  back to the CPU. It brings in `libloading`. Compiled shaders are checked in,
  so `glslc` is needed only to change them (`make shaders`).

## Dev/test-only dependencies

Allowed in `[dev-dependencies]` of any crate, and in the `phantom-examples`
and `phantom-benches` packages (which are `publish = false` and are not
part of the trusted core surface):

- `rand_chacha` - deterministic seeded RNGs for tests and examples.
- `proptest` - a dev-dependency of `phantom-ring` (`tests/property_tests.rs`,
  Workstream 3 item 1), and of every other crate with a `serialization.rs`
  (Workstream 8) for decode-never-panics property tests. Must never appear
  in a non-dev dependency list.
- `criterion` (`default-features = false`, `features = ["cargo_bench_support"]`)
  - a dev-dependency of `phantom-benches` only (Workstream 9), pinned to
    `0.7` (0.8+ needs a newer `rust-version` than this workspace's `1.85`).
    Only `cargo_bench_support` is enabled - no `plotters`, `rayon`, or
    `html_reports` transitively. Must never become a dependency of any core
    crate.

## Benchmarks

`phantom-benches` uses Criterion (see `docs/technical-manual.md#performance`
for the CI-tuned configuration and how to run a deeper local sweep). It
replaced the earlier dependency-free `std::time::Instant` smoke timing
once Workstream 9 was picked up, per this file's own prior pre-approval.

## Adding a new dependency

1. Prefer the standard library or an existing workspace dependency first.
2. If a new dependency is needed in a core crate, open a PR that:
   - names the exact crate, version, and feature set requested,
   - explains why the standard library or an existing dependency is not
     enough,
   - states whether it is default-on or feature-gated, and
   - updates this file's "Allowed today" list.
3. Dev-only and example/bench-only dependencies are lower risk but should
   still be added deliberately, not accumulated incidentally.
4. Pin dependencies via `[workspace.dependencies]` in the root `Cargo.toml`
   so every crate resolves the same version.
