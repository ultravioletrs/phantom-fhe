# Security Policy

## Current Status

Phantom-FHE is a research-stage implementation, roughly **TRL 2–3** (technology concept formulated; experimental proof of concept). The full architecture — ring arithmetic, RLWE/RGSW primitives, BGV/BFV/CKKS schemes, homomorphic circuits, CKKS bootstrapping, and multiparty threshold protocols — is implemented, tested end-to-end, and documented (see `docs/technical-manual.md` for the precise per-operation reference). Cryptographic hardening toward production strength is in progress under a tracked roadmap (`docs/internal/implementation-plan.md`).

The following components are not yet at production cryptographic strength:

- `phantom-ring::sampling::sample_discrete_gaussian` is a real discrete
  Gaussian (CDT-based) but is not constant-time.
- `phantom-lattice::rlwe` now samples real Gaussian encryption error
  (`phantom_lattice::security::STANDARD_ERROR_STD_DEV`, the
  homomorphicencryption.org community-standard σ≈3.2) into both key
  generation and encryption, with worst-case noise-growth bounds in
  `phantom_lattice::noise`. `phantom_lattice::rlwe::{generate_key_switch_key,
  key_switch}` are now a real RNS hybrid key-switch (the modern
  RNS-CKKS-era technique, not a textbook simplification), and both
  `Evaluator::relinearize` (given `KeyGenerator::generate_hybrid_relinearization_key`)
  and `Evaluator::apply_galois_automorphism` (given
  `KeyGenerator::generate_hybrid_galois_key`) do real work when given a real
  key - but every scheme crate above `phantom-lattice` (BGV, BFV, CKKS,
  multiparty) still only constructs the identity-preserving placeholder keys
  (`RelinearizationKey::placeholder()`, `GaloisKey::new`), since none of
  them yet have a concept of the auxiliary `P` moduli a real key needs, so
  both operations still behave as a no-op in practice for every scheme
  (`Evaluator::rotate_coefficients`, the raw-coefficient placeholder BGV's
  evaluator still calls directly, is unaffected). Noise tracking itself is a
  sound-but-loose worst-case bound, not a tight probabilistic one, and
  key-switching's own noise contribution doesn't yet have a
  formally-derived bound (only an empirically-set test threshold).
- `phantom-lattice::rgsw` now encrypts real gadget matrices (the standard
  GSW/RGSW construction) instead of the earlier plaintext-backed scaffold,
  with a real external product and its own noise bound in
  `phantom_lattice::noise::external_product_noise_bound` - but RGSW
  ciphertexts aren't yet consumed anywhere (no bootstrapping construction
  built on top), and, like the rest of `phantom-lattice::rlwe`, its noise
  tracking is a sound-but-loose worst-case bound.
- `phantom-schemes::bgv` and `phantom-schemes::bfv` each now have a real,
  noise-bearing encryption path
  (`Encryptor::with_secret_key_real`/`with_public_key_real`) alongside
  their original transparent one - every existing caller
  (`phantom-circuits`, `phantom-bootstrapping`, `phantom-multiparty`) still
  only constructs the transparent (non-encrypted) path, since their toy
  ring parameters have no headroom for real noise and haven't been
  migrated yet; `phantom-examples` additionally has two dedicated
  real-path workflows (`bgv_real_basic`/`bfv_real_basic`) at
  realistically-sized parameters, kept separate from its toy-preset
  examples rather than a migration of them. BGV's real path needs
  noise scaled by the plaintext modulus `t` and a matching real public key
  (`BgvKeyGenerator::generate_keypair_real`); BFV's real path scales the
  *message* by `Delta = floor(Q/t)` instead and reuses a standard public
  key unchanged - genuinely different math, not a relabeling (the
  pre-existing "BFV" scheme, before this, was actually just BGV's own
  exact scheme reused directly, with no Δ-scaling anywhere). Real BGV
  relinearization isn't wired up either (would need the key-switching
  key's own noise scaled by the plaintext modulus too, not just fresh
  encryption's). BFV now also has real multiplication
  (`Evaluator::mul_real`, alongside encrypt/decrypt and ciphertext-ciphertext
  add/sub/neg) - a full tensor-and-rescale procedure computed in an
  auxiliary basis large enough to avoid wraparound, using new general
  bignum/bignum division (`phantom_ring::bignum::BigUint::divmod`) for the
  rescale step's rounding. BFV's plaintext operations are also both real
  now: new `Evaluator::add_plain_real` scales its plaintext operand by
  `Delta` first (needed, since `add_plain`'s raw-add behavior is wrong for a
  real ciphertext), while `mul_plain` needed no separate real path at all -
  multiplying by a small unscaled plaintext doesn't have addition's
  problem, verified numerically. BFV can now also relinearize
  `mul_real`'s degree-2 output back to degree 1
  (`Evaluator::relinearize_real`, `BfvKeyGenerator::generate_hybrid_relinearization_key`)
  - a direct reuse of `phantom_lattice::rlwe`'s existing real key-switching
  machinery, safe for BFV since it has no `t`-scaled-noise requirement.
  **BGV's own relinearization is real now too**
  (`Evaluator::relinearize_real`, `BgvKeyGenerator::generate_relinearization_key_real`),
  but needed a genuinely different construction from BFV's: BFV's
  key-switching key would be unsafe for BGV's own real ciphertexts (its
  noise isn't a multiple of `t`, so using it - or even a version with its
  noise naively scaled by `t` - silently corrupts BGV's mod-`t` invariant,
  verified numerically before ruling it out). BGV's relinearization key
  (`phantom-schemes::bgv::relinearization::BgvRelinearizationKey`) instead
  uses classical (power-of-base) gadget decomposition, which has no
  division/rounding step to corrupt `t`-scaled noise the way the RNS hybrid
  technique's `mod_down` does - verified to recover the exact product (not
  just within a noise bound) across 30 randomized trials. BGV also has a
  real RNS modulus-switching path now (`ModulusSwitcher::switch_next_real`,
  alongside the original clone-only `switch_next`), with the same
  not-yet-migrated caller situation as everything else here. **Gap found
  while writing cross-operation tests (Workstream 5 item 7), root-caused
  and fixed since:** `Evaluator::modulus_switch_next_real`, applied to
  `Evaluator::relinearize_real`'s own output, used to produce an incorrect
  plaintext for a ring with more than one auxiliary modulus - switching a
  *fresh* (non-relinearized) real ciphertext, and relinearizing without a
  subsequent switch, were both already independently correct.

  **Root cause**: not a BGV-specific interaction bug, but a soundness gap
  in the *shared* `phantom_lattice::rgsw::GadgetDecomposition` primitive
  (used by both BGV's classical relinearization and RGSW's external
  product) whenever the ring has more than one RNS modulus.
  `GadgetDecomposition::decompose` extracted each digit via
  `(coeff >> shift) & mask` applied independently to *every RNS
  component's own residue* - for coefficient value `x` with residues
  `x mod q_0`, `x mod q_1`, ..., it bit-sliced `x mod q_0` and `x mod q_1`
  *separately*, producing a digit polynomial whose `q_0`-component and
  `q_1`-component were base-`B` digits of two *different* numbers (the two
  unrelated residues), not of a single common small value. `decompose`
  still `recompose`d correctly *per modulus* (`sum_i digit_i[j]*B^i ≡ c[j]
  (mod q_j)` holds independently for each `j`, verified directly), so a
  ciphertext's first-modulus component alone (all `BatchEncoder::decode_u64`
  ever reads) still decoded correctly after relinearization on its own -
  exactly why `real_relinearization_reduces_degree_and_preserves_the_product_exactly`
  passed even before the fix. But the digit polynomial carried no
  meaningful CRT-consistent value once more than one modulus was involved,
  so the ciphertext's *other* RNS components ended up holding noise
  uncorrelated with the first modulus's - invisible to `decode_u64` (which
  only ever reads the first component) until `modulus_switch_down`
  explicitly combined *all* components via CRT reconstruction to rescale,
  at which point the incoherent extra components corrupted the result.
  Confirmed directly: reconstructing `relinearize_real`'s own output
  across its full RNS basis
  (`phantom_ring::rns::extension::reconstruct_centered_values`, the same
  primitive `mod_down`/`modulus_switch_down` use internally) gave a value
  many orders of magnitude larger than the noise bound
  `bgv::noise::relinearize_noise_bound` predicted, while the first
  modulus's own component alone matched that bound closely - and neither
  `phantom-lattice`'s own `GadgetDecomposition` tests
  (`phase4_rgsw.rs`, `randomized.rs`) nor BGV's single-modulus
  relinearization test had ever exercised a multi-modulus ring, so this
  had never been caught before.

  **Fixed** with a CRT-coherent redesign of `GadgetDecomposition` itself:
  each RNS modulus is now its own gadget "level" (one digit block per
  modulus, base-`B` sub-split within it, matching how a production
  RNS-BGV/CKKS library structures the same construction), each block
  scaled by the new `phantom_ring::rns::extension::crt_lift_constant`
  (`(Q/q_j) * ((Q/q_j)^{-1} mod q_j)`) so the digits reconstruct via the
  standard CRT identity instead of independent per-component bit-slicing.
  For a single-modulus ring this reduces exactly to the previous
  construction (`crt_lift_constant == 1`), so every existing single-modulus
  BGV/RGSW test still passes unchanged. Verified: the derivation itself in
  Python first (100 randomized trials of the full decompose→key-material→
  recombine identity across 2-4 moduli, 200 trials of the plain
  decompose/recompose round trip), then in Rust - new `crt_lift_constant`
  tests, a new `phantom-lattice/tests/rgsw_multi_modulus.rs` proving RGSW's
  external product on a multi-modulus ring (never exercised before), and a
  new `cross_operations.rs::bgv_real_pipeline_encrypt_add_multiply_relinearize_switch_and_serialize`
  reproducing the exact originally-broken chain end to end. Both schemes
  now also have noise/error estimate functions (`bgv::noise`/`bfv::noise`,
  plus `BgvContext`/`BfvContext::noise_budget_bits` and
  `fresh_*_noise_budget_bits` convenience wrappers) - unlike CKKS's
  `Precision` (a real per-ciphertext field), these are standalone
  parameter-driven estimates, since neither scheme's real `Ciphertext` type
  carries any noise metadata of its own. They cover fresh encryption and
  raw multiplication for both schemes, plus relinearization for BGV
  specifically (whose classical gadget-decomposition key-switch has a
  derivable bound); BFV's (and CKKS's) relinearization/key-switching noise
  contribution remains unbounded, the same gap noted above for
  `phantom_lattice::rlwe`'s hybrid key-switching generally.
- `phantom-schemes::ckks` still has its original approximate encoding
  (`Encoder::encode_complex`/`decode_complex`) and transparent
  `Ciphertext`/`Encryptor`/`Decryptor` as its default path - the actual
  slot values are still carried in the clear - but its `Precision`
  bookkeeping is now derived from real noise analysis (new `ckks::noise`,
  the same triangle-inequality style `phantom_lattice::noise` already uses
  for BGV/BFV/RGSW, adapted to CKKS's canonical-embedding/scale setting)
  rather than the flat illustrative constants (`degrade(0.25)`,
  `degrade(1.0)`) every `Evaluator` operation used before - see
  `ckks::noise`'s own module doc comment for the per-operation formulas
  and what's deliberately still left unmodeled (relinearization's and
  Galois key-switching's own noise contribution, since
  `phantom_lattice::rlwe`'s hybrid key-switching doesn't have a
  formally-derived noise bound of its own yet either - the same gap noted
  above for BGV/BFV). `phantom-schemes::ckks` also now has a full real
  ciphertext/encryption/arithmetic path alongside the transparent one:
  `Encoder::encode_complex_real`/`decode_complex_real`
  round-trip slots through a `phantom_ring::Poly` rather than carrying them
  in the clear (`Plaintext`'s `Option`-typed `poly` field), and
  `Ciphertext` gained the same kind of `Option`-typed real RLWE
  representation. `Encryptor::encrypt_real`/`Decryptor::decrypt_real` do
  genuine RLWE encryption/decryption (structurally BFV's own real path,
  since CKKS's message is already `Delta`-scaled by the encoder rather than
  needing per-operation scaling), and `Evaluator::{add,sub,neg,add_plain,mul,relinearize,rotate,conjugate,rescale_next}_real`
  do genuine ring arithmetic - `add`/`sub`/`neg`/`add_plain`/`mul` (raw
  tensor, no relinearization) are direct pass-throughs to
  `phantom_lattice::rlwe::Evaluator`, `relinearize_real` reuses the same
  real hybrid key-switching machinery BFV's relinearization does,
  `rotate_real`/`conjugate_real` apply a real Galois automorphism (only
  correct because the encoder assigns slot `j` to embedding exponent `5^j
  mod 2N`, not simpler sequential indexing, which a brute-force check
  found cannot support single-Galois-element rotation at all), and
  `rescale_next_real` drops the ciphertext's last RNS component via the
  existing `phantom_ring::rns::rescale::mod_down` primitive and divides the
  tracked `Scale` to match - CKKS has no plaintext-modulus invariant to
  protect the way BGV's own rescale does, so a plain floor division
  suffices. Real CKKS multiplication needs no BFV-style extended-basis
  tensor-and-rescale procedure: its mod-`Q` tensor product is already
  exactly what the *next*, separate rescale step needs. `phantom-circuits`
  now has one real evaluator built on this path -
  `ckks::PolynomialEvaluator::evaluate_encrypted`, a Horner-method
  polynomial evaluator against an actual encrypted ciphertext (also needed
  a new `mul_plain_real` and a level-aware
  `CkksKeyGenerator::generate_hybrid_relinearization_key_at_level`,
  neither of which existed before) - `phantom-bootstrapping`/
  `phantom-multiparty` and every other `phantom-circuits` CKKS evaluator
  still only construct the transparent (non-encrypted) path, the same
  not-yet-migrated situation as BGV/BFV's own real paths above;
  `phantom-examples` additionally has a dedicated real-path workflow
  (`ckks_real_basic`), the same as BGV/BFV's own two. Conjugate-invariant
  real packing and an NTT/FFT fast path for encode/decode remain
  unimplemented.
- `phantom-bootstrapping::ckks`'s EvalMod stage now performs genuine scaled
  centered-modular reduction, both as a transparent scaffold
  (`EvalMod::reduce_mod_q`) and as a real, homomorphically-evaluable
  polynomial approximation over an adjustable, genuinely complex-valued
  domain (`EvalMod::reduce_mod_q_real`/`reduce_mod_q_real_wide`/
  `reduce_mod_q_real_complex_wide`, a degree-17 odd-polynomial fit to the
  standard sin-based technique, widened via angle-doubling and split into
  independent real/imaginary reduction via conjugation), each removing an
  unknown multiple of a configurable `raise_modulus` and verified to
  recover a message from a modulus-raised-looking input. `CoeffsToSlots`/
  `SlotsToCoeffs` also have real evaluators now, rebuilt from real CKKS
  bootstrapping's own CoeffToSlot/SlotToCoeff construction
  (Cheon-Han-Kim-Kim-Song, EUROCRYPT 2018) after an earlier, generic-DFT-based
  version was found not to correspond to that operation at all - the
  corrected version produces **two** ciphertexts holding a ciphertext's own
  raw ring coefficients directly, verified against real encryption, not
  just transparently. `Bootstrapper::bootstrap_real`/`bootstrap_real_wide`
  compose all three real stages end to end on an actual encrypted
  ciphertext, including real bootstrapping's own modulus-raise step
  (`ckks::Evaluator::raise_level_real`, bringing a nearly-exhausted
  ciphertext's modulus back up to a full top-level chain) - verified to
  recover a message through the full real pipeline starting from a
  **genuine** `raise_level_real` output, not just an engineered wraparound
  (`bootstrap_real_wide_recovers_a_message_through_a_genuine_raise_level_real`
  in `phantom-bootstrapping/tests/phase12_ckks_bootstrapping.rs`, robust
  across several independent RNG seeds). This is the digit-extraction half
  of bootstrapping, not the whole circuit: `bootstrap_real`/
  `bootstrap_real_wide` still require their input already be at the raised
  level this pipeline expects (the caller runs `raise_level_real` itself
  first), and the caller must derive `BootstrapParams::raise_modulus`
  correctly (`q0/Delta`, the raised ciphertext's own lowest modulus divided
  by its tracked scale - `q0` itself needs to sit several bits above `Delta`
  to leave room for a non-negligible message) rather than passing the raw
  `q0` - both `Evaluator::raise_level_real`'s and
  `EvalMod::reduce_mod_q_real_wide`'s own doc comments state this
  precisely. BGV/BFV bootstrapping modules are reserved but unimplemented.
- `phantom-multiparty` protocols have not had an adversarial security
  review. `mpbgv::CollectiveKeyGen`, `mpbgv::GaloisKeyGen`,
  `mpbgv::RelinearizationKeyGen`, `mpbgv::ReEncryptor`, and
  `mpbgv::PartialDecryptor` are real: each participant generates an
  ordinary small RLWE secret independently (never transmitted or assembled
  by anyone, including the infrastructure aggregating shares), contributes
  a public, `t`-scaled share to a genuine collective BGV public key, a
  genuine collective rotation key, and a genuine collective relinearization
  key, and later contributes a real collaborative key-switching (PCKS)
  share to re-encrypt a ciphertext toward a separate recipient's own key,
  or a real partial-decryption share to collectively decrypt a ciphertext
  directly - additive n-of-n throughout (every contributing participant,
  not a threshold subset; deliberately not a weaker t-of-n variant - see
  `docs/internal/implementation-plan.md`'s Workstream 7 item 5b for why).
  `RelinearizationKeyGen` is structurally different from the other four
  (relinearization needs the collective secret's square, with cross terms
  no single participant can form alone), so it runs a genuine two-round
  protocol instead of a one-round additive share - see Workstream 7 item
  4d for the full construction. `PartialDecryptor` is structurally the
  simplest of the five - a special case of `ReEncryptor`'s own PCKS
  construction, "collective key-switching toward the null key" - see
  Workstream 7 item 5c. `mpbfv::CollectiveKeyGen`/`ReEncryptor`/
  `PartialDecryptor` are real too (Workstream 7 item 9) - the identical
  additive construction, minus BGV's own `t`-scaling (BFV's real path
  doesn't need it). `mpckks::CollectiveKeyGen`/`ReEncryptor`/
  `PartialDecryptor` are real too (item 10) - the same construction, plus
  CKKS-specific level-tracking (a CKKS ciphertext's own ring shrinks as it
  rescales, so these derive their working ring from the ciphertext's own
  level and truncate secrets/keys to match, mirroring
  `ckks::Decryptor::decrypt_real`'s own technique) and a real,
  previously-undocumented finding: unlike BGV/BFV's exact modular decode,
  which strips smudging noise below a threshold entirely, CKKS has no such
  reduction - smudging noise shows up directly in the decoded value, so the
  scale must be sized well above the (scale-independent) smudging floor for
  a useful result, not just for the usual multiplicative-depth reasons (see
  `mpckks::reencryption`'s own doc comment for the full derivation, found
  via a real test failure at an under-sized scale before this item shipped).
  `mpbfv::GaloisKeyGen`/`RelinearizationKeyGen` and
  `mpckks::GaloisKeyGen`/`RelinearizationKeyGen` are real too (Workstream 7
  item 11) - not a port of `mpbgv`'s own gadget-decomposition construction
  (which BGV needs specifically to protect its exact `mod t` decode from
  RNS-hybrid key-switching's rounding error), but a genuinely new collective
  version of the RNS-hybrid construction BFV and CKKS already use unmodified
  for their own single-party keys, derived once in a shared,
  scheme-agnostic `phantom_multiparty::common::hybrid` module and wired
  into both schemes as thin wrappers. `GaloisKeyGen` stays single-round,
  additive per row, structurally like `mpbgv::gkg`; `RelinearizationKeyGen`
  needs three rounds - one more than `mpbgv::rkg`'s own two - since the
  hybrid construction's rows live in an extended `QP` ring requiring its own
  freshly-built collective public key first (`mpbgv::rkg` reuses its
  already-existing `Q`-ring collective key directly).
  `mpbgv`/`mpbfv`/`mpckks::InteractiveBootstrap` are real too (Workstream 7
  item 5, the last item closed out) - a real, single-round collective
  bootstrap, not a port of anything above: it fuses `PartialDecryptor`'s own
  decrypt-toward-the-null-key share with `CollectiveKeyGen`'s own
  fresh-encryption share via a per-participant mask that cancels exactly on
  combination, the same **ColBootstrap** protocol Mouchet,
  Troncoso-Pastoriza, Bossuat & Hubaux describe
  ([eprint 2020/304](https://eprint.iacr.org/2020/304), Protocol 5). For
  BGV/BFV the mask is uniform over the exact plaintext ring (perfect,
  information-theoretic hiding), and the masked-reveal step goes through
  the same exact `mod t`/`Delta` decode ordinary decryption already uses,
  discarding the input ciphertext's own noise entirely - the bootstrapped
  ciphertext's own noise is just the freshly-added term, independent of how
  noisy the input was. CKKS has no such discrete decode to discard noise
  through, so its own input noise persists into the output on top of the
  freshly-added smudging term - a real, deliberate difference, not an
  oversight: it still caps total output noise/precision to a known,
  parameter-derived floor rather than letting it grow unboundedly, and its
  own mask is uniform over the *entire* ciphertext ring rather than a
  scaled Gaussian (sizing it the smudging-noise way was tried, and
  overflowed the Gaussian sampler's own realistic range - a real numeric
  finding, not a hypothetical one). This closes out Workstream 7 in full -
  every one of the six real multiparty protocols across all three schemes
  is now real.
  `ReEncryptor`'s own
  smudging noise is
  now a rigorously derived bound (`phantom_lattice::security::smudging_std_dev`,
  `sigma_smudge = ciphertext_noise_bound * 2^(statistical_security_bits/2)`,
  the same noise-flooding relationship Mouchet, Troncoso-Pastoriza, Bossuat
  & Hubaux derive for a collective key-switching protocol,
  [eprint 2020/304](https://eprint.iacr.org/2020/304), Section
  IV-E/Appendix A) rather than a fixed placeholder constant - see
  Workstream 7 item 5a for the full derivation and the concrete noise-budget
  check against this crate's own test fixture. `PartialDecryptor` reuses the
  identical formula unchanged (item 5c).
  The same literature also warns that *retrying* a share-generation protocol
  (a participant producing a second share for the same session/public
  randomness) leaks key material via accumulated linear algebra, regardless
  of any single call's smudging noise - `mpbgv`, `mpbfv`, and `mpckks`'s own
  five real protocols each (CKG/GKG/RKG - two rounds for `mpbgv::rkg`, three
  for `mpbfv`/`mpckks`'s own RKG - /PCKS/PartialDecryptor) now guard against
  this directly
  (`phantom_multiparty::common::ReplayGuard`, Workstream 7 item 8): each
  `create_share`/`create_share_round1`/`create_share_round2` call requires a
  `&mut ReplayGuard` and refuses (before any crypto work) a second call for
  the same `(session id, round, protocol, participant)`. This is a
  per-participant, per-process protection, not a defense against a
  malicious participant (who can simply not use one) or a distributed
  deployment across process restarts without the caller persisting the
  guard's own state themselves - `ReplayGuard` does no I/O of its own; see
  its own doc comment for the exact scope.
  `phantom_multiparty::vss` is a real, tested Pedersen
  verifiable-secret-sharing distributed-key-generation primitive
  (Ristretto255-based; no party or aggregating infrastructure ever
  assembles the full secret, and a dealer sending inconsistent shares to
  different recipients is cryptographically detected) - composable with
  `CollectiveKeyGen`/`ReEncryptor` (all three draw on the same
  per-participant local secret, demonstrated together in
  `phantom-multiparty/tests/phase14_mpbgv.rs`) but not itself required for
  either's own correctness; it remains genuinely useful for a different,
  not-yet-attempted purpose (giving participants a verifiable backup of
  each other's own secrets, for future fault-tolerance work).
  **Fixed a real denial-of-service hazard, found via an external report and
  independently verified before fixing:** `vss::scalar_embed::recover_centered`
  (public API, used internally by `vss::reconstruct::reconstruct_secret`)
  used to recover a small signed integer from a field element via a linear
  search - `O(magnitude_bound)` `Scalar` additions - sound for this crate's
  own callers, which only ever pass small bounds, but a real hazard for any
  caller (this crate's own future code or a downstream one) that passes a
  large bound, since nothing in the type signature (`magnitude_bound:
  i128`) prevents it. Fixed to `O(1)`: `embed_centered` embeds a
  non-negative `k` as the literal integer `k` and a negative `k` as the
  field's own additive inverse of `|k|`, so inspecting `value`'s (and
  `-value`'s) canonical byte encoding directly recovers `k` without any
  search - see the function's own doc comment for why exactly one of the
  two ever has a small representative. Verified against the existing test
  suite (unchanged behavior) plus a new regression test exercising a bound
  of `i128::MAX / 2`, which the old implementation would never have
  returned from in practice. The
  transcript hash used for protocol transcripts
  (`phantom_multiparty::common::transcript::stable_hash_256`) is now
  SHA-256 (`sha2`), not the hand-rolled mixer earlier versions of this
  document described.
  **Adversary model, stated explicitly (Workstream 7 item 6)**: every
  construction above is additive n-of-n, so confidentiality of the
  collective secret holds as long as at least one contributor is honest -
  the standard n-of-n collusion-resistance argument, not a weaker t-of-n
  threshold (see item 5b). What's mechanically enforced today is
  *format/shape* validation: the generic `Share`/`ShareAggregator` layer
  rejects a stale session/round, a duplicate or unknown participant, or a
  mismatched `ShareKind` (`StaleShare`/`DuplicateParticipant`/
  `UnknownParticipant`/`MalformedMessage`); `GaloisKeyGen::aggregate_keys`
  independently verifies every share's own shared constant `a_{j,i}`
  matches rather than summing it (the bug class described above);
  `RelinearizationKeyGen`'s own aggregation checks row-count/shape
  agreement across shares; and `ReplayGuard` refuses a second share for an
  already-used `(session id, round, protocol, participant)` tuple. None of
  this is *active* (malicious) security, though: there is no proof - e.g.
  zero-knowledge - that a well-formed share was honestly computed from a
  participant's real secret, so a malicious participant can still submit a
  well-formed-but-wrong share (not a format violation, a deliberately
  incorrect field element) to silently sabotage correctness - producing a
  wrong key or ciphertext, not leaking anything - undetectable by any check
  in this codebase today. Closing that gap needs share-correctness proofs,
  materially bigger than this item; it is documented here, not fixed.
  Adversarial tests exercising the format/shape checks above, including two
  scenarios that pass the generic checks but must still be caught by a
  scheme's own wire-decode or shared-constant check (a `CollectiveKeyGen`
  share's payload relabeled as a `GaloisKeyGen` share; a round-1 or round-0
  share submitted to a later round's aggregator), live in
  `phantom-multiparty/tests/phase14_mpbgv.rs`,
  `phase15_mpbfv.rs`, and `phase16_mpckks.rs` (Workstream 7 item 7).
  `mpbgv`/`mpbfv`/`mpckks::InteractiveBootstrap` are real now too
  (Workstream 7 item 5) and fall under the identical adversary model
  described above - additive n-of-n, the same generic format/shape checks,
  no active security - since its own construction is built entirely from
  the same `PartialDecryptor`/`CollectiveKeyGen`-shaped shares as the rest;
  it introduces no new adversarial surface beyond what's already described
  here.
- `phantom-schemes::tfhe` and `phantom-multiparty::mptfhe` are real
  (non-transparent) throughout, but new and unreviewed:
  - The ring parameters of both 128-bit presets meet the
    homomorphicencryption.org table. The small LWE instance (`n=864`,
    `q=2^20`, binary secret) is outside that table and rests on our own
    primal-attack estimate of about 146 bits, which does not model hybrid
    attacks. See `phantom_lattice::security::MIN_BINARY_LWE_DIMENSION_128`.
    It still needs checking with the lattice-estimator.
  - Bootstrapping keys encrypt each secret key under the other, so security
    also assumes circular security, as TFHE always does.
  - Failure probabilities come from a heuristic average-case noise model
    (`tfhe::noise`), confirmed empirically only for the single-key preset's
    output and encrypted-table noise. The scheme is IND-CPA only: never reveal decryption results
    of ciphertexts an adversary could have crafted.
  - `mptfhe` is n-of-n and assumes honest-but-curious parties. There are no
    proofs of correct shares, and a party choosing its public-key share last
    can bias the joint key.
  - Nothing is claimed to be constant-time.
- Almost every example and test parameter preset (see
  `docs/user-guide.md#choosing-parameters`) is a small development size
  chosen for fast iteration, not production security margins. Every
  `BgvParams`/`BfvParams`/`CkksParams` builder now has an opt-in
  `.require_128_bit_security()` that checks a ring degree/total
  ciphertext-modulus-bits combination against the
  homomorphicencryption.org security standard's own published table
  (`phantom_lattice::security::max_secure_total_modulus_bits_128`) - but
  it's opt-in, not the `build()` default, precisely because every preset
  above would otherwise fail to build at all (their ring degrees are far
  below the table's smallest covered entry). The builders do
  unconditionally reject a small set of always-wrong settings regardless
  of security level (duplicate ciphertext moduli; for BGV/BFV, a
  plaintext modulus not coprime to every ciphertext modulus) - genuine
  correctness bugs, not a security-margin judgment call. The one exception:
  `crates/phantom-schemes/tests/production_preset.rs` (Alpha Hardening
  Workstream 2 item 2) is a single representative example at `N=8192` that
  does pass `.require_128_bit_security()`, proven correct end to end (real
  keygen, encrypt, one multiplication, relinearize, decrypt) for BGV, BFV,
  and CKKS - see `docs/user-guide.md#a-production-shaped-example` for the
  exact numbers and its explicit scope: one example, not a general
  methodology, and not an independently reviewed security choice. It also
  does not account for the auxiliary `P` moduli real hybrid key-switching
  needs - `.require_128_bit_security()` checks only the ciphertext modulus
  `Q`, and the combined `QP` bit-length there has not been checked against
  any published table. Building and verifying it surfaced two more real,
  previously-undiscovered bugs, both fixed: a scalability cliff in
  `phantom-ring`'s NTT root-finding for a modulus far larger than the ring
  degree (`docs/technical-manual.md#ring-internals`), and a decode bug in
  real BFV for any ciphertext modulus with more than one RNS component
  (`docs/technical-manual.md#bgv--bfv`) - neither had ever been exercised
  by any preset in this codebase before this one.

For the precise, per-operation account of what each of the above means in
code, see `docs/technical-manual.md`. This status is expected to change
substantially as the hardening roadmap executes; **this implementation
should not be relied on for production security until these items are
resolved.**

## Reporting a Vulnerability

Because the project has not yet reached a security-reviewed state, most
cryptographic weaknesses are already known and tracked in
`docs/internal/implementation-plan.md` rather than being reportable surprises. Still, if
you find:

- a memory-safety or panic-safety issue reachable from public APIs,
- a logic bug that breaks correctness guarantees the current implementation
  does claim (for example, a documented round-trip or test that can be
  broken with valid inputs), or
- a supply-chain or build-process concern,

please open a GitHub issue with a minimal reproduction. If the issue is
sensitive (for example, it affects a downstream consumer who has already
deployed a preset from this repository), contact the maintainer directly
instead of filing a public issue.

## Scope Boundary

Reports about the *absence* of production hardening that is already listed
in `docs/internal/implementation-plan.md` (real noise management, optimized NTT/RNS,
secure parameter sets, protocol security review, etc.) are welcome as
general feedback but are not treated as new vulnerabilities - they are
tracked, expected gaps at this stage of the project.
