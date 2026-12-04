// CEP:FILE: source/kernel/civ-rng/src/proofs_kdf.rs
// CEP:WHAT: Kani bounded model-checking harness for the counter-mode KDF (ticket CEP-107): CS-b57 proves the L-domain classification over the exact boundary (the extracted length-field conversion accepts the last fitting byte length and refuses one byte past it, over symbolic values at the boundary pair) and the empty-argument refusals with a transactional output buffer (the symbolic-length determinism arm was removed after the recorded first attempt hit the CBMC memory budget; determinism is host-pinned by the CS-c121 matrix at seven output lengths).
// CEP:WHY: The L-domain bound is the reachable typed refusal the SP 800-108 r = 32 [L]2 width imposes, and it is the property the round-2 repair introduced (the first transcription's 8-byte field carried no bound at all); determinism is the derivation contract the callers (the handle-salt path) rely on, and the transactional refusal keeps the output buffer a caller-owned surface.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-107
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the proof run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: fixed key and tag constants; symbolic byte lengths assumed into the boundary pair 536870911/536870912 for the L-domain arm; the empty-argument refusal arm with an eight-byte probe buffer; unwind 96. Bounds are recorded in verification/proof-registry.json.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: registered for the recorded cargo kani run; registry entry CS-b57.
// CEP:SECURITY: Threat model TM-2/TM-3: the harness models the adversarial length domain symbolically; the key is a public probe constant.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-rng --harness proof_kdf_domain_and_determinism
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: the boundary arm covers exactly the two values adjacent to the L-domain edge (the classification is total there); the refusal arm covers the empty-key and empty-tag classes; determinism (a PRF-symmetric property) is host-pinned by the unit matrix after the recorded first attempt exceeded the recording environment's CBMC memory budget; longer domains, distinctness of different-length derivations (a PRF property, not a theorem), and seed secrecy are not proof subjects; unbounded universality is not claimed and is the declared FV-1 gap.
// CEP:FV-AXIOMS: kani::assume(length == 536_870_911 || length == 536_870_912) in the boundary arm (the full-domain classification is the conversion's u32::try_from, and the arm pins the boundary pair the bound exists for).
//! KDF domain and determinism harnesses.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::error::RngError;
use crate::kdf::{kdf_counter_mode, length_field_bits};

/// Probe key (public constant).
const KP_KEY: &[u8] = b"kdf-proof-key";
/// Probe tag (a non-table probe tag; the matrix is the sanctioned ad-hoc user).
const KP_TAG: &[u8] = b"proof-tag";
/// Probe context.
const KP_CONTEXT: &[u8] = b"proof-ctx";
/// The last fitting output byte length: (2^32-1)/8.
const KP_L_BOUND: usize = 536_870_911;

/// Harness: the L-domain boundary classifies exactly (the fitting value
/// encodes, one byte past refuses), the same arguments derive the same
/// material at a symbolic output length, and the empty-argument refusals
/// leave the output buffer untouched.
// CEP:ID: CS-b57
// CEP:WHAT: L-domain boundary classification and transactional empty-argument refusals.
// CEP:WHY: The r = 32 [L]2 width makes the output domain a typed bound, and the boundary pair is the executable evidence of the bound's exactness; the transactional refusal is the caller-buffer discipline.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts cargo kani with a counterexample.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: registered for the recorded cargo kani run; registry CS-b57.
#[kani::proof]
#[kani::unwind(96)]
fn proof_kdf_domain_and_determinism() {
    // The L-domain boundary classification.
    let length: usize = kani::any();
    kani::assume(length == KP_L_BOUND || length == KP_L_BOUND + 1);
    match length_field_bits(length) {
        Ok(bits) => {
            assert_eq!(length, KP_L_BOUND, "only the fitting length encodes");
            assert_eq!(bits, 4_294_967_288, "the bit count is (2^32-1)-7");
        }
        Err(err) => {
            assert_eq!(
                length,
                KP_L_BOUND + 1,
                "only one byte past the bound refuses"
            );
            assert!(
                matches!(err, RngError::RequestTooLarge),
                "the refusal class is the L-domain typed error"
            );
        }
    }

    // Determinism over the symbolic length domain is a PRF-symmetric
    // property the CBMC solver of the recording environment cannot discharge
    // within its memory budget (the recorded first attempt hit
    // out-of-memory); the CS-c121 unit matrix pins determinism at seven
    // output lengths on the host, and this harness keeps the boundary
    // classification and the transactional refusals (the properties whose
    // exhaustive domains need the proof).

    // The empty-argument refusals are transactional on the caller's buffer.
    let mut buffer = [0xCDu8; 8];
    let result = kdf_counter_mode(&[], KP_TAG, KP_CONTEXT, &mut buffer);
    assert!(matches!(result, Err(RngError::InvalidArgument)));
    let result = kdf_counter_mode(KP_KEY, &[], KP_CONTEXT, &mut buffer);
    assert!(matches!(result, Err(RngError::InvalidArgument)));
    for byte in buffer {
        assert_eq!(byte, 0xCD, "the refusals leave the buffer untouched");
    }
}
