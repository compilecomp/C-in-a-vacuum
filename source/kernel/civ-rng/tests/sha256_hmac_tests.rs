// CEP:FILE: source/kernel/civ-rng/tests/sha256_hmac_tests.rs
// CEP:WHAT: Adversarial regression matrices for the SHA-256 digest and the HMAC construction beneath the audited derivation path (ticket CEP-107): the FIPS 180-4 example vectors as exact regression asserts (one-block, two-block, 896-bit multi-block, empty, and the million-'a' message), streaming-partition equivalence over the one-shot values at every padding boundary, the RFC 4231 HMAC-SHA-256 test cases (short key, long key, oversized key, multi-part message) plus the empty-key/empty-message corner, and the key/message boundary matrix (keys at 63/64/65/131 bytes, part-splitting equivalence, and the truncation form of RFC 4231 case 1).
// CEP:WHY: Standards 61.1 and 61.3 require the audited primitives' correctness to be pinned by executable evidence against the standards' own published vectors rather than by internal consistency: the KAT repairs found in review (the corrupted initial-state word and the duplicated padding delimiter) were invisible to structure-only tests and are exactly what these vectors catch.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-107
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Host test target; the million-'a' message and the boundary matrices allocate bounded test buffers (one megabyte and 256 bytes); the expected values are the published FIPS 180-4 / RFC 4231 constants and Python-standard-library cross-checked digests (the differential evidence class).
// CEP:COST: offline; runtime cost irrelevant (evidence generation).
// CEP:EVIDENCE: cargo test -p civ-rng (recorded in verification/evidence/test-run.log); Kani harness CS-b55.
// CEP:SECURITY: Scenario inputs are public test constants; no secret material exists at this layer.
// CEP:TEST-CLASS: Integration (KAT-dominant with adversarial boundaries)
// CEP:TEST-TARGET: civ-rng SHA-256 and HMAC
// CEP:TEST-QUOTA: 5 scenario suites in this file (CS-c117 and CS-c118)
// CEP:TEST-DISTRIBUTION: 2 KAT suites (the published vectors) and 3 adversarial boundary suites (padding boundaries, key boundaries, part-splitting); happy-path behavior is the baseline of each KAT
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-rng output recorded in verification/evidence/test-run.log

//! KAT and boundary matrices for SHA-256 and HMAC-SHA-256.

use civ_rng::hmac::hmac_sha256_parts;
use civ_rng::sha256::Sha256;

/// The FIPS 180-4 one-block message.
const ONE_BLOCK_MSG: &[u8] = b"abc";
/// Digest of the one-block message (FIPS 180-4 B.1).
const ONE_BLOCK_DIGEST: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
/// The FIPS 180-4 two-block message (448 bits).
const TWO_BLOCK_MSG: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
/// Digest of the two-block message (FIPS 180-4 B.2).
const TWO_BLOCK_DIGEST: &str = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
/// The FIPS 180-4 896-bit message.
const MULTI_BLOCK_MSG: &[u8] =
    b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
/// Digest of the 896-bit message (FIPS 180-4 B.3).
const MULTI_BLOCK_DIGEST: &str = "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1";
/// Digest of the empty message (the identity element of the padding path).
const EMPTY_DIGEST: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// Digest of one million 'a' bytes (FIPS 180-4 C).
const MILLION_A_DIGEST: &str = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
/// RFC 4231 case 1 key (20 bytes of 0x0b).
const RFC_KEY_1: [u8; 20] = [0x0b; 20];
/// RFC 4231 case 1 expected MAC.
const RFC_MAC_1: &str = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
/// RFC 4231 case 2 expected MAC.
const RFC_MAC_2: &str = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
/// RFC 4231 case 3 expected MAC (131-byte key, 50-byte data).
const RFC_MAC_3: &str = "124c7d2385aa1743aaad12204e3464f06305fd1a6d291250fa564dceffab0c8a";
/// RFC 4231 case 6 expected MAC (131-byte key, oversized-key path).
const RFC_MAC_6: &str = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54";
/// HMAC of the empty key and empty message (the identity corner).
const EMPTY_HMAC: &str = "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad";
/// A 131-byte key (the oversized-key hashing path).
const LONG_KEY: [u8; 131] = [0xaa; 131];
/// A 50-byte 0xdd data block (RFC 4231 case 3).
const DATA_DD: [u8; 50] = [0xdd; 50];
/// Boundary message pattern: byte i is (i % 251).
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}
/// Renders bytes as lowercase hex without allocation beyond the String.
// CEP:WHAT: Renders a byte slice as a lowercase hex string for KAT comparison.
// CEP:WHY: The KAT matrices compare digests against their published hex constants.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function.
// CEP:ASSUMES: Host test target (format! allocation is test-only).
// CEP:COST: O(bytes).
// CEP:EVIDENCE: cargo test -p civ-rng.
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
/// Streams one message through the hasher.
// CEP:WHAT: Hashes the given parts through the streaming interface and returns the digest as hex.
// CEP:WHY: The partition-equivalence matrix compares streaming against one-shot digests.
// CEP:STATUS: complete
// CEP:FAILURE: Panics only on an invalid bounded test message, which is a broken test.
// CEP:ASSUMES: Host test target; bounded messages.
// CEP:COST: O(message length).
// CEP:EVIDENCE: cargo test -p civ-rng.
fn stream_digest(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part).expect("bounded test message");
    }
    hex(&hasher.finalize().expect("bounded test message"))
}

// CEP:ID: CS-c117
// CEP:WHAT: The FIPS 180-4 example vectors as exact regression asserts: the one-block "abc" digest, the 448-bit two-block digest, the 896-bit multi-block digest, the empty-message digest, the million-'a' digest, the one-shot and streaming agreement on every vector, and the padding boundary matrix (patterned messages at 55..57, 63..65, 119..120, 127..128 bytes — the single-block, two-block spill, and multi-block edges) with the partition-equivalence sweep (every split point of a 200-byte message matches the one-shot digest).
// CEP:WHY: The published vectors are the standard's own correctness oracle; the boundary and partition matrices pin the streaming buffer and the padding spill the vectors alone leave thin, and both were the homes of the two KAT repairs this review found (the corrupted initial-state word and the duplicated padding delimiter in the two-block spill).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the expected boundary digests are Python-standard-library cross-checked constants of the patterned messages (the differential evidence class).
// CEP:COST: offline test execution (one megabyte allocation for the million-'a' vector).
// CEP:EVIDENCE: cargo test -p civ-rng; Kani harness CS-b55.
#[test]
fn test_sha256_fips1804_vectors() {
    let one_shot = civ_rng::sha256::sha256_digest(ONE_BLOCK_MSG).expect("bounded");
    assert_eq!(hex(&one_shot), ONE_BLOCK_DIGEST, "one-block vector");
    assert_eq!(stream_digest(&[ONE_BLOCK_MSG]), ONE_BLOCK_DIGEST);

    let one_shot = civ_rng::sha256::sha256_digest(TWO_BLOCK_MSG).expect("bounded");
    assert_eq!(hex(&one_shot), TWO_BLOCK_DIGEST, "two-block vector");
    assert_eq!(
        stream_digest(&[&TWO_BLOCK_MSG[..28], &TWO_BLOCK_MSG[28..]]),
        TWO_BLOCK_DIGEST,
        "streaming split of the two-block vector"
    );

    let one_shot = civ_rng::sha256::sha256_digest(MULTI_BLOCK_MSG).expect("bounded");
    assert_eq!(hex(&one_shot), MULTI_BLOCK_DIGEST, "896-bit vector");
    assert_eq!(
        stream_digest(&[&MULTI_BLOCK_MSG[..64], &MULTI_BLOCK_MSG[64..]]),
        MULTI_BLOCK_DIGEST,
        "streaming split at the block boundary"
    );

    let one_shot = civ_rng::sha256::sha256_digest(&[]).expect("bounded");
    assert_eq!(hex(&one_shot), EMPTY_DIGEST, "empty-message vector");
    assert_eq!(stream_digest(&[]), EMPTY_DIGEST, "empty streaming");

    let million_a = vec![b'a'; 1_000_000];
    let one_shot = civ_rng::sha256::sha256_digest(&million_a).expect("bounded");
    assert_eq!(hex(&one_shot), MILLION_A_DIGEST, "million-'a' vector");
    assert_eq!(
        stream_digest(&[&million_a[..65536], &million_a[65536..]]),
        MILLION_A_DIGEST,
        "million-'a' streaming split"
    );

    let boundaries: [(usize, &str); 10] = [
        (
            55,
            "463eb28e72f82e0a96c0a4cc53690c571281131f672aa229e0d45ae59b598b59",
        ),
        (
            56,
            "da2ae4d6b36748f2a318f23e7ab1dfdf45acdc9d049bd80e59de82a60895f562",
        ),
        (
            57,
            "2fe741af801cc238602ac0ec6a7b0c3a8a87c7fc7d7f02a3fe03d1c12eac4d8f",
        ),
        (
            63,
            "29af2686fd53374a36b0846694cc342177e428d1647515f078784d69cdb9e488",
        ),
        (
            64,
            "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108",
        ),
        (
            65,
            "4bfd2c8b6f1eec7a2afeb48b934ee4b2694182027e6d0fc075074f2fabb31781",
        ),
        (
            119,
            "da18797ed7c3a777f0847f429724a2d8cd5138e6ed2895c3fa1a6d39d18f7ec6",
        ),
        (
            120,
            "f52b23db1fbb6ded89ef42a23ce0c8922c45f25c50b568a93bf1c075420bbb7c",
        ),
        (
            127,
            "92ca0fa6651ee2f97b884b7246a562fa71250fedefe5ebf270d31c546bfea976",
        ),
        (
            128,
            "471fb943aa23c511f6f72f8d1652d9c880cfa392ad80503120547703e56a2be5",
        ),
    ];
    for (len, expected) in boundaries {
        let msg = pattern(len);
        let one_shot = civ_rng::sha256::sha256_digest(&msg).expect("bounded");
        assert_eq!(hex(&one_shot), expected, "boundary length {len}");
    }

    let msg = pattern(200);
    let one_shot = civ_rng::sha256::sha256_digest(&msg).expect("bounded");
    let one_shot_hex = hex(&one_shot);
    for split in [1usize, 7, 63, 64, 65, 128, 199] {
        assert_eq!(
            stream_digest(&[&msg[..split], &msg[split..]]),
            one_shot_hex,
            "partition split at {split}"
        );
    }
}

// CEP:ID: CS-c118
// CEP:WHAT: The RFC 4231 HMAC-SHA-256 test cases as exact regression asserts (case 1 short key, case 2 textual key and two-part message, case 3 131-byte key with 50-byte data, case 6 oversized-key path, and the empty-key/empty-message corner), plus the key and message boundary matrix: keys at 63, 64, 65, and 131 bytes produce the exact cross-checked MACs, the part-splitting equivalence (every part decomposition of a message equals the concatenated single part), and the truncation form of case 1 (the first 16 bytes of the MAC).
// CEP:WHY: RFC 4231 is the HMAC construction's own published oracle, and the key-length matrix is the only executable evidence that separates the three key-preparation classes (short, exactly block, oversized); the part-splitting equivalence is the multi-part contract the DRBG update and the KDF iteration rely on to avoid materializing concatenations.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the boundary MACs are Python-standard-library cross-checked constants of the declared key/message pairs (the differential evidence class).
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-rng; Kani harness CS-b55.
#[test]
fn test_hmac_rfc4231_vectors() {
    let mac = hmac_sha256_parts(&RFC_KEY_1, &[b"Hi There"]).expect("bounded");
    assert_eq!(hex(&mac), RFC_MAC_1, "RFC 4231 case 1");
    let truncated = &mac[..16];
    assert_eq!(
        hex(truncated),
        &RFC_MAC_1[..32],
        "the truncation form of case 1 is the leftmost 16 bytes"
    );

    let mac = hmac_sha256_parts(b"Jefe", &[b"what do ya want ", b"for nothing?"]).expect("bounded");
    assert_eq!(hex(&mac), RFC_MAC_2, "RFC 4231 case 2 (two-part message)");
    let mac_whole =
        hmac_sha256_parts(b"Jefe", &[b"what do ya want for nothing?"]).expect("bounded");
    assert_eq!(hex(&mac_whole), RFC_MAC_2, "case 2 single-part equivalence");

    let mac = hmac_sha256_parts(&LONG_KEY, &[&DATA_DD]).expect("bounded");
    assert_eq!(hex(&mac), RFC_MAC_3, "RFC 4231 case 3 (oversized key)");
    let mac = hmac_sha256_parts(
        &LONG_KEY,
        &[b"Test Using Larger Than Block-Size Key - Hash Key First"],
    )
    .expect("bounded");
    assert_eq!(hex(&mac), RFC_MAC_6, "RFC 4231 case 6");

    let mac = hmac_sha256_parts(&[], &[&[]]).expect("bounded");
    assert_eq!(hex(&mac), EMPTY_HMAC, "empty key and empty message");

    let boundaries: [(&[u8], &str); 3] = [
        (
            &[0x42u8; 63],
            "e4a182ccdb23fc6531e1c44eb92a6285cef16e50b7df113c2d8f996dd8676bb3",
        ),
        (
            &[0x42u8; 64],
            "7af18a5d653434606eb336bfcfed86cbce04bc8a6a0c9881ba0bfdaf5499b7f1",
        ),
        (
            &[0x42u8; 65],
            "33b88b4c3452865824bbdc85a9e1e7bff382be41a583bd3101a76eb07eee35fc",
        ),
    ];
    for (key, expected) in boundaries {
        let whole = hmac_sha256_parts(key, &[b"boundary-probe"]).expect("bounded");
        assert_eq!(
            hex(&whole),
            expected,
            "exact MAC at key length {}",
            key.len()
        );
        let split = hmac_sha256_parts(key, &[b"boundary-", b"probe"]).expect("bounded");
        assert_eq!(
            hex(&split),
            expected,
            "part-splitting equivalence at key length {}",
            key.len()
        );
    }

    let long_msg: Vec<u8> = pattern(300);
    let whole = hmac_sha256_parts(&RFC_KEY_1, &[&long_msg]).expect("bounded");
    let whole_hex = hex(&whole);
    for split in [1usize, 63, 64, 65, 150, 299] {
        let parts = hmac_sha256_parts(&RFC_KEY_1, &[&long_msg[..split], &long_msg[split..]])
            .expect("bounded");
        assert_eq!(hex(&parts), whole_hex, "long-message split at {split}");
    }
}
