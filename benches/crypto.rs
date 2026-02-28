use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Payload {
    pub event_id: u64,
    pub ticket_id: u64,
    pub user_id: u64,
    pub seat_id: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub nonce: [u8; 16],
}

impl Payload {
    pub const BYTE_LEN: usize = 64;

    pub fn to_bytes_le(&self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];

        out[0..8].copy_from_slice(&self.event_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.ticket_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.user_id.to_le_bytes());
        out[24..32].copy_from_slice(&self.seat_id.to_le_bytes());
        out[32..40].copy_from_slice(&self.issued_at_unix.to_le_bytes());
        out[40..48].copy_from_slice(&self.expires_at_unix.to_le_bytes());
        out[48..64].copy_from_slice(&self.nonce);

        out
    }

    /// Deterministic payload for benchmarks and examples.
    pub fn demo() -> Self {
        Self {
            event_id: 42,
            ticket_id: 9001,
            user_id: 123_456,
            seat_id: 777,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_086_400,
            nonce: [
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
                0x32, 0x10,
            ],
        }
    }
}

fn make_message(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, b) in out.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(17);
    }
    out
}

fn baseline_benches(c: &mut Criterion) {
    let payload = Payload::demo();
    c.bench_function("ticket/to_bytes_le", |b| {
        b.iter(|| black_box(payload).to_bytes_le())
    });
}

fn ed25519_sign_benches(c: &mut Criterion) {
    use openssl::pkey::{Id, PKey, Private, Public};
    use openssl::sign::Signer;
    use sodiumoxide::crypto::sign::ed25519;

    let private_key: PKey<Private> = PKey::generate_ed25519().expect("generate Ed25519 keypair");
    let public_key_bytes = private_key
        .raw_public_key()
        .expect("extract Ed25519 public key");
    let _public_key: PKey<Public> = PKey::public_key_from_raw_bytes(&public_key_bytes, Id::ED25519)
        .expect("import Ed25519 public key");

    sodiumoxide::init().expect("initialize libsodium");
    let (_sodium_pk, sodium_sk) = ed25519::gen_keypair();

    let sizes = [32usize, Payload::BYTE_LEN, 256, 1024, 4096];
    let messages: Vec<Vec<u8>> = sizes.iter().copied().map(make_message).collect();

    let mut sign_group = c.benchmark_group("ed25519/sign");
    for msg in &messages {
        sign_group.bench_with_input(BenchmarkId::new("openssl", msg.len()), msg, |b, msg| {
            b.iter(|| {
                let mut signature = [0u8; 64];
                let mut signer = Signer::new_without_digest(&private_key).expect("create signer");
                let sig_len = signer
                    .sign_oneshot(&mut signature, black_box(msg))
                    .expect("sign");
                black_box(sig_len);
                black_box(signature);
            })
        });

        sign_group.bench_with_input(BenchmarkId::new("libsodium", msg.len()), msg, |b, msg| {
            b.iter(|| {
                let sig = ed25519::sign_detached(black_box(msg), &sodium_sk);
                black_box(sig);
            })
        });
    }
    sign_group.finish();
}

fn ed25519_verify_benches(c: &mut Criterion) {
    use openssl::pkey::{Id, PKey, Private, Public};
    use openssl::sign::{Signer, Verifier};
    use sodiumoxide::crypto::sign::ed25519;

    let private_key: PKey<Private> = PKey::generate_ed25519().expect("generate Ed25519 keypair");
    let public_key_bytes = private_key
        .raw_public_key()
        .expect("extract Ed25519 public key");
    let public_key: PKey<Public> = PKey::public_key_from_raw_bytes(&public_key_bytes, Id::ED25519)
        .expect("import Ed25519 public key");

    sodiumoxide::init().expect("initialize libsodium");
    let (sodium_pk, sodium_sk) = ed25519::gen_keypair();

    let sizes = [32usize, Payload::BYTE_LEN, 256, 1024, 4096];
    let messages: Vec<Vec<u8>> = sizes.iter().copied().map(make_message).collect();

    #[derive(Clone)]
    struct VerifyCase {
        msg: Vec<u8>,
        openssl_sig: [u8; 64],
        libsodium_sig: ed25519::Signature,
    }

    let mut cases = Vec::with_capacity(messages.len());
    for msg in messages {
        let mut openssl_signature = [0u8; 64];
        let mut signer = Signer::new_without_digest(&private_key).expect("create signer");
        signer
            .sign_oneshot(&mut openssl_signature, &msg)
            .expect("sign");

        let libsodium_signature = ed25519::sign_detached(&msg, &sodium_sk);

        cases.push(VerifyCase {
            msg,
            openssl_sig: openssl_signature,
            libsodium_sig: libsodium_signature,
        });
    }

    let mut verify_group = c.benchmark_group("ed25519/verify");
    for case in &cases {
        verify_group.bench_with_input(
            BenchmarkId::new("openssl", case.msg.len()),
            case,
            |b, case| {
                b.iter(|| {
                    let mut verifier =
                        Verifier::new_without_digest(&public_key).expect("create verifier");
                    let ok = verifier
                        .verify_oneshot(black_box(&case.openssl_sig), black_box(&case.msg))
                        .expect("verify");
                    black_box(ok);
                })
            },
        );

        verify_group.bench_with_input(
            BenchmarkId::new("libsodium", case.msg.len()),
            case,
            |b, case| {
                b.iter(|| {
                    let ok = ed25519::verify_detached(
                        black_box(&case.libsodium_sig),
                        black_box(&case.msg),
                        &sodium_pk,
                    );
                    black_box(ok);
                })
            },
        );
    }
    verify_group.finish();
}

fn aead_chacha20poly1305_encrypt_benches(c: &mut Criterion) {
    use openssl::symm::{Cipher, encrypt_aead};
    use sodiumoxide::crypto::aead::chacha20poly1305_ietf as sodium_aead;

    sodiumoxide::init().expect("initialize libsodium");

    let cipher = Cipher::chacha20_poly1305();
    let aad: &[u8] = &[];

    let key_bytes: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    let nonce_bytes: [u8; 12] = [
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab,
    ];

    let sodium_key = sodium_aead::Key(key_bytes);
    let sodium_nonce = sodium_aead::Nonce(nonce_bytes);

    let sizes = [32usize, Payload::BYTE_LEN, 256, 1024, 4096];
    let messages: Vec<Vec<u8>> = sizes.iter().copied().map(make_message).collect();

    let mut encrypt_group = c.benchmark_group("aead/chacha20poly1305/encrypt");
    for msg in &messages {
        encrypt_group.bench_with_input(BenchmarkId::new("openssl", msg.len()), msg, |b, msg| {
            let mut tag = [0u8; 16];
            b.iter(|| {
                let ct = encrypt_aead(
                    cipher,
                    &key_bytes,
                    Some(&nonce_bytes),
                    aad,
                    black_box(msg),
                    &mut tag,
                )
                .expect("encrypt");
                black_box(ct);
                black_box(tag);
            })
        });

        encrypt_group.bench_with_input(BenchmarkId::new("libsodium", msg.len()), msg, |b, msg| {
            b.iter(|| {
                let ct = sodium_aead::seal(black_box(msg), Some(aad), &sodium_nonce, &sodium_key);
                black_box(ct);
            })
        });
    }
    encrypt_group.finish();
}

fn aead_chacha20poly1305_decrypt_benches(c: &mut Criterion) {
    use openssl::symm::{Cipher, decrypt_aead, encrypt_aead};
    use sodiumoxide::crypto::aead::chacha20poly1305_ietf as sodium_aead;

    sodiumoxide::init().expect("initialize libsodium");

    let cipher = Cipher::chacha20_poly1305();
    let aad: &[u8] = &[];

    let key_bytes: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    let nonce_bytes: [u8; 12] = [
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab,
    ];

    let sodium_key = sodium_aead::Key(key_bytes);
    let sodium_nonce = sodium_aead::Nonce(nonce_bytes);

    let sizes = [32usize, Payload::BYTE_LEN, 256, 1024, 4096];
    let messages: Vec<Vec<u8>> = sizes.iter().copied().map(make_message).collect();

    #[derive(Clone)]
    struct DecryptCase {
        msg_len: usize,
        openssl_ct: Vec<u8>,
        openssl_tag: [u8; 16],
        libsodium_ct: Vec<u8>,
    }

    let mut cases = Vec::with_capacity(messages.len());
    for msg in messages {
        let mut tag = [0u8; 16];
        let openssl_ct = encrypt_aead(cipher, &key_bytes, Some(&nonce_bytes), aad, &msg, &mut tag)
            .expect("encrypt");
        let openssl_pt = decrypt_aead(
            cipher,
            &key_bytes,
            Some(&nonce_bytes),
            aad,
            &openssl_ct,
            &tag,
        )
        .expect("decrypt");
        assert_eq!(openssl_pt, msg);

        let libsodium_ct = sodium_aead::seal(&msg, Some(aad), &sodium_nonce, &sodium_key);
        let libsodium_pt =
            sodium_aead::open(&libsodium_ct, Some(aad), &sodium_nonce, &sodium_key).expect("open");
        assert_eq!(libsodium_pt, msg);

        cases.push(DecryptCase {
            msg_len: msg.len(),
            openssl_ct,
            openssl_tag: tag,
            libsodium_ct,
        });
    }

    let mut decrypt_group = c.benchmark_group("aead/chacha20poly1305/decrypt");
    for case in &cases {
        decrypt_group.bench_with_input(
            BenchmarkId::new("openssl", case.msg_len),
            case,
            |b, case| {
                b.iter(|| {
                    let pt = decrypt_aead(
                        cipher,
                        &key_bytes,
                        Some(&nonce_bytes),
                        aad,
                        black_box(&case.openssl_ct),
                        black_box(&case.openssl_tag),
                    )
                    .expect("decrypt");
                    black_box(pt);
                })
            },
        );

        decrypt_group.bench_with_input(
            BenchmarkId::new("libsodium", case.msg_len),
            case,
            |b, case| {
                b.iter(|| {
                    let pt = sodium_aead::open(
                        black_box(&case.libsodium_ct),
                        Some(aad),
                        &sodium_nonce,
                        &sodium_key,
                    )
                    .expect("open");
                    black_box(pt);
                })
            },
        );
    }
    decrypt_group.finish();
}

criterion_group!(
    benches,
    baseline_benches,
    ed25519_sign_benches,
    ed25519_verify_benches,
    aead_chacha20poly1305_encrypt_benches,
    aead_chacha20poly1305_decrypt_benches
);
criterion_main!(benches);
