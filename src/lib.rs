use poly_verifier::{
    compute_signatures, crc16_ccitt, derive_xor_mask, unix_to_days_2026, BASE58_ALPHABET,
};
use std::time::{SystemTime, UNIX_EPOCH};

/// Génère un code de licence court (~20 caractères en Base58)
pub fn generate_poly_serial(product_id: &str, expiration_unix_ts: u64, nonce: u16, salt1: &[u8], salt2: &[u8]) -> String {
    let exp_days = unix_to_days_2026(expiration_unix_ts);
    let (sig1, sig2) = compute_signatures(product_id, nonce, exp_days, salt1, salt2);

    let mut raw = [0u8; 14];
    raw[0..2].copy_from_slice(&nonce.to_be_bytes());
    raw[2..4].copy_from_slice(&exp_days.to_be_bytes());
    raw[4..8].copy_from_slice(&sig1.to_be_bytes());
    raw[8..12].copy_from_slice(&sig2.to_be_bytes());

    // Brouillage XOR des octets 2..12
    let mask = derive_xor_mask(nonce);
    for i in 0..10 {
        raw[2 + i] ^= mask[i];
    }

    // Checksum global CRC16
    let global_crc = crc16_ccitt(&raw[0..12]);
    raw[12..14].copy_from_slice(&global_crc.to_be_bytes());

    let encoded = encode_base58(&raw);
    encoded
        .as_bytes()
        .chunks(5)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

/// Génère un lot de N licences uniques sans dépendance externe
pub fn generate_poly_batch(
    product_id: &str,
    expiration_unix_ts: u64, salt1: &[u8],
    salt2: &[u8],
    count: usize,
) -> Vec<String> {
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos() as u16;

    (0..count)
        .map(|i| {
            // Mélange du compteur avec un nombre premier pour espacer les nonces
            let nonce = seed.wrapping_add((i as u16).wrapping_mul(0x9E37));
            generate_poly_serial(product_id, expiration_unix_ts, nonce, salt1, salt2)
        })
        .collect()
}

fn encode_base58(input: &[u8]) -> String {
    let zeros = input.iter().take_while(|&&b| b == 0).count();
    let mut buf = vec![0u8; input.len() * 138 / 100 + 1];
    for &byte in input {
        let mut carry = byte as u32;
        for digit in buf.iter_mut().rev() {
            carry += (*digit as u32) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
    }
    let it = buf.iter().skip_while(|&&d| d == 0);
    let mut out = String::with_capacity(zeros + buf.len());
    for _ in 0..zeros {
        out.push(BASE58_ALPHABET[0] as char);
    }
    for &d in it {
        out.push(BASE58_ALPHABET[d as usize] as char);
    }
    out
}
