#![forbid(unsafe_code)]

//! Pure Safe Rust cryptographic primitives for `operad-capsule`.
//! Zero external crates: implements FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256,
//! domain-separated Merkle parent hashing, and Winternitz hash chains.

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Compute SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = H0;
    let bit_len = (data.len() as u64).wrapping_mul(8);

    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compute HMAC-SHA256(key, msg).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

/// Apply SHA-256 `steps` times starting from `seed`.
pub fn wots_chain(seed: &[u8], steps: u32) -> [u8; 32] {
    let mut cur = [0u8; 32];
    if seed.len() == 32 {
        cur.copy_from_slice(seed);
    } else {
        cur = sha256(seed);
    }
    for _ in 0..steps {
        cur = sha256(&cur);
    }
    cur
}

/// Domain-separated Merkle internal node hash: SHA256(0x01 || left || right).
pub fn merkle_parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256(&buf)
}

/// Encode bytes as lowercase hex.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode hex string into bytes.
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let trimmed = s.trim();
    if trimmed.len() % 2 != 0 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Constant-time slice comparison.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Extract a JSON string field value `"key": "value"` from a flat JSON object line.
pub fn extract_json_str(line: &str, key: &str) -> Option<String> {
    let pattern = format!("\"{key}\"");
    let idx = line.find(&pattern)?;
    let rest = &line[idx + pattern.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    if !after_colon.starts_with('"') {
        return None;
    }
    let inner = &after_colon[1..];
    let mut end = 0usize;
    let bytes = inner.as_bytes();
    while end < bytes.len() {
        if bytes[end] == b'\\' {
            end += 2;
            continue;
        }
        if bytes[end] == b'"' {
            return Some(inner[..end].to_string());
        }
        end += 1;
    }
    None
}

/// Extract a JSON unsigned integer field `"key": 123` from a flat JSON object line.
pub fn extract_json_u32(line: &str, key: &str) -> Option<u32> {
    let pattern = format!("\"{key}\"");
    let idx = line.find(&pattern)?;
    let rest = &line[idx + pattern.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    let digits: String = after_colon
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u32>().ok()
}

/// Dispatch a single JSON-over-stdio request line and return `(should_quit, response_json)`.
pub fn handle_json_line(line: &str) -> (bool, String) {
    let Some(op) = extract_json_str(line, "op") else {
        return (
            false,
            r#"{"ok":false,"error":"missing_op"}"#.to_string(),
        );
    };

    match op.as_str() {
        "quit" => (true, r#"{"ok":true,"quit":true}"#.to_string()),
        "ping" => (
            false,
            r#"{"ok":true,"version":"0.1.0","engine":"rust"}"#.to_string(),
        ),
        "sha256" => {
            let Some(hex_str) = extract_json_str(line, "hex") else {
                return (false, r#"{"ok":false,"error":"missing_hex"}"#.to_string());
            };
            let Some(bytes) = decode_hex(&hex_str) else {
                return (false, r#"{"ok":false,"error":"invalid_hex"}"#.to_string());
            };
            let digest = sha256(&bytes);
            (
                false,
                format!(r#"{{"ok":true,"digest":"{}"}}"#, encode_hex(&digest)),
            )
        }
        "hmac_sha256" => {
            let Some(key_hex) = extract_json_str(line, "key_hex") else {
                return (
                    false,
                    r#"{"ok":false,"error":"missing_key_hex"}"#.to_string(),
                );
            };
            let Some(msg_hex) = extract_json_str(line, "msg_hex") else {
                return (
                    false,
                    r#"{"ok":false,"error":"missing_msg_hex"}"#.to_string(),
                );
            };
            let (Some(key), Some(msg)) = (decode_hex(&key_hex), decode_hex(&msg_hex)) else {
                return (false, r#"{"ok":false,"error":"invalid_hex"}"#.to_string());
            };
            let mac = hmac_sha256(&key, &msg);
            (
                false,
                format!(r#"{{"ok":true,"mac":"{}"}}"#, encode_hex(&mac)),
            )
        }
        "wots_chain" => {
            let Some(seed_hex) = extract_json_str(line, "seed_hex") else {
                return (
                    false,
                    r#"{"ok":false,"error":"missing_seed_hex"}"#.to_string(),
                );
            };
            let Some(steps) = extract_json_u32(line, "steps") else {
                return (
                    false,
                    r#"{"ok":false,"error":"missing_steps"}"#.to_string(),
                );
            };
            let Some(seed) = decode_hex(&seed_hex) else {
                return (false, r#"{"ok":false,"error":"invalid_hex"}"#.to_string());
            };
            let out = wots_chain(&seed, steps);
            (
                false,
                format!(r#"{{"ok":true,"digest":"{}"}}"#, encode_hex(&out)),
            )
        }
        "merkle_parent" => {
            let Some(left_hex) = extract_json_str(line, "left_hex") else {
                return (
                    false,
                    r#"{"ok":false,"error":"missing_left_hex"}"#.to_string(),
                );
            };
            let Some(right_hex) = extract_json_str(line, "right_hex") else {
                return (
                    false,
                    r#"{"ok":false,"error":"missing_right_hex"}"#.to_string(),
                );
            };
            let (Some(l_vec), Some(r_vec)) = (decode_hex(&left_hex), decode_hex(&right_hex)) else {
                return (false, r#"{"ok":false,"error":"invalid_hex"}"#.to_string());
            };
            if l_vec.len() != 32 || r_vec.len() != 32 {
                return (
                    false,
                    r#"{"ok":false,"error":"invalid_digest_length"}"#.to_string(),
                );
            }
            let mut l = [0u8; 32];
            let mut r = [0u8; 32];
            l.copy_from_slice(&l_vec);
            r.copy_from_slice(&r_vec);
            let parent = merkle_parent(&l, &r);
            (
                false,
                format!(r#"{{"ok":true,"digest":"{}"}}"#, encode_hex(&parent)),
            )
        }
        _ => (false, r#"{"ok":false,"error":"unknown_op"}"#.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_empty_and_abc() {
        assert_eq!(
            encode_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            encode_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_hmac_sha256_rfc4231_tc1() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        assert_eq!(
            encode_hex(&hmac_sha256(&key, data)),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn test_wots_chain_composition() {
        let seed = sha256(b"seed-0");
        let step1 = wots_chain(&seed, 1);
        let step2 = wots_chain(&step1, 2);
        let direct3 = wots_chain(&seed, 3);
        assert_eq!(step2, direct3);
    }

    #[test]
    fn test_merkle_parent_domain_separation() {
        let left = sha256(b"left");
        let right = sha256(b"right");
        let p = merkle_parent(&left, &right);
        let mut raw = vec![0x01u8];
        raw.extend_from_slice(&left);
        raw.extend_from_slice(&right);
        assert_eq!(p, sha256(&raw));
    }

    #[test]
    fn test_json_dispatch_roundtrip() {
        let (quit, ping) = handle_json_line(r#"{"op":"ping"}"#);
        assert!(!quit);
        assert!(ping.contains(r#""ok":true"#));

        let (_, resp) = handle_json_line(r#"{"op":"sha256","hex":"616263"}"#);
        assert!(resp.contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

        let (quit2, _) = handle_json_line(r#"{"op":"quit"}"#);
        assert!(quit2);
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"hello", b"hello"));
        assert!(!constant_time_eq(b"hello", b"world"));
        assert!(!constant_time_eq(b"hello", b"hell"));
    }
}
