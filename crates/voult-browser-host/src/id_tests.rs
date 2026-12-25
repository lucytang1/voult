//! The compiled-in development id must be the one Chrome derives from the
//! manifest's `key`: the first 16 bytes of SHA-256 of the DER public key, each
//! half byte written as `a` to `p`. SHA-256 is written out here because nothing
//! else in this crate needs it.

use super::DEV_ID;

const MANIFEST: &str = include_str!("../../../apps/extension/src/manifest.json");

fn base64(text: &str) -> Vec<u8> {
    const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut bits, mut have, mut out) = (0u32, 0, Vec::new());
    for c in text.bytes().filter(|&c| c != b'=') {
        let value = SET.iter().position(|&s| s == c).expect("base64");
        bits = (bits << 6) | value as u32;
        have += 6;
        if have >= 8 {
            have -= 8;
            out.push((bits >> have) as u8);
        }
    }
    out
}

fn sha256(data: &[u8]) -> Vec<u8> {
    let primes: Vec<u32> = (2u32..)
        .filter(|&n| (2..n).all(|d| n % d != 0))
        .take(64)
        .collect();
    let fraction = |x: f64| (x.fract() * 4_294_967_296.0) as u32;
    let k: Vec<u32> = primes
        .iter()
        .map(|&p| fraction(f64::from(p).cbrt()))
        .collect();
    let mut h: [u32; 8] = std::array::from_fn(|i| fraction(f64::from(primes[i]).sqrt()));
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&(data.len() as u64 * 8).to_be_bytes());
    for block in message.chunks(64) {
        let mut w = [0u32; 64];
        for (i, word) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes(word.try_into().unwrap());
        }
        for i in 16..64 {
            let (a, b) = (w[i - 15], w[i - 2]);
            let s0 = a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3);
            let s1 = b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let [a, b, c, d, e, f, g, last] = v;
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let t1 = [s1, (e & f) ^ (!e & g), k[i], w[i]]
                .iter()
                .fold(last, |sum, &x| sum.wrapping_add(x));
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            v = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
        }
        for (sum, x) in h.iter_mut().zip(v) {
            *sum = sum.wrapping_add(x);
        }
    }
    h.iter().flat_map(|x| x.to_be_bytes()).collect()
}

#[test]
fn development_id_matches_the_manifest_key() {
    // The standard's own example, so a slip above cannot pass as a match.
    assert_eq!(sha256(b"abc")[..4], [0xba, 0x78, 0x16, 0xbf]);
    let manifest: serde_json::Value = serde_json::from_str(MANIFEST).unwrap();
    let key = manifest["key"].as_str().expect("the manifest has a key");
    let id: String = sha256(&base64(key))[..16]
        .iter()
        .flat_map(|b| [b >> 4, b & 15])
        .map(|half| char::from(b'a' + half))
        .collect();
    assert_eq!(id, DEV_ID);
}
