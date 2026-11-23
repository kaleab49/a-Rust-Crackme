use std::io::{self, Write, Read};

// ---------------------------------------------------------------------
// Base92 (custom alphabet, 4 bytes <-> 5 digits, big-endian bignum chunks)
// ---------------------------------------------------------------------
const ALPHABET: [u8; 92] = [
    33, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56,
    57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
    80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102,
    103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120,
    121, 122, 123, 124, 125, 126,
];

fn alpha_index(c: u8) -> u32 {
    ALPHABET.iter().position(|&x| x == c).unwrap_or(0) as u32
}

fn base92_decode(s: &str) -> Vec<u8> {
    let bytes: Vec<u8> = s.bytes().collect();
    let mut out = Vec::new();
    for group in bytes.chunks(5) {
        let mut val: u64 = 0;
        for &c in group {
            val = val * 92 + alpha_index(c) as u64;
        }
        let b = val.to_be_bytes();
        out.extend_from_slice(&b[4..8]);
    }
    out
}

// ---------------------------------------------------------------------
// PRNGs used as keystreams
// ---------------------------------------------------------------------
struct XorShift32(u32);
impl Iterator for XorShift32 {
    type Item = u8;
    fn next(&mut self) -> Option<u8> {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        Some((x & 0xFF) as u8)
    }
}

struct XorShift64(u64);
impl Iterator for XorShift64 {
    type Item = [u8; 8];
    fn next(&mut self) -> Option<[u8; 8]> {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        Some(x.to_le_bytes())
    }
}

fn flag_keystream(seed: u64, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    for block in XorShift64(seed) {
        out.extend_from_slice(&block);
        if out.len() >= n {
            break;
        }
    }
    out.truncate(n);
    out
}

fn rol8(b: u8, r: u32) -> u8 {
    b.rotate_left(r % 8)
}

// ---------------------------------------------------------------------
// Custom hash (FNV1a variant with a rotate mixed in)
// ---------------------------------------------------------------------
fn custom_hash(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
        h = h.rotate_left(13);
    }
    h
}

const MIX_CONSTANT: u64 = 0x5a17_c39e_4b8f_0d21;

// ---------------------------------------------------------------------
// Obfuscated key material.
// The real key is split into 4 logical chunks. Each chunk is XORed with
// its own xorshift32 keystream, then bit-rotated, then the four physical
// chunks are stored out of logical order. STORE_ORDER[slot] tells you
// which logical chunk lives in that physical slot.
// ---------------------------------------------------------------------
const STORE_ORDER: [usize; 4] = [2, 0, 3, 1];
const SEEDS: [u32; 4] = [0xA53C9F21, 0x1274BEEF, 0x7788CAFE, 0x0FEEDB33];
const ROTS: [u32; 4] = [3, 5, 2, 6];

const PHYS_SLOT_0: [u8; 3] = [253, 45, 95];
const PHYS_SLOT_1: [u8; 3] = [13, 225, 112];
const PHYS_SLOT_2: [u8; 2] = [181, 195];
const PHYS_SLOT_3: [u8; 3] = [162, 144, 191];

fn recover_chunk(slot_bytes: &[u8], logical_idx: usize) -> Vec<u8> {
    let ks = XorShift32(SEEDS[logical_idx]);
    slot_bytes
        .iter()
        .zip(ks)
        .map(|(&b, k)| {
            let unrot = b.rotate_right(ROTS[logical_idx] % 8);
            unrot ^ k
        })
        .collect()
}

fn reassemble_key() -> Vec<u8> {
    let physical: [&[u8]; 4] = [&PHYS_SLOT_0, &PHYS_SLOT_1, &PHYS_SLOT_2, &PHYS_SLOT_3];
    let mut logical: [Vec<u8>; 4] = [vec![], vec![], vec![], vec![]];
    for (slot, &logical_idx) in STORE_ORDER.iter().enumerate() {
        logical[logical_idx] = recover_chunk(physical[slot], logical_idx);
    }
    logical.concat()
}

// ---------------------------------------------------------------------
// Decoys. These run, produce plausible-looking output, and are wired
// into main so static tracing sees "validation-shaped" code paths that
// are not the real gate.
// ---------------------------------------------------------------------
const DECOY_SLOT_A: [u8; 9] = [111, 30, 200, 4, 220, 77, 9, 250, 61];
const DECOY_SEED_A: u32 = 0xC0FFEE11;
const DECOY_ROT_A: u32 = 4;
const DECOY_TARGET_A: u64 = 0x1122334455667788;

fn decoy_check_a(input: &[u8]) -> bool {
    let ks = XorShift32(DECOY_SEED_A);
    let candidate: Vec<u8> = DECOY_SLOT_A
        .iter()
        .zip(ks)
        .map(|(&b, k)| b.rotate_right(DECOY_ROT_A % 8) ^ k)
        .collect();
    let _ = candidate; // looks like it should compare `input` to `candidate`
    custom_hash(input) == DECOY_TARGET_A
}

fn decoy_check_b(input: &[u8]) -> bool {
    // A second red herring: checks length parity and a rolling XOR,
    // shaped like real validation logic but never gates the flag.
    if input.is_empty() {
        return false;
    }
    let mut acc: u8 = 0x5A;
    for &b in input {
        acc = acc.wrapping_add(rol8(b, 3));
    }
    acc == 0x00 && input.len() % 2 == 0
}

// ---------------------------------------------------------------------
// The flag: base92-encoded ciphertext. The XOR keystream used to
// encrypt it is derived from custom_hash(correct_key), so decoding
// only produces the right plaintext when the *runtime* hash of
// whatever was typed happens to equal the value the flag was
// encrypted under. Patching the success branch alone will not help.
// ---------------------------------------------------------------------
const FLAG_CIPHER_B92: &str = "#Y1.,E5mO7[(#}]7=_e+W1J2B4-g0DF<REAB?;V!";
const FLAG_CIPHER_LEN: usize = 29; // real ciphertext length before base92's 4-byte padding

fn decode_flag(key_bytes: &[u8]) -> Vec<u8> {
    let seed = custom_hash(key_bytes) ^ MIX_CONSTANT; // MIX_CONSTANT: a second, unrelated-looking literal
    let mut cipher = base92_decode(FLAG_CIPHER_B92);
    cipher.truncate(FLAG_CIPHER_LEN);
    let ks = flag_keystream(seed, cipher.len());
    cipher.iter().zip(ks).map(|(a, b)| a ^ b).collect()
}

fn main() {
    print!("== The Adwa Chronicle II ==\nEnter the key: ");
    io::stdout().flush().ok();

    let mut input = String::new();
    io::stdin().read_line(&mut input).ok();
    let input = input.trim().as_bytes();

    let _ = decoy_check_a(input);
    let _ = decoy_check_b(input);

    // reassemble_key() is now the ONLY source of truth, and it's
    // on the real execution path — nothing to strip in release.
    let correct_key = reassemble_key();
    let user_hash = custom_hash(input);
    let correct_hash = custom_hash(&correct_key); // computed at runtime, never stored as a literal

    // keystream is derived directly from the user's input bytes.
    // If the input is wrong, the flag decodes into garbage. Patching
    // the jump or dumping memory with an incorrect key will not yield the flag.
    let flag = decode_flag(input);

    if user_hash == correct_hash {
        match String::from_utf8(flag) {
            Ok(s) => println!("ACCESS GRANTED\n{}", s),
            Err(_) => println!("ACCESS DENIED"),
        }
    } else {
        println!("ACCESS DENIED");
    }

    // touch stdin so the binary behaves under both piped and interactive use
    let mut _drain = [0u8; 0];
    let _ = io::stdin().read(&mut _drain);
}