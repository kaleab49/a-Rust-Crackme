use std::io::{self, Write};

// ============================================================
// THE ADWA CHRONICLE - 1896
// A field ledger kept during the campaign that ended in victory
// at Adwa. Supplies are logged as they're requested. Somewhere
// in the chronicle is a sealed entry - it opens only for the
// correct word.
// ============================================================
//
// Every encoded constant below is: plaintext -> XOR (repeating key)
// -> Base36 (digits 0-9, letters a-z). Only ONE is ever decoded,
// and only if the word entered matches. The rest are old entries,
// kept for the record but never checked against anything.

#[derive(Clone, Copy)]
enum Category {
    Ammunition,
    Reinforcements,
    Medical,
}

struct Expense {
    amount: f32,
    category: Category,
    notes: String,
}

fn total_expense(expenses: &Vec<Expense>) -> f32 {
    expenses.iter().map(|e| e.amount).sum()
}

fn category_name(c: Category) -> &'static str {
    match c {
        Category::Ammunition => "Ammunition",
        Category::Reinforcements => "Reinforcements",
        Category::Medical => "Medical",
    }
}

fn category_cost(c: Category) -> f32 {
    match c {
        Category::Ammunition => 50.0,
        Category::Reinforcements => 80.0,
        Category::Medical => 30.0,
    }
}

// --- hidden chronicle machinery ------------------------------------------

/// Decode a base36 string (digits 0-9, lowercase a-z) back into
/// exactly `out_len` bytes, most significant byte first.
fn base36_decode(input: &str, out_len: usize) -> Vec<u8> {
    let mut num: Vec<u8> = Vec::new(); // little-endian, base 256

    for c in input.chars() {
        let digit: u32 = match c {
            '0'..='9' => (c as u32) - ('0' as u32),
            'a'..='z' => (c as u32) - ('a' as u32) + 10,
            _ => 0,
        };

        let mut carry = digit;
        for byte in num.iter_mut() {
            let v = (*byte as u32) * 36 + carry;
            *byte = (v & 0xFF) as u8;
            carry = v >> 8;
        }
        while carry > 0 {
            num.push((carry & 0xFF) as u8);
            carry >>= 8;
        }
    }

    while num.len() < out_len {
        num.push(0);
    }
    num.reverse();
    if num.len() > out_len {
        let start = num.len() - out_len;
        num = num[start..].to_vec();
    }
    num
}

const XOR_SPLIT_BYTE: u8 = 0x2A;

// The real key is stored one letter at a time, each individually
// obfuscated, and only joined together at runtime - there is no
// contiguous "LIONOFJUDAH" (or any substring of it) anywhere in
// the binary's data.
const REAL_KEY_LETTERS_OBF: [u8; 11] =
    [245, 246, 200, 203, 200, 243, 247, 194, 253, 254, 241];

fn deobf_letter(stored: u8) -> u8 {
    // inverse of: stored = ((orig + 0x13) ^ 0xAA)
    let t = stored ^ 0xAA;
    t.wrapping_sub(0x13)
}

fn real_key() -> String {
    REAL_KEY_LETTERS_OBF
        .iter()
        .map(|&b| deobf_letter(b) as char)
        .collect()
}

fn reconstruct_key(part_a: &str, part_b_obf: &[u8]) -> String {
    let mut key = String::from(part_a);
    for &b in part_b_obf {
        key.push((b ^ XOR_SPLIT_BYTE) as char);
    }
    key
}

fn xor_key(data: &[u8], key: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i % key.len()])
        .collect()
}

// --- flavor re-encodings for the flag reveal (never Base64) -------------

fn to_hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn to_binary(data: &[u8]) -> String {
    data.iter()
        .map(|b| format!("{:08b}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

fn to_octal(data: &[u8]) -> String {
    data.iter()
        .map(|b| format!("{:03o}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_uppercase() {
                (((c as u8 - b'A' + 13) % 26) + b'A') as char
            } else if c.is_ascii_lowercase() {
                (((c as u8 - b'a' + 13) % 26) + b'a') as char
            } else {
                c
            }
        })
        .collect()
}

fn to_base32(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut out = String::new();

    for &b in data {
        bits = (bits << 8) | b as u32;
        bit_count += 8;
        while bit_count >= 5 {
            bit_count -= 5;
            let idx = (bits >> bit_count) & 0x1F;
            out.push(ALPHABET[idx as usize] as char);
        }
    }
    if bit_count > 0 {
        let idx = (bits << (5 - bit_count)) & 0x1F;
        out.push(ALPHABET[idx as usize] as char);
    }
    out
}

/// Picks one of several non-Base64 encodings at random (seeded from
/// the system clock) and returns (format name, encoded text).
fn random_encode(flag: &str) -> (&'static str, String) {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let bytes = flag.as_bytes();

    match nanos % 5 {
        0 => ("hex", to_hex(bytes)),
        1 => ("binary", to_binary(bytes)),
        2 => ("octal", to_octal(bytes)),
        3 => ("base32", to_base32(bytes)),
        _ => ("rot13", rot13(flag)),
    }
}

/// The genuine chronicle entry, decoded only if the entered word
/// matches it exactly.
fn decode_real_entry() -> String {
    let encoded = "2b9u0utfb1l2tx045155atb4ph6odiaeo0z0e1xuan423aufrjp";
    let key = real_key();
    let bytes = base36_decode(encoded, 33);
    let xored = xor_key(&bytes, key.as_bytes());
    String::from_utf8_lossy(&xored).to_string()
}

/// Old chronicle entry, kept for the record - never checked against anything.
fn decode_archive_entry_1() -> String {
    let encoded = "1ywoutg4e1r4btcsz5e0w4qrkmkaxgx2rv";
    let key = b"MENELIK1896";
    let bytes = base36_decode(encoded, 22);
    let xored = xor_key(&bytes, key);
    String::from_utf8_lossy(&xored).to_string()
}

fn decode_archive_entry_2() -> String {
    let encoded = "251ks6z9ajvbd83ag0wvgp8lj7d8mbr2nm";
    let key = b"LOSTPAPER2";
    let bytes = base36_decode(encoded, 22);
    let xored = xor_key(&bytes, key);
    String::from_utf8_lossy(&xored).to_string()
}

fn decode_archive_entry_3() -> String {
    let encoded = "3kt11xmhti9zeeofa5g0omse55e6baeylgv";
    let key = b"BURNTNOTE3";
    let bytes = base36_decode(encoded, 23);
    let xored = xor_key(&bytes, key);
    String::from_utf8_lossy(&xored).to_string()
}

// --- structurally identical decoy checks --------------------------------
// These look exactly like the real check: split key, decode, compare.
// Neither is reachable from the normal menu - only from undocumented
// flags - but nothing in their shape gives that away by itself.

const DECOY1_KEY_PART_A: &str = "FALSEW";
const DECOY1_KEY_PART_B_OBF: [u8; 4] = [101, 120, 110, 27];

fn decoy1_key() -> String {
    reconstruct_key(DECOY1_KEY_PART_A, &DECOY1_KEY_PART_B_OBF)
}

fn decode_decoy_check_1() -> String {
    let encoded = "1m8uolp8ge3rsh38l2v8f2twh83oqqk3pylv2";
    let key = decoy1_key();
    let bytes = base36_decode(encoded, 24);
    let xored = xor_key(&bytes, key.as_bytes());
    String::from_utf8_lossy(&xored).to_string()
}

fn verify_word_decoy1() {
    print!("Enter the word of victory > ");
    io::stdout().flush().unwrap();
    let mut input = String::new();
    io::stdin().read_line(&mut input).expect("Failed to read input");
    let word = input.trim();

    if word == decoy1_key() {
        println!();
        println!("The word is correct. The sealed entry opens...");
        println!("  >>> {} <<<", decode_decoy_check_1());
    } else {
        println!();
        println!("That is not the word. The entry stays sealed.");
    }
}

const DECOY2_KEY_PART_A: &str = "TRAPKE";
const DECOY2_KEY_PART_B_OBF: [u8; 4] = [115, 26, 26, 24];

fn decoy2_key() -> String {
    reconstruct_key(DECOY2_KEY_PART_A, &DECOY2_KEY_PART_B_OBF)
}

fn decode_decoy_check_2() -> String {
    let encoded = "4uygdla5jx5nxxveg7x2ycj4l0ta3t3146ujx";
    let key = decoy2_key();
    let bytes = base36_decode(encoded, 24);
    let xored = xor_key(&bytes, key.as_bytes());
    String::from_utf8_lossy(&xored).to_string()
}

fn verify_word_decoy2() {
    print!("Enter the word of victory > ");
    io::stdout().flush().unwrap();
    let mut input = String::new();
    io::stdin().read_line(&mut input).expect("Failed to read input");
    let word = input.trim();

    if word == decoy2_key() {
        println!();
        println!("The word is correct. The sealed entry opens...");
        println!("  >>> {} <<<", decode_decoy_check_2());
    } else {
        println!();
        println!("That is not the word. The entry stays sealed.");
    }
}

const NUM_ROUNDS: usize = 4;

fn show_archive() {
    println!("OLD CHRONICLE ENTRIES (unverified, kept for the record):");
    println!("  1895 entry: {}", decode_archive_entry_1());
    println!("  1896 entry: {}", decode_archive_entry_2());
    println!("  undated entry: {}", decode_archive_entry_3());
    println!();
    println!("These are not checked against anything - they're just old paper.");
}

fn prompt_choice(round: usize) -> Category {
    loop {
        println!();
        println!("--- Requisition order {} of {} ---", round, NUM_ROUNDS);
        println!("1. Request Ammunition");
        println!("2. Request Reinforcements");
        println!("3. Request Medical Supplies");
        print!("> ");
        io::stdout().flush().unwrap();

        let mut input = String::new();
        io::stdin().read_line(&mut input).expect("Failed to read input");

        match input.trim().parse::<i32>() {
            Ok(1) => return Category::Ammunition,
            Ok(2) => return Category::Reinforcements,
            Ok(3) => return Category::Medical,
            _ => println!("Enter 1, 2, or 3."),
        }
    }
}

fn verify_word() {
    print!("Enter the word of victory > ");
    io::stdout().flush().unwrap();
    let mut input = String::new();
    io::stdin().read_line(&mut input).expect("Failed to read input");
    let word = input.trim();

    if word == real_key() {
        println!();
        println!("The word is correct. The sealed entry opens...");
        let flag = decode_real_entry();
        println!("  >>> {} <<<", flag);
        let (fmt_name, encoded) = random_encode(&flag);
        println!("  (also transmitted in {}: {})", fmt_name, encoded);
    } else {
        println!();
        println!("That is not the word. The entry stays sealed.");
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 && args[1] == "--archive" {
        show_archive();
        return;
    }
    if args.len() > 1 && args[1] == "--check1" {
        verify_word_decoy1();
        return;
    }
    if args.len() > 1 && args[1] == "--check2" {
        verify_word_decoy2();
        return;
    }

    println!("=====================================================");
    println!("              THE ADWA CHRONICLE - 1896");
    println!("=====================================================");
    println!();
    println!("\"I shall not fold my arms and be a spectator when");
    println!(" countries from afar are coming over to carve up");
    println!(" Africa amongst themselves.\"");
    println!("                            - Emperor Menelik II");
    println!();
    println!("Supplies are short. You have {} requisition orders.", NUM_ROUNDS);
    println!("Every order is entered in the chronicle. Choose carefully.");

    let mut expenses: Vec<Expense> = Vec::new();
    let mut ammo_count = 0u32;
    let mut reinf_count = 0u32;
    let mut medical_count = 0u32;
    let mut last_choice: Option<Category> = None;

    for round in 1..=NUM_ROUNDS {
        let category = prompt_choice(round);

        expenses.push(Expense {
            amount: category_cost(category),
            category,
            notes: format!("Round {round} requisition"),
        });

        let count = match category {
            Category::Ammunition => {
                ammo_count += 1;
                ammo_count
            }
            Category::Reinforcements => {
                reinf_count += 1;
                reinf_count
            }
            Category::Medical => {
                medical_count += 1;
                medical_count
            }
        };

        let repeated = matches!(
            (last_choice, category),
            (Some(Category::Ammunition), Category::Ammunition)
                | (Some(Category::Reinforcements), Category::Reinforcements)
                | (Some(Category::Medical), Category::Medical)
        );

        if repeated {
            println!(
                "Logged: {} requested again, back to back. The men grumble but comply.",
                category_name(category)
            );
        } else if count >= 2 {
            println!(
                "Logged: {} requested. Reserves are running thin now.",
                category_name(category)
            );
        } else {
            println!("Logged: {} requested.", category_name(category));
        }

        last_choice = Some(category);
    }

    println!();
    println!("=====================================================");
    println!("           REQUISITIONS COMPLETE");
    println!("=====================================================");

    loop {
        println!();
        println!("1. List Chronicle Entries");
        println!("2. Total Expenditure");
        println!("3. Speak the Word of Victory");
        println!("4. Quit");
        print!("> ");
        io::stdout().flush().unwrap();

        let mut choice_input = String::new();
        io::stdin().read_line(&mut choice_input).expect("Failed to read input");

        match choice_input.trim().parse::<i32>() {
            Ok(1) => {
                for e in &expenses {
                    println!("{:.2} | {} | {}", e.amount, category_name(e.category), e.notes);
                }
            }
            Ok(2) => {
                println!("Total expenditure: {:.2}", total_expense(&expenses));
            }
            Ok(3) => verify_word(),
            Ok(4) => {
                println!("See You on the other Side Commandor!");
                break;
            }
            _ => println!("Invalid choice."),
        }
    }
}