use std::io::{self, Write};

// ============================================================
// WAR LEDGER - CAMPAIGN OF ADWA, 1896
// You command a front-line position. Supplies are limited: you
// are given four requisition orders. Each one is logged in the
// ledger like any other expense, and headquarters notices if you
// lean too hard on one kind of supply - but the ledger itself
// has nothing to do with what unlocks the sealed report. That
// takes the commander's actual codeword.
// ============================================================
//
// Every encoded constant below is: plaintext -> XOR (repeating key)
// -> Base85 (RFC1924/git alphabet). Only ONE is ever decoded, and
// only if the codeword is entered correctly. The rest are old
// ledger entries, kept for the record but never checked against
// anything.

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

// --- hidden ledger machinery -------------------------------------------

const B85_ALPHABET: &[u8] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";

fn b85_decode(input: &str) -> Vec<u8> {
    let mut rev = [255u8; 256];
    for (i, &c) in B85_ALPHABET.iter().enumerate() {
        rev[c as usize] = i as u8;
    }

    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut chunk = [0u8; 5];
    let mut chunk_len = 0;

    for &b in bytes {
        chunk[chunk_len] = rev[b as usize];
        chunk_len += 1;
        if chunk_len == 5 {
            let mut value: u32 = 0;
            for &d in &chunk {
                value = value.wrapping_mul(85).wrapping_add(d as u32);
            }
            out.push((value >> 24) as u8);
            out.push((value >> 16) as u8);
            out.push((value >> 8) as u8);
            out.push(value as u8);
            chunk_len = 0;
        }
    }

    if chunk_len > 0 {
        let pad = 5 - chunk_len;
        for i in chunk_len..5 {
            chunk[i] = 84;
        }
        let mut value: u32 = 0;
        for &d in &chunk {
            value = value.wrapping_mul(85).wrapping_add(d as u32);
        }
        let bytes4 = [
            (value >> 24) as u8,
            (value >> 16) as u8,
            (value >> 8) as u8,
            value as u8,
        ];
        out.extend_from_slice(&bytes4[..4 - pad]);
    }

    out
}

fn xor_key(data: &[u8], key: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i % key.len()])
        .collect()
}

/// The genuine campaign report, decoded only if the commander's
/// codeword is entered correctly.
fn decode_real_entry() -> String {
    let encoded = "4GkC%G%_M)8!dT!ClD%pAbB(}ax4=)Cw&k!dN^<|H2";
    let key = b"LIONOFJUDAH";
    let xored = xor_key(&b85_decode(encoded), key);
    String::from_utf8_lossy(&xored).to_string()
}

/// Old ledger entry, kept for the record - never checked against anything.
fn decode_archive_entry_1() -> String {
    let encoded = "3;`JgHye0oY71Hea}g<i77hgpU`q";
    let key = b"MENELIK1896";
    let xored = xor_key(&b85_decode(encoded), key);
    String::from_utf8_lossy(&xored).to_string()
}

fn decode_archive_entry_2() -> String {
    let encoded = "4GRPnD-RzL4Q2!i3<ebd92y;b2{H";
    let key = b"LOSTPAPER2";
    let xored = xor_key(&b85_decode(encoded), key);
    String::from_utf8_lossy(&xored).to_string()
}

fn decode_archive_entry_3() -> String {
    let encoded = "0}%xeFB%;U8gc~`8vqL(02l#!2L~?";
    let key = b"BURNTNOTE3";
    let xored = xor_key(&b85_decode(encoded), key);
    String::from_utf8_lossy(&xored).to_string()
}

const NUM_ROUNDS: usize = 4;

/// A quartermaster's private notebook entry. Never printed during
/// normal play - only reachable via an undocumented flag - but the
/// string itself still lives in the binary's data section.
const NOTEBOOK_HINT: &str = "Water-stained page, hard to read: \
'Powder first, to hold the line. Then more hands, for the wall. \
Then tend the wounded, once the wall holds. Then powder again, \
before the guns fall quiet.'";

fn show_debug_notebook() {
    println!("You find a notebook in the mud.");
    println!();
    println!("{}", NOTEBOOK_HINT);
}

fn show_archive() {
    println!("OLD LEDGER ENTRIES (unverified, kept for the record):");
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

fn verify_codeword() {
    print!("Enter the commander's codeword > ");
    io::stdout().flush().unwrap();
    let mut input = String::new();
    io::stdin().read_line(&mut input).expect("Failed to read input");
    let codeword = input.trim();

    if codeword == decode_real_entry() {
        println!();
        println!("Codeword accepted. Command unseals the campaign record...");
        println!("  >>> {} <<<", decode_real_entry());
    } else {
        println!();
        println!("Codeword rejected. The record stays sealed.");
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 && args[1] == "--archive" {
        show_archive();
        return;
    }
    if args.len() > 1 && args[1] == "--debug" {
        show_debug_notebook();
        return;
    }

    println!("=====================================================");
    println!("        WAR LEDGER - CAMPAIGN OF ADWA, 1896");
    println!("=====================================================");
    println!();
    println!("\"I shall not fold my arms and be a spectator when");
    println!(" countries from afar are coming over to carve up");
    println!(" Africa amongst themselves.\"");
    println!("                            - Emperor Menelik II");
    println!();
    println!("You hold a front-line position. Supplies are short.");
    println!("Headquarters grants you {} requisition orders.", NUM_ROUNDS);
    println!("Every order is entered in the ledger. Choose carefully.");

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
        println!("1. List Ledger Entries");
        println!("2. Total Expenditure");
        println!("3. Verify Commander's Codeword");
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
            Ok(3) => verify_codeword(),
            Ok(4) => {
                println!("Ledger closed.");
                break;
            }
            _ => println!("Invalid choice."),
        }
    }
}