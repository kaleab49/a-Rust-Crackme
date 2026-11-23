use std::io::{self, Write};
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[link(name = "kernel32")]
extern "system" {
    fn VirtualAlloc(
        lp_address: *const u8,
        dw_size: usize,
        fl_allocation_type: u32,
        fl_protect: u32,
    ) -> *mut u8;
    fn VirtualProtect(
        lp_address: *const u8,
        dw_size: usize,
        fl_new_protect: u32,
        lpfl_old_protect: *mut u32,
    ) -> i32;
    fn VirtualFree(
        lp_address: *mut u8,
        dw_size: usize,
        dw_free_type: u32,
    ) -> i32;
}

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;

const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;

fn wait_enter(prompt: &str) {
    print!("{}", prompt);
    io::stdout().flush().ok();
    let mut s = String::new();
    io::stdin().read_line(&mut s).ok();
}

// -------------------------------------------------------------------------
// Challenge 1: The Wide String (UTF-16LE) with ASCII Decoys
// Tests Deadeye's ASCII vs UTF-16LE pattern search capability.
// -------------------------------------------------------------------------
fn run_challenge_1() {
    println!("\n=== [1] UTF-16LE vs Decoys ===");
    println!("Scenario: The real flag is encoded as UTF-16LE (wide chars: 'A\\0D\\0W\\0A...').");
    println!("Several fake decoy flags are loaded as standard ASCII.");
    println!("Hint for Deadeye: Use Advanced Pattern Search (Ctrl+Shift+F), switch encoding to UTF-16LE!\n");

    // Decoys in standard ASCII
    let _decoy1 = String::from("ADWA{f4k3_fl4g_ch3ck_cl0s3r_m4t3}");
    let _decoy2 = String::from("ADWA{n1c3_try_but_1_4m_4_d3c0y}");
    let _decoy3 = String::from("ADWA{k33p_s34rch1ng_thr0ugh_h34p}");

    // Real flag converted to UTF-16LE bytes
    let real_flag_str = "ADWA{utf16_w1d3_ch4r_m3m_hunt3r}";
    let utf16_bytes: Vec<u8> = real_flag_str
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();

    // Box it to keep it on the heap
    let pinned_real_flag = utf16_bytes.into_boxed_slice();
    println!("[*] Decoys and UTF-16LE flag are committed to heap!");
    println!("[*] Fake ASCII flag example in memory: '{}'", _decoy1);
    println!("[*] Real flag is UTF-16LE. Search for 'utf16' or 'ADWA{{' in Deadeye with UTF-16 encoding.\n");

    wait_enter("Press [Enter] when done to free memory and return to menu...");
    drop(pinned_real_flag);
}

// -------------------------------------------------------------------------
// Challenge 2: The Phantom Page (VirtualProtect flip)
// Tests Deadeye's Memory Investigation Timeline (Ctrl+6) and Protection changes.
// -------------------------------------------------------------------------
fn run_challenge_2() {
    println!("\n=== [2] The Phantom Page (Protection Flips) ===");
    println!("Scenario: A dedicated page is allocated via VirtualAlloc.");
    println!("The flag is written, then the page protection is flipped to PAGE_NOACCESS.");
    println!("Deadeye's Timeline (Ctrl+6) will track the protection transition!");

    unsafe {
        let page_size = 4096;
        let ptr = VirtualAlloc(
            std::ptr::null(),
            page_size,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if ptr.is_null() {
            println!("[-] VirtualAlloc failed!");
            return;
        }

        let flag = b"ADWA{pr0t3ct10n_fl1p_p4g3_n04cc3ss}";
        std::ptr::copy_nonoverlapping(flag.as_ptr(), ptr, flag.len());

        let mut old_protect = 0;
        VirtualProtect(ptr, page_size, PAGE_NOACCESS, &mut old_protect);

        println!("[+] Page at {:p} is now PAGE_NOACCESS (unreadable by normal reads)!", ptr);
        println!("[*] Check Deadeye's Memory Map and Timeline (Ctrl+6) to find this NOACCESS region.");

        wait_enter("\nPress [Enter] to briefly make the page PAGE_READONLY for 8 seconds...");

        VirtualProtect(ptr, page_size, PAGE_READONLY, &mut old_protect);
        println!("[+] Page {:p} is now PAGE_READONLY! Quick, inspect it in Deadeye!", ptr);

        for remaining in (1..=8).rev() {
            print!("\rLocking back in {}s... ", remaining);
            io::stdout().flush().ok();
            thread::sleep(Duration::from_secs(1));
        }
        println!();

        VirtualProtect(ptr, page_size, PAGE_NOACCESS, &mut old_protect);
        println!("[*] Locked back to PAGE_NOACCESS.");

        wait_enter("Press [Enter] to release the page and return to menu...");
        VirtualFree(ptr, 0, MEM_RELEASE);
    }
}

// -------------------------------------------------------------------------
// Challenge 3: The Moving Target (Memory Diffing Test)
// Tests Deadeye's Snapshot & Diffing engine (F8 / Shift+F8).
// -------------------------------------------------------------------------
fn run_challenge_3() {
    println!("\n=== [3] The Moving Target (Memory Diffing) ===");
    println!("Scenario: Every round, the flag moves to a completely new heap block.");
    println!("The old location is shredded with 0xFF bytes.");
    println!("Hint for Deadeye: Take a Snapshot (F8), press [Enter] to relocate, take Snapshot 2, then DIFF them!\n");

    let mut current_block: Option<Box<[u8]>> = None;
    let mut round = 1;

    loop {
        // Destroy old block
        if let Some(mut old) = current_block.take() {
            for b in old.iter_mut() {
                *b = 0xFF; // shred with 0xFF
            }
            drop(old);
        }

        // Allocate variable-sized padding to force unpredictable heap addresses
        let pad_size = (round * 1337) % 8192 + 128;
        let _padding = vec![0x42u8; pad_size];

        let flag_data = format!("ADWA{{m3m0ry_d1ff_st3p_{}_h0pp1ng}}", round);
        let mut new_block = vec![0u8; 256].into_boxed_slice();
        new_block[..flag_data.len()].copy_from_slice(flag_data.as_bytes());

        let addr = new_block.as_ptr();
        current_block = Some(new_block);

        println!("[Round {}] Flag relocated to dynamic heap block at: {:p}", round, addr);
        print!("Options: [Enter] to hop to new address, or type 'q' + Enter to quit: ");
        io::stdout().flush().ok();

        let mut line = String::new();
        io::stdin().read_line(&mut line).ok();
        if line.trim().eq_ignore_ascii_case("q") {
            break;
        }
        round += 1;
    }
}

// -------------------------------------------------------------------------
// Challenge 4: The Breathing Flag (Entropy Shifts & Periodic Decryption)
// Tests Deadeye's Behavior Tracker and Entropy monitoring.
// -------------------------------------------------------------------------
fn run_challenge_4() {
    println!("\n=== [4] The Breathing Flag (Entropy Pulse) ===");
    println!("Scenario: A background thread continuously pulses the flag:");
    println!(" - 4 seconds: Encrypted with random XOR key (High Entropy, looks like compressed/noise bytes).");
    println!(" - 1.5 seconds: Decrypted in-place to ASCII 'ADWA{{...}}' (Low Entropy, plaintext string).");
    println!("Hint for Deadeye: Use Behavior Tracking on this region or scan while it's in cleartext phase!\n");

    let stop_signal = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_signal);

    let flag_plain = b"ADWA{3ntr0py_pul53_br34th1ng_m3m}";
    let mut buf = vec![0u8; 128].into_boxed_slice();
    buf[..flag_plain.len()].copy_from_slice(flag_plain);
    let buf_addr = buf.as_ptr();

    println!("[*] Buffer address: {:p}", buf_addr);

    let handle = thread::spawn(move || {
        let mut cycle = 0;
        let xor_key: [u8; 4] = [0xA7, 0x3C, 0xF1, 0x89];

        while !stop_clone.load(Ordering::Relaxed) {
            cycle += 1;
            // Encrypt (High Entropy)
            for (i, b) in buf[..flag_plain.len()].iter_mut().enumerate() {
                *b = flag_plain[i] ^ xor_key[i % 4];
            }
            print!("\r[Cycle {}] State: ENCRYPTED (High Entropy)    ", cycle);
            io::stdout().flush().ok();

            for _ in 0..40 {
                if stop_clone.load(Ordering::Relaxed) {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }

            // Decrypt (Plaintext ASCII)
            buf[..flag_plain.len()].copy_from_slice(flag_plain);
            print!("\r[Cycle {}] State: PLAINTEXT (Readable ASCII) <<<", cycle);
            io::stdout().flush().ok();

            for _ in 0..15 {
                if stop_clone.load(Ordering::Relaxed) {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    });

    println!("\nPulse loop running! Open Deadeye and track the memory around {:p}", buf_addr);
    wait_enter("\nPress [Enter] to stop the pulse loop and return to menu...");

    stop_signal.store(true, Ordering::Relaxed);
    handle.join().ok();
    println!("\nStopped breathing pulse.");
}

// -------------------------------------------------------------------------
// Challenge 5: The Sharded Flag (Cross-Chunk Assembly)
// Tests finding multiple fragmented substrings across distinct pages.
// -------------------------------------------------------------------------
fn run_challenge_5() {
    println!("\n=== [5] The Sharded Flag (Scattered Across Pages) ===");
    println!("Scenario: The flag is split into 4 pieces, each stored on a separate page:");
    println!("  Piece 1: 'ADWA{{sh4rd_1_'");
    println!("  Piece 2: 'sp3lunk_2_'");
    println!("  Piece 3: 'd34d3y3_3_'");
    println!("  Piece 4: '4ss3mbly!}}'");
    println!("Hint for Deadeye: Find the 4 chunks in different memory regions and assemble them!\n");

    let piece1 = Box::new(*b"ADWA{sh4rd_1_");
    let piece2 = Box::new(*b"sp3lunk_2_");
    let piece3 = Box::new(*b"d34d3y3_3_");
    let piece4 = Box::new(*b"4ss3mbly!}");

    println!("[+] Piece 1 lives at: {:p}", piece1.as_ref());
    println!("[+] Piece 2 lives at: {:p}", piece2.as_ref());
    println!("[+] Piece 3 lives at: {:p}", piece3.as_ref());
    println!("[+] Piece 4 lives at: {:p}", piece4.as_ref());

    wait_enter("\nPress [Enter] when you have found all pieces in Deadeye to return...");
}

// -------------------------------------------------------------------------
// Main Menu
// -------------------------------------------------------------------------
fn main() {
    let pid = process::id();
    println!("==================================================");
    println!("      DEADEYE MEMORY TRAINING TARGET (v1.0)       ");
    println!("==================================================");
    println!("Process ID (PID): \x1b[1;32m{}\x1b[0m", pid);
    println!("Target Name     : deadeye_target.exe");
    println!("Attach Deadeye to this PID to begin inspection.\n");

    loop {
        println!("--------------------------------------------------");
        println!("Select a Memory Scenario to Test:");
        println!("  [1] UTF-16LE Wide String vs ASCII Decoys");
        println!("  [2] The Phantom Page (VirtualProtect NOACCESS flip)");
        println!("  [3] The Moving Target (Snapshot & Memory Diffing)");
        println!("  [4] The Breathing Flag (Entropy Pulse & Tracking)");
        println!("  [5] The Sharded Flag (Multi-Region Scavenger Hunt)");
        println!("  [0] Exit");
        print!("Enter choice [0-5]: ");
        io::stdout().flush().ok();

        let mut choice = String::new();
        io::stdin().read_line(&mut choice).ok();
        match choice.trim() {
            "1" => run_challenge_1(),
            "2" => run_challenge_2(),
            "3" => run_challenge_3(),
            "4" => run_challenge_4(),
            "5" => run_challenge_5(),
            "0" => {
                println!("Exiting.");
                break;
            }
            _ => println!("Invalid option, please choose 0-5."),
        }
    }
}
