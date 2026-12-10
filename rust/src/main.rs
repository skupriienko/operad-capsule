#![forbid(unsafe_code)]

use std::env;
use std::io::{self, BufRead, Write};

use operad_capsule_core::handle_json_line;

fn run_worker() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (should_quit, response) = handle_json_line(trimmed);
        if writeln!(out, "{response}").is_err() || out.flush().is_err() {
            break;
        }
        if should_quit {
            break;
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--worker") {
        run_worker();
    } else {
        println!(r#"{{"name":"operad-capsule-worker","version":"0.1.0","unsafe":false}}"#);
    }
}
