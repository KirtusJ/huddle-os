//! receive POLICY ADDRESS IMAGE [--list | --facts]
use std::{fs, process::exit};

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (Some(policy), Some(at), Some(image)) = (a.first(), a.get(1).and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()), a.get(2)) else {
        eprintln!("receive POLICY ADDRESS IMAGE [--list | --facts]");
        exit(3)
    };
    let file = |p: &String| fs::read(p).unwrap_or_else(|e| { eprintln!("{p}: {e}"); exit(3) });
    let text = String::from_utf8(file(policy)).unwrap_or_else(|_| { eprintln!("policy is not UTF-8"); exit(2) });
    let p = ek01::policy::read(&text).unwrap_or_else(|e| { eprintln!("{e}"); exit(2) });
    let bytes = file(image);
    match ek01::check(&p, &ek01::Image { at, bytes: &bytes }) {
        Ok(r) => {
            println!(
                "accepted {} functions, {} instructions, {} loads, {} stores ({} guarded), {} calls, {} branches, stack {} + {} = {} of {} bytes",
                r.functions, r.instructions, r.loads, r.stores, r.guarded, r.calls, r.branches, r.stack.0, r.stack.1, r.stack.2, p.stack
            );
            if a.iter().any(|s| s == "--facts") {
                for (at, r, lo, hi) in &r.facts {
                    println!("{at:x} {r} {lo:x} {hi:x}");
                }
            }
            if a.iter().any(|s| s == "--list") {
                for (name, n, d) in r.per_function {
                    println!("{name:24} {n:5} instructions {d:5} bytes of stack");
                }
            }
        }
        Err(e) => {
            println!("refused {} at {:#x}: {}", e.function, e.address, e.why);
            exit(1)
        }
    }
}
