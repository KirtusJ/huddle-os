//! One small function for each obligation. The first is accepted. Each of the
//! others breaks one rule, and must be refused for that reason.
use ek01::{check, policy, Image};

const POLICY: &str = "
    text 0x10000 LEN
    stack 0x3000 0x100
    region image 0x20000 0x10 read anyone
    region memory 0x30000 0x100 write anyone
    region sealed 0x30100 0x10 write sealed
    region named 0x30200 0x10 write named
    guard small 0x30010 1 8 3
    guard wide 0x30020 4 4 1000
";

/// `functions` holds a heading (kind args outs may) and bytes in hexadecimal.
fn judge(functions: &[(&str, &str)]) -> Result<ek01::Report, String> {
    let (mut code, mut lines) = (vec![], String::new());
    for (n, (heading, hex)) in functions.iter().enumerate() {
        while code.len() % 16 != 0 {
            code.push(0xcc);
        }
        let digits: String = hex.split_whitespace().collect();
        let bytes: Vec<u8> = (0..digits.len() / 2).map(|i| u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).unwrap()).collect();
        lines += &format!("fn f{n} {:#x} {:#x} {heading}\n", 0x10000 + code.len(), bytes.len());
        code.extend(bytes);
    }
    let text = POLICY.replace("LEN", &format!("{:#x}", code.len())) + &lines;
    let mut image = code;
    image.resize(0x10000, 0);
    image.extend([1; 16]);
    check(&policy::read(&text).unwrap(), &Image { at: 0x10000, bytes: &image }).map_err(|e| e.why)
}

fn refused(functions: &[(&str, &str)], why: &str) {
    match judge(functions) {
        Ok(_) => panic!("accepted {functions:?}"),
        Err(e) => assert!(e.contains(why), "{e:?} does not say {why:?}"),
    }
}

const PLAIN: &str = "plain - - -";
const INDEX: &str = "plain 7:0:7 - -";

#[test]
fn accepts_what_it_should() {
    // for ecx in 0..256 { u8[0x30000 + (ecx & 7)] = 0 }
    judge(&[(PLAIN, "b900000000 89c8 83e007 c6800000030000 83c101 81f900010000 0f82e5ffffff c3")]).unwrap();
    // A guarded load is as good as a comparison: small[small[rdi]] = 3.
    judge(&[(INDEX, "0fb6b710000300 c6861000030003 c3")]).unwrap();
    // Saved registers, a call, a result.
    judge(&[("plain - 0:0:255 -", "53 bb05000000 e805000000 89d8 5b c3"), (PLAIN, "c3")]).unwrap();
}

#[test]
fn memory() {
    refused(&[(PLAIN, "c6042500010300 00 c3")], "in sealed without a grant");
    refused(&[(PLAIN, "8b042500020300 c3")], "in named without a grant");
    refused(&[(PLAIN, "c6042500000200 00 c3")], "read-only");
    refused(&[(PLAIN, "c6042510000200 00 c3")], "not inside one region");
    // The last byte of a word falls outside.
    refused(&[(PLAIN, "8b04250d000200 c3")], "not inside one region");
    refused(&[("plain 7:0:256 - -", "c687000003 0000 c3")], "not inside one region");
    judge(&[("plain 7:0:15 - -", "c687000003 0000 c3")]).unwrap();
    // Unknown until bounded.
    refused(&[("plain 7:0:0xffffffffffffffff - -", "0fb687 00000200 c3")], "may wrap");
    refused(&[("plain 7:0:0xffffffff - -", "0fb687 00000200 c3")], "not inside one region");
    judge(&[("plain 7:0:0xffffffff - -", "83ff10 0f8207000000 bf00000000 6690 0fb687 00000200 c3")]).unwrap_err();
    judge(&[("plain 7:0:0xffffffff - -", "83ff10 0f8205000000 bf00000000 0fb687 00000200 c3")]).unwrap();
}

#[test]
fn guards() {
    refused(&[(INDEX, "c6871000030004 c3")], "maximum is 3");
    refused(&[(PLAIN, "c704251e00030000000000 c3")], "split an element of wide");
    refused(&[(PLAIN, "c704251000030000000000 c3")], "split an element of small");
    // wide[rdi * 1] could start in the middle of an element.
    refused(&[("plain 7:0:8 - -", "c7872000030000000000 c3")], "split an element of wide");
    judge(&[("plain 7:0:3 - -", "c704bd2000030000000000 c3")]).unwrap();
    // A block fill over a guard may write zeros only.
    judge(&[(PLAIN, "bf00000300 b940000000 b800000000 f3ab c3")]).unwrap();
    refused(&[(PLAIN, "bf00000300 b940000000 b801000000 f3ab c3")], "block write may reach small");
    refused(&[(PLAIN, "bf00000300 b941000000 b800000000 f3ab c3")], "not inside one region");
}

#[test]
fn control() {
    // Into the middle of an instruction, out of the function, past the end.
    refused(&[(PLAIN, "e901000000 b8c3000000 c3")], "starts no instruction");
    refused(&[(PLAIN, "e90b000000"), (PLAIN, "c3")], "starts no instruction");
    refused(&[(PLAIN, "b800000000")], "falls past the end");
    refused(&[(PLAIN, "c3 c3")], "cannot be reached");
    refused(&[(PLAIN, "e800000000 c3")], "is no entry");
    refused(&[(PLAIN, "e8fbffffff c3")], "can call itself");
    refused(&[(PLAIN, "0f82faffffff c3")], "flags that no instruction set");
    // Indirect calls and jumps, system calls, and writes to control registers.
    for code in ["ffd0", "ffe0", "ff2425 00000300", "0f05", "0f22c0", "0f01c1", "cd80", "0f30", "cf", "f4", "65488b00", "f0ff00"] {
        refused(&[(PLAIN, &format!("{code} c3"))], if code == "f4" { "hlt without a grant" } else { "not in the profile" });
    }
}

#[test]
fn registers_and_stack() {
    refused(&[(PLAIN, "89c8 c3")], "before it has a value");
    refused(&[(PLAIN, "bb00000000 c3")], "without restoring register 3");
    refused(&[(PLAIN, "53 c3")], "words on the stack");
    refused(&[(PLAIN, "58 c3")], "pops an empty stack");
    refused(&[(PLAIN, "4883c408 c3")], "");
    refused(&[(PLAIN, "53 5d 5b c3")], "pops an empty stack");
    refused(&[(PLAIN, "53 55 5b 5d c3")], "without restoring");
    refused(&[(PLAIN, "48891c2500000300 c3")], "stores the caller's register");
    refused(&[("plain - 0:0:4 -", "b805000000 c3")], "promised");
    refused(&[(PLAIN, "bf09000000 e806000000 c3"), (INDEX, "c3")], "wanted 0x0..=0x7");
    judge(&[(PLAIN, "bf07000000 e806000000 c3"), (INDEX, "c3")]).unwrap();
    // A value from before a call does not survive in a volatile register.
    refused(&[(PLAIN, "b907000000 e806000000 89c8 c3"), (PLAIN, "c3")], "before it has a value");
    // 33 pushes need 264 bytes. The policy gives 256.
    let deep = format!("{}{}c3", "53".repeat(33), "5b".repeat(33));
    refused(&[(PLAIN, &deep)], "bytes of stack");
    // One loop that pushes.
    refused(&[(PLAIN, "53 e9faffffff")], "two stack depths");
}

#[test]
fn arithmetic() {
    refused(&[("plain 1:0:9 - -", "ba00000000 b805000000 f7f1 c3")], "divide by zero");
    refused(&[("plain 1:1:9,2:0:1 - -", "b805000000 f7f1 c3")], "without clearing");
    judge(&[("plain 1:1:9 0:0:5 -", "ba00000000 b805000000 f7f1 c3")]).unwrap();
    // 32-bit subtraction wraps, so 0..1 minus 1 may be large.
    refused(&[("plain 7:0:1 0:0:1 -", "89f8 83e801 c3")], "promised");
    judge(&[("plain 7:1:1 0:0:1 -", "89f8 83e801 c3")]).unwrap();
    // A comparison is forgotten when its register changes.
    refused(&[("plain 7:0:0xffff - -", "83ff08 488dbf08000000 0f8307000000 c687000003 0000 c3")], "not inside one region");
    // Bits shifted out of a 32-bit register may leave more than was there.
    refused(&[("plain 7:0:0x90000000 0:0:0x90000000 -", "89f8 c1e001 c3")], "promised");
    judge(&[("plain 7:0:0x7fffffff 0:0:0xfffffffe -", "89f8 c1e001 c3")]).unwrap();
    // 5 | 2 is 7, more than either.
    refused(&[("plain 6:0:5,7:0:2 0:0:5 -", "89f8 09f0 c3")], "promised");
    // A 32-bit comparison says nothing about the high half.
    refused(&[("plain 7:0:0x100000005 - -", "83ff10 0f8307000000 c687000003 0000 c3")], "not inside one region");
    judge(&[("plain 7:0:0x5000 - -", "83ff10 0f8307000000 c687000003 0000 c3")]).unwrap();
    refused(&[("plain 7:0:0x5000 - -", "83ff11 0f8307000000 c687000003 0000 c3")], "split an element of small");
}

#[test]
fn ports_and_interrupts() {
    refused(&[(PLAIN, "ba20000000 b820000000 ee c3")], "port 0x20..=0x20 without a grant");
    judge(&[("plain - - port:0x20:0x20", "ba20000000 b820000000 ee c3")]).unwrap();
    refused(&[("plain 2:0x20:0x22 - port:0x20:0x21", "b820000000 ee c3")], "without a grant");
    refused(&[(PLAIN, "fb c3")], "sti without a grant");
    // An interrupt handler must save what it uses, and may not wait.
    refused(&[("interrupt - - -", "b800000000 48cf")], "without restoring register 0");
    judge(&[("interrupt - - -", "50 b800000000 58 48cf")]).unwrap();
    refused(&[("interrupt - - -", "c3")], "returns from a function of kind");
    refused(&[("interrupt - - hlt", "f4 48cf")], "may enable interrupts");
    refused(&[(PLAIN, "e80b000000 c3"), ("interrupt - - -", "48cf")], "an entry for the processor");
}

#[test]
fn the_gate() {
    let gate = "gate 6:0:16,7:0:0xffffffffffffffff - - ffd0c3";
    // The gate itself is accepted only byte for byte.
    judge(&[(gate, "ffd0c3")]).unwrap();
    refused(&[(gate, "ffd1c3")], "differs from its literal");
    refused(&[("gate - - -", "ffd0c3")], "differs from its literal");
    let caller = "bf00000200 be10000000 e801000000 c3";
    refused(&[(PLAIN, caller), (gate, "ffd0c3")], "gate without a grant");
    let granted = "plain - - gate";
    let to = |addr: &str| format!("bf{addr} be10000000 e8010000 00 c3");
    refused(&[(granted, &to("01000200")), (gate, "ffd0c3")], "not inside one region");
    judge(&[(granted, &to("00000200")), (gate, "ffd0c3")]).unwrap();
}

#[test]
fn text_and_tables() {
    let p = policy::read("text 0x10000 3\nstack 0x3000 0x100\nregion image 0x10003 1 read anyone\nguard g 0x10003 1 1 4\nfn f 0x10000 1 plain - - -\n").unwrap();
    let judge = |bytes: &[u8]| check(&p, &Image { at: 0x10000, bytes }).map_err(|e| e.why);
    assert!(judge(&[0xc3, 0xcc, 0xcc, 4]).unwrap_err().contains("bytes after"));
    let p = policy::read("text 0x10000 1\nstack 0x3000 0x100\nregion image 0x10001 1 read anyone\nguard g 0x10001 1 1 4\nfn f 0x10000 1 plain - - -\n").unwrap();
    check(&p, &Image { at: 0x10000, bytes: &[0xc3, 4] }).unwrap();
    assert!(check(&p, &Image { at: 0x10000, bytes: &[0xc3, 5] }).unwrap_err().why.contains("maximum 4"));
    assert!(check(&p, &Image { at: 0x10000, bytes: &[0xc3] }).unwrap_err().why.contains("maximum 4"));
    assert!(policy::read("region a 0 10 read anyone\nregion b 5 10 read anyone\n").is_err());
    assert!(policy::read("region a 0 10 write everyone\n").is_err());
}
