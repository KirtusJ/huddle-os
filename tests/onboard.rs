//! The receiver inside Huddle against Emperor's own ER01 receiver.
//!
//! This maps the kernel at its real addresses and calls its functions. Both
//! receivers judge the same images. For programs that both accept, the kernel's
//! exhaustive comparison with a policy is repeated here in another way.
//!
//! rustc -O --edition=2021 onboard.rs --extern emperor_fold=RLIB -o onboard
//! ./onboard OUT PROGRAMS [IMAGES] [SEED]
use emperor_fold::{register, Abi, Type};
use std::{arch::asm, collections::HashMap, fs, os::raw::c_void, path::Path};

extern "C" {
    fn mmap(at: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
    fn memfd_create(name: *const u8, flags: u32) -> i32;
    fn ftruncate(fd: i32, len: i64) -> i32;
}
const READ: i32 = 1;
const WRITE: i32 = 2;
const EXEC: i32 = 4;
const SHARED: i32 = 1;
const PRIVATE: i32 = 2;
const ANYWHERE: i32 = 0x20;
const FRESH: i32 = 0x10_0000; // Fixed, and only where nothing is mapped.

fn map(at: usize, len: usize, prot: i32, fd: i32) {
    let kind = if fd < 0 { PRIVATE | ANYWHERE } else { SHARED };
    // SAFETY: FRESH refuses to replace any mapping of this process.
    let got = unsafe { mmap(at as _, len, prot, kind | FRESH, fd, 0) };
    assert_eq!(got as usize, at, "cannot map {at:#x}");
}

struct Kernel(HashMap<String, usize>);

impl Kernel {
    fn load(out: &Path) -> Self {
        let names = fs::read_to_string(out.join("huddle.map")).unwrap();
        let names = names.lines().map(|l| {
            let mut w = l.split_whitespace();
            let at = usize::from_str_radix(&w.next().unwrap()[2..], 16).unwrap();
            (w.nth(1).unwrap().to_string(), at)
        });
        let mut payload = fs::read(out.join("huddle.payload")).unwrap();
        payload.resize(payload.len().next_multiple_of(4096), 0);
        // One file for the kernel, one for the nest and its writable alias.
        // SAFETY: plain system calls. The descriptors stay open.
        unsafe {
            let fd = memfd_create(c"kernel".as_ptr().cast(), 0);
            fs::write(format!("/proc/self/fd/{fd}"), &payload).unwrap();
            map(0x10000, payload.len(), READ | EXEC, fd);
            let fd = memfd_create(c"nest".as_ptr().cast(), 0);
            assert_eq!(ftruncate(fd, 0x4000), 0);
            map(0x110000, 0x4000, READ | EXEC, fd);
            map(0x120000, 0x4000, READ | WRITE, fd);
        }
        map(0x200000, 0x1f7000, READ | WRITE, -1);
        Self(names.collect())
    }
    fn call(&self, name: &str, a: u64, b: u64) -> u64 {
        let (f, answer): (usize, u64);
        f = self.0[name];
        // SAFETY: the receiver accepted this function for these arguments. It
        // keeps to the regions mapped above and restores preserved registers.
        unsafe { asm!("call {f}", f = in(reg) f, in("rdi") a, in("rsi") b, lateout("rax") answer, clobber_abi("sysv64")) };
        answer
    }
    fn cells<T>(&self, name: &str, len: usize) -> &mut [T] {
        // SAFETY: inside the mapping, and only used between calls.
        unsafe { std::slice::from_raw_parts_mut(self.0[name] as *mut T, len) }
    }
}

struct Draw(u64);
impl Draw {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16
    }
    fn below(&mut self, n: usize) -> usize {
        self.next() as usize % n
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

/// One rule, nearly always well formed.
fn rule(d: &mut Draw, out: &mut Vec<u8>) {
    let lanes = [0u8, 2, 3];
    let (x, y, z) = (lanes[d.below(3)], lanes[d.below(3)], lanes[d.below(3)]);
    let k = [d.byte(), 0, 1, 2, 0x80][d.below(5)];
    match d.below(16) {
        0 | 1 => out.extend([0x45, [0x89, 0x21, 0x09, 0x31][d.below(4)], 0xc0 | y << 3 | x]),
        2 | 3 => out.extend([0x41, 0x80, [0xe0, 0xc8, 0xf0][d.below(3)] | x, k]),
        4 => out.extend([0x41, 0xf6, 0xd8 | x]),
        5 | 6 => out.extend([0x41, 0x80, 0xf8 | x, k, 0x41, 0x0f, 0x92 + d.below(6) as u8, 0xc0 | z]),
        7 | 8 => out.extend([0x45, 0x39, 0xc0 | y << 3 | x, 0x41, 0x0f, 0x92 + d.below(6) as u8, 0xc0 | z]),
        9..=12 => out.extend([0x44, 0x01, 0xc0 | x << 3]),
        13 => {
            out.extend([0x41, 0xbb, 0, 0, 0, 0]);
            let mut cut = d.below(40);
            for _ in 0..1 + d.below(5) {
                out.extend([0x41, 0x80, 0xf8, cut as u8, 0x48, 0xb9]);
                out.extend(std::array::from_fn::<u8, 8, _>(|_| d.byte()));
                out.extend([0x4c, 0x0f, 0x43, 0xd9]);
                cut += d.below(60) + usize::from(d.below(20) != 0);
            }
            out.extend([0x44, 0x89, 0xc1, 0xc1, 0xe1, 2, 0x49, 0xd3, 0xeb, 0x41, 0x83, 0xe3, 15]);
        }
        14 => {
            let shift = d.below(8) as u8;
            let span = (4u32 << shift).to_le_bytes();
            let base = if d.below(6) == 0 { d.byte() } else { (d.below(256) & (256 - (4 << shift.min(6)))) as u8 };
            out.extend([0x44, 0x89, 0xc1, 0x81, 0xe9, base, 0, 0, 0, 0x81, 0xf9, span[0], span[1], 0, 0, 0x45, 0x19, 0xc0, 0x41, 0x81, 0xe0]);
            out.extend([d.byte(), d.byte(), d.byte(), d.byte(), 0xc1, 0xe9, shift, 0xc1, 0xe1, 3, 0x41, 0xd3, 0xe8, 0x44, 0x89, 0xd1, 0x83, 0xe1, 7]);
            out.extend([0x41, 0x0f, 0xa3, 0xc8, 0x41, 0x0f, 0x92 + d.below(2) as u8, 0xc0, 0x45, 0x0f, 0xb6, 0xc0]);
        }
        _ => {
            out.extend([0x44, 0x89, 0xd1, 0xc1, 0xe1, 2, 0x41, 0xba, d.byte(), d.byte(), d.byte(), d.byte(), 0x41, 0xd3, 0xea, 0x41, 0x83, 0xe2, 15]);
        }
    }
}

fn wrap(body: &[u8]) -> Vec<u8> {
    let far = body.len() as i32 + 15;
    let mut out = vec![0x49, 0x89, 0xf9, 0x44, 0x0f, 0xb6, 0xd2, 0x89, 0xf2, 0x31, 0xc0, 0x85, 0xd2, 0x0f, 0x84];
    out.extend(far.to_le_bytes());
    out.extend([0x45, 0x0f, 0xb6, 0x01]);
    out.extend(body);
    out.extend([0x49, 0xff, 0xc1, 0xff, 0xca, 0x0f, 0x85]);
    out.extend((-far).to_le_bytes());
    out.extend([0x49, 0xc1, 0xe2, 0x20, 0x4c, 0x09, 0xd0, 0xc3]);
    out
}

/// A policy as next states and events. The format is FT01.
fn policy(file: &[u8]) -> Vec<[(u8, bool); 256]> {
    let mut rest = &file[5..];
    (0..=file[4])
        .map(|_| {
            let (mut row, mut b) = ([(0, false); 256], 0usize);
            while b < 256 {
                let [last, next, event, tail @ ..] = rest else { panic!("short policy") };
                while b <= usize::from(*last) {
                    row[b] = (*next, *event == 1);
                    b += 1;
                }
                rest = tail;
            }
            row
        })
        .collect()
}

/// 0 agrees, 1 differs, 2 shares a byte, 3 cannot reach a state. Only whether
/// it is 0 is compared, because two orders of search may meet different faults.
fn agrees(p: &[[(u8, bool); 256]], t: &register::Typed<'_>) -> Option<Vec<u8>> {
    let mut byte: Vec<Option<u8>> = vec![None; p.len()];
    byte[0] = Some(0);
    let mut todo = vec![0usize];
    while let Some(q) = todo.pop() {
        for b in 0..=255u8 {
            let (next, event) = p[q][usize::from(b)];
            let (state, emit) = t.step(byte[q].unwrap(), b);
            if emit != event {
                return None;
            }
            match byte[usize::from(next)] {
                Some(s) if s != state => return None,
                Some(_) => {}
                None => {
                    if byte.contains(&Some(state)) {
                        return None;
                    }
                    byte[usize::from(next)] = Some(state);
                    todo.push(usize::from(next));
                }
            }
        }
    }
    byte.into_iter().collect()
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let number = |n: usize, or: u64| a.get(n).map_or(or, |s| s.parse().unwrap());
    let (count, mut d) = (number(2, 200_000), Draw(number(3, 58) | 1));
    let k = Kernel::load(Path::new(&a[0]));
    let mut folders: Vec<_> = fs::read_dir(&a[1]).unwrap().map(|e| e.unwrap().path()).collect();
    folders.sort();
    let real: Vec<Vec<u8>> = folders.iter().map(|f| fs::read(f.join("image.er01")).unwrap()).collect();
    let names: Vec<String> = folders.iter().map(|f| f.file_name().unwrap().to_str().unwrap().to_string()).filter(|n| !n.contains('.')).collect();
    let policies: Vec<_> = names.iter().map(|n| policy(&fs::read(Path::new(&a[1]).join(n).join("policy.ft01")).unwrap())).collect();

    let judge = |image: &[u8]| {
        let draft = k.cells::<u8>("draft", 512);
        draft.fill(0);
        draft[..image.len()].copy_from_slice(image);
        k.cells::<u32>("draft_size", 1)[0] = image.len() as u32;
        k.call("receive_draft", 0, 0)
    };
    let (mut yes, mut no, mut compared, mut same) = (0u64, 0u64, 0u64, 0u64);
    let mut reasons = [0u64; 12];
    let mut check = |image: &[u8], d: &mut Draw, all: bool| {
        let theirs = register::check(Abi::SystemV, image);
        let ours = judge(image);
        assert_eq!(theirs.is_ok(), ours == 0, "{image:02x?}: Emperor says {theirs:?}, Huddle says {ours}");
        reasons[ours as usize] += 1;
        let Ok(t) = theirs else {
            no += 1;
            return;
        };
        yes += 1;
        // The same types at the end.
        let lanes = t.facts().last().unwrap().lanes.map(|l| match l {
            Type::Byte => 1u8,
            Type::Bit => 2,
            _ => 0,
        });
        assert_eq!(k.cells::<u8>("lanes", 3), lanes, "{image:02x?}");
        // Install it, then compare it with one policy, or with every one.
        assert_eq!(k.call("install", 50, 0), 0);
        let n = d.below(policies.len());
        for i in if all { 0..policies.len() } else { n..n + 1 } {
            let want = agrees(&policies[i], &t);
            let got = k.call("agree", 50, i as u64);
            assert_eq!(want.is_some(), got == 0, "{image:02x?} against {}", names[i]);
            compared += 1;
            if let Some(bytes) = want {
                same += 1;
                assert_eq!(k.cells::<u8>("encode", 1024)[800..][..bytes.len()], bytes);
                for (q, &b) in bytes.iter().enumerate() {
                    assert_eq!(usize::from(k.cells::<u8>("decode", 16384)[50 * 256 + usize::from(b)]), q);
                }
            }
        }
    };
    for image in &real {
        check(image, &mut d, true);
        // Every way to change one byte.
        for at in 0..image.len() {
            let mut m = image.clone();
            for v in 0..=255 {
                m[at] = v;
                check(&m, &mut d, false);
            }
        }
        for cut in 0..image.len() {
            check(&image[..cut], &mut d, false);
        }
    }
    for _ in 0..count {
        let mut body = vec![];
        for _ in 0..1 + d.below(12) {
            rule(&mut d, &mut body);
        }
        while body.len() > 192 || body.len() < 6 && d.below(4) != 0 {
            body.clear();
            rule(&mut d, &mut body);
        }
        // Often exactly one emit, in the hope of acceptance.
        if d.below(2) == 0 {
            let at = body.len();
            body.extend([0x41, 0x80, 0xf8 | [0, 2][d.below(2)], d.byte(), 0x41, 0x0f, 0x94, 0xc0, 0x44, 0x01, 0xc0]);
            if body.len() > 192 { body.truncate(at) }
        }
        // A last rule that is cut off, and might run on into the loop.
        if d.below(10) == 0 {
            body.truncate(body.len() - 1 - d.below(3));
        }
        let mut image = wrap(&body);
        if d.below(8) == 0 {
            let at = d.below(image.len());
            image[at] ^= 1 << d.below(8);
        }
        check(&image, &mut d, false);
    }
    println!("{} images. Both accept {yes}, both refuse {no}, no disagreement", yes + no);
    println!("Huddle's reasons, 1 to 11: {:?}", &reasons[1..]);
    println!("{compared} comparisons with a policy, {same} agree, the same verdict each time");
}
