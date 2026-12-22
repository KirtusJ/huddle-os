//! What the receiver demands. Text, one fact per line, `#` for comments.
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Plain,
    NoReturn,
    Interrupt,
    Fault,
    /// The exact bytes are part of the policy. Calls an accepted program.
    Gate,
}

#[derive(Clone, Debug)]
pub struct Region {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub write: bool,
    pub open: Open,
}

/// Who may use a region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Open {
    Anyone,
    /// Anyone may read. Only functions that name it may write.
    Sealed,
    /// Only functions that name it may read or write.
    Named,
}

/// Every element of `width` bytes holds a value of at most `max`, always.
#[derive(Clone, Debug)]
pub struct Guard {
    pub name: String,
    pub start: u64,
    pub width: u64,
    pub count: u64,
    pub max: u64,
}

pub type Range = (u8, u64, u64);

#[derive(Clone, Debug)]
pub struct Function {
    pub name: String,
    pub entry: u64,
    pub end: u64,
    pub kind: Kind,
    pub args: Vec<Range>,
    pub outs: Vec<Range>,
    pub may: Vec<String>,
    pub ports: Vec<(u64, u64)>,
    pub literal: Option<Vec<u8>>,
}

#[derive(Default)]
pub struct Policy {
    pub regions: Vec<Region>,
    pub guards: Vec<Guard>,
    pub functions: BTreeMap<u64, Function>,
    pub text: (u64, u64),
    /// First address and size. No region may contain it.
    pub stack_at: u64,
    pub stack: u64,
}

fn number(s: &str) -> Result<u64, String> {
    s.strip_prefix("0x").map_or_else(|| s.parse(), |h| u64::from_str_radix(h, 16)).map_err(|_| format!("number {s}"))
}

fn ranges(s: &str) -> Result<Vec<Range>, String> {
    s.split(',')
        .filter(|r| *r != "-")
        .map(|r| {
            let p: Vec<&str> = r.split(':').collect();
            let [reg, lo, hi] = p[..] else { return Err(format!("range {r}")) };
            let (reg, lo, hi) = (number(reg)? as u8, number(lo)?, number(hi)?);
            if reg > 15 || lo > hi {
                return Err(format!("range {r}"));
            }
            Ok((reg, lo, hi))
        })
        .collect()
}

pub fn read(text: &str) -> Result<Policy, String> {
    let mut p = Policy::default();
    for (n, line) in text.lines().enumerate() {
        let w: Vec<&str> = line.split('#').next().unwrap_or("").split_whitespace().collect();
        let bad = |e: String| format!("policy line {}: {e}", n + 1);
        match w[..] {
            [] => {}
            ["text", at, len] => p.text = (number(at).map_err(bad)?, number(at).map_err(bad)? + number(len).map_err(bad)?),
            ["stack", at, n] => (p.stack_at, p.stack) = (number(at).map_err(bad)?, number(n).map_err(bad)?),
            ["region", name, at, len, access, use_] => {
                let start = number(at).map_err(bad)?;
                p.regions.push(Region {
                    name: name.into(),
                    start,
                    end: start + number(len).map_err(bad)?,
                    write: match access {
                        "write" => true,
                        "read" => false,
                        _ => return Err(bad(format!("access {access}"))),
                    },
                    open: match use_ {
                        "anyone" => Open::Anyone,
                        "sealed" => Open::Sealed,
                        "named" => Open::Named,
                        _ => return Err(bad(format!("use {use_}"))),
                    },
                });
            }
            ["guard", name, at, width, count, max] => p.guards.push(Guard {
                name: name.into(),
                start: number(at).map_err(bad)?,
                width: number(width).map_err(bad)?,
                count: number(count).map_err(bad)?,
                max: number(max).map_err(bad)?,
            }),
            ["fn", name, at, len, kind, args, outs, may, ref rest @ ..] => {
                let entry = number(at).map_err(bad)?;
                let mut f = Function {
                    name: name.into(),
                    entry,
                    end: entry + number(len).map_err(bad)?,
                    kind: match kind {
                        "plain" => Kind::Plain,
                        "noreturn" => Kind::NoReturn,
                        "interrupt" => Kind::Interrupt,
                        "fault" => Kind::Fault,
                        "gate" => Kind::Gate,
                        _ => return Err(bad(format!("kind {kind}"))),
                    },
                    args: ranges(args).map_err(bad)?,
                    outs: ranges(outs).map_err(bad)?,
                    may: vec![],
                    ports: vec![],
                    literal: None,
                };
                for m in may.split(',').filter(|m| *m != "-") {
                    if let Some(r) = m.strip_prefix("port:") {
                        let (a, b) = r.split_once(':').ok_or_else(|| bad(format!("port {r}")))?;
                        f.ports.push((number(a).map_err(bad)?, number(b).map_err(bad)?));
                    } else {
                        f.may.push(m.into());
                    }
                }
                if let [hex] = rest {
                    let digits: Option<Vec<u8>> = (0..hex.len() / 2).map(|i| u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()).collect();
                    f.literal = Some(digits.ok_or_else(|| bad("literal".into()))?);
                }
                if p.functions.insert(entry, f).is_some() {
                    return Err(bad("two functions at one address".into()));
                }
            }
            _ => return Err(bad(format!("cannot read {line:?}"))),
        }
    }
    // Regions and guards must not overlap, or a fact about one would leak.
    let mut spans: Vec<(u64, u64, &str)> = p.regions.iter().map(|r| (r.start, r.end, r.name.as_str())).collect();
    spans.push((p.stack_at, p.stack_at + p.stack, "stack"));
    spans.sort();
    for w in spans.windows(2) {
        if w[0].1 > w[1].0 {
            return Err(format!("regions {} and {} overlap", w[0].2, w[1].2));
        }
    }
    let mut spans: Vec<(u64, u64, &str)> = p.guards.iter().map(|g| (g.start, g.start + g.width * g.count, g.name.as_str())).collect();
    spans.sort();
    for w in spans.windows(2) {
        if w[0].1 > w[1].0 {
            return Err(format!("guards {} and {} overlap", w[0].2, w[1].2));
        }
    }
    Ok(p)
}
