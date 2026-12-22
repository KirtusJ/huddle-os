"""Seven wrong receivers. Each should fail the unit tests or be caught by the
comparison with the processor. If neither notices, the tests are too weak.

planted.py [CHANGES]
"""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BUGS = {
    "a branch drops one value too many": ("Cond::Below => ((0, bhi.checked_sub(1))", "Cond::Below => ((0, bhi.checked_sub(2))"),
    "subtraction cannot wrap": ("""                } else {
                    (0, m)
                }
            }
            _ if a.0""", """                } else {
                    (0, a.1)
                }
            }
            _ if a.0"""),
    "a left shift cannot overflow": ("""                } else {
                    (0, mask(wide))
                };
                self.put(&mut t, dst, v)?;
                // A zero""", """                } else {
                    (0, a.1)
                };
                self.put(&mut t, dst, v)?;
                // A zero"""),
    "calls keep every register": ("t.r[r as usize] = Val::Unset;\n                }\n                for &(r, lo, hi) in &g.outs", "let _ = r;\n                }\n                for &(r, lo, hi) in &g.outs"),
    "a comparison outlives its register": ("        if stale {\n            s.flags = Flags::Plain;", "        if false && stale {\n            s.flags = Flags::Plain;"),
    "byte stores ignore the maximum": ("if v.1 > g.max {", "if v.1 > g.max && bytes > 1 {"),
    "OR is no larger than its parts": ("Alu::Or => (a.0.max(b.0), ones(a.1 | b.1))", "Alu::Or => (a.0.max(b.0), a.1.max(b.1))"),
}

source, missed = (ROOT / "receiver/src/lib.rs").read_text(), 0
for name, (right, wrong) in BUGS.items():
    if source.count(right) != 1:
        raise SystemExit(f"cannot plant {name!r}")
    with tempfile.TemporaryDirectory() as d:
        copy = Path(d, "huddle")
        shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns("target", ".git"))
        (copy / "receiver/src/lib.rs").write_text(source.replace(right, wrong))
        cargo = lambda *a: subprocess.run(["cargo", *a, "--release", "--offline"], cwd=copy / "receiver", capture_output=True, text=True)
        built = cargo("build")
        if built.returncode:
            raise SystemExit(built.stderr)
        units = cargo("test").returncode != 0
        r = subprocess.run([sys.executable, "tests/soundness.py", "3", (sys.argv + ["1500"])[1], "5"], cwd=copy, capture_output=True, text=True)
        processor = r.returncode != 0
    missed += not (units or processor)
    print(f"{name:36} unit tests {'notice' if units else 'miss it'}, the processor {'disagrees' if processor else 'has nothing to say'}", flush=True)
if missed:
    raise SystemExit(f"{missed} bugs went unnoticed")
