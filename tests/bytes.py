"""The byte edition is the kernel. Rebuild the text from it, without the pen,
let the receiver judge that, and compare its decoding with Capstone's."""
from pathlib import Path
import subprocess
import tempfile

import capstone

ROOT = Path(__file__).resolve().parents[1]
lines = (ROOT / "out/kernel.hex").read_text().splitlines()
text = b"".join(bytes.fromhex(l.split("|")[0]) for l in lines if l[:1] != "#")
payload = (ROOT / "out/huddle.payload").read_bytes()
if payload[:len(text)] != text:
    raise SystemExit("the byte edition is not the kernel")
with tempfile.NamedTemporaryFile() as f:
    f.write(text + payload[len(text):])
    f.flush()
    said = subprocess.run([ROOT / "receiver/target/release/receive", ROOT / "out/huddle.policy", "0x10000", f.name, "--facts"], capture_output=True, text=True, check=True).stdout
starts = {int(l.split()[0], 16) for l in said.splitlines()[1:]}
theirs = {i.address for i in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(text, 0x10000)}
if not starts <= theirs:
    raise SystemExit(f"Capstone sees no instruction at {sorted(map(hex, starts - theirs))[:5]}")
print(f"{len(text)} bytes from kernel.hex are the kernel, and are accepted. Capstone starts instructions at the same places")
