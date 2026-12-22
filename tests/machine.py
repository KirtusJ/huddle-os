"""A machine to try Huddle on: QEMU, with a keyboard and a way to look."""
import atexit
from pathlib import Path
import socket
import subprocess
import tempfile
import time

KEYS = {" ": "spc", "\n": "ret", ".": "dot", "-": "minus", "/": "slash", "'": "apostrophe", ",": "comma", "\t": "tab", "\b": "backspace", "\x1b": "esc", ";": "semicolon", "=": "equal", "\\": "backslash", "[": "bracket_left", "]": "bracket_right", "`": "grave_accent"}
SHIFTED = dict(zip('!@#$%^&*()_+:"?<>|{}~', "1 2 3 4 5 6 7 8 9 0 minus equal semicolon apostrophe slash comma dot backslash bracket_left bracket_right grave_accent".split()))


class Machine:
    def __init__(self, image, *more, snapshot=True):
        self.dir = Path(tempfile.mkdtemp())
        self.serial = self.dir / "serial"
        args = ["qemu-system-x86_64", "-m", "64", "-display", "none", "-vga", "std", "-no-reboot", "-serial", f"file:{self.serial}",
                "-monitor", f"unix:{self.dir}/monitor,server,nowait", *([] if image is None else ["-drive", f"format=raw,file={image},if=ide" + (",snapshot=on" if snapshot else "")]), *more]
        self.p = subprocess.Popen(args, stderr=subprocess.PIPE)
        atexit.register(self.p.kill)
        for _ in range(100):
            if (self.dir / "monitor").exists():
                break
            time.sleep(.05)
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(str(self.dir / "monitor"))
        self.s.settimeout(10)
        self.reply()

    def reply(self):
        got = b""
        while not got.endswith(b"(qemu) "):
            got += self.s.recv(65536)
        return got.decode(errors="replace")

    def tell(self, line):
        self.s.sendall(line.encode() + b"\n")
        return self.reply()

    def text(self):
        return self.serial.read_bytes().decode("latin-1") if self.serial.exists() else ""

    def key(self, name):
        self.tell(f"sendkey {name} 20")
        time.sleep(.045)

    def type(self, text):
        for c in text:
            self.key(KEYS.get(c) or (f"shift-{SHIFTED[c]}" if c in SHIFTED else f"shift-{c.lower()}" if c.isupper() else c))

    def wait(self, what, since=0, limit=30):
        end = time.time() + limit
        while time.time() < end:
            if what in self.text()[since:]:
                return True
            if self.p.poll() is not None:
                break
            time.sleep(.05)
        raise AssertionError(f"never saw {what!r} in {self.text()[since:][-600:]!r}")

    def ask(self, line, until="\x7f ", limit=30):
        """Type a command and give back what the machine printed."""
        at = len(self.text())
        self.type(line + "\n")
        self.wait(line + "\n", at, limit)
        self.wait(until, at + len(line) + 1, limit)
        return self.text()[at + len(line) + 1:].rsplit(until, 1)[0]

    def look(self, path):
        self.tell(f"screendump {path}")
        time.sleep(.2)

    def stop(self):
        try:
            self.s.sendall(b"quit\n")
        except OSError:
            pass
        self.p.wait(10)
