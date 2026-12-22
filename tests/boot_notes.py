"""Does every note in boot.hex mean its bytes? nasm is a witness here, and
takes no part in building the disk."""
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "boot"))
from set import set_type  # noqa: E402

VALUES = {"sectors": 777, "text_pages": 11, "read_pages": 22, "idt": 0x23456, "entry": 0x10000}


def main():
    listing = []
    image = set_type(VALUES, listing)
    if len(image) != 4096 or image[510:512] != b"\x55\xaa":
        raise ValueError("size or signature")
    for at, bits, code, note, labels in listing:
        for k, v in VALUES.items():
            note = note.replace("{" + k + "}", str(v))
        if len(code) == 2 and note[0] == "j":
            note = note.replace(" ", " short ", 1).replace("short short", "short")  # nasm guesses otherwise
        source = f"bits {bits}\norg {at:#x}\n" + "".join(f"{k} equ {v:#x}\n" for k, v in labels.items()) + note + "\n"
        with TemporaryDirectory() as d:
            Path(d, "a").write_text(source)
            p = run(["nasm", "-f", "bin", "-o", Path(d, "b"), Path(d, "a")], capture_output=True, text=True)
            if p.returncode:
                raise ValueError(f"{note}: {p.stderr}")
            want = Path(d, "b").read_bytes()
        if want != code:
            raise ValueError(f"{at:#x} {note}: {code.hex(' ')}, nasm says {want.hex(' ')}")
    print(len(listing), "notes agree with their bytes")


if __name__ == "__main__":
    main()
