# Huddle

A small x86-64 operating system that runs [Emperor](https://github.com/KirtusJ/Emperor) programs. Named for how emperor penguins get through the winter: they stand close, and they take turns.

![Four jobs at work](pictures/huddle.webp)

[Demo film](pictures/huddle.mp4) · [Boot disk](out/huddle.img) · [Kernel rules](EK01.md) · [License](LICENSE)

```sh
qemu-system-x86_64 -snapshot -nic none -drive format=raw,file=out/huddle.img
```

Type `help`. To hear `sing`, add `-audiodev pa,id=a -machine pcspk-audiodev=a` on Linux, or `dsound` in place of `pa` on Windows. Everything else is on the disk: `about`, `cat winter.txt`, `cat laying.txt`.

**Use QEMU with SeaBIOS.** Remove `-snapshot` on a disposable copy to persist the egg. I have not tried it on a real machine. It writes to one sector of a disk, and only after it finds its own mark in two places.

## The idea

An ER01 program is a loop over bytes. It cannot leave its input, cannot write memory and always ends, and a receiver can see that from the machine code. An operating system for such programs can leave things out:

* **No private address spaces.** Every program runs in ring 0, in one read-only page range.
* **No pre-emption.** A program ends when its 64 bytes do.
* **Almost no context.** A job carries a place in a file, a count and **one byte of state** between turns.
* **New code for a running job.** `moult` turns the old program's byte into a state of the policy, and that state into the new program's byte. The count goes on.

The kernel has its own ER01 receiver. At every start it checks each program's bytes, then runs it in every state on every byte against its policy. A program that comes from the disk later gets the same treatment, so a changed disk can stop a program from hatching but cannot make the kernel run it unchecked.

## Things to try

| | |
|---|---|
| `paint tick.c comments` | A file in the colours of a program's states, with its events on gold |
| `send catalog.json json.old 60`, then `moult 1 json` | A job that gets new code while it works |
| `rules utf8` | Read a program's machine code as rules. The four special lead bytes of UTF-8 are easy to spot |
| `lay csv` | Write a program in hexadecimal, with the type checker behind every key |
| `snow rule30` | Every dot is one event of a four-state program |
| `keep the wind reads it all` | A line that is still there at the next start |
| `brood csv.a` | Put your own program on the disk. It has to pass the checks again at each start |

The keyboard, the word splitter of the shell and the snow are Emperor programs too.

![Rule 30, drawn by a loop with a body of 53 bytes](pictures/snow.png)

## Rebuild from source

Start in the repository root with stable Rust, Cargo and Python 3 installed. The receiver builds offline.

```sh
sha256sum -c --quiet SHA256SUMS
(cd receiver && cargo build --offline --release && cargo test --offline --release)
python3 build.py
sha256sum out/huddle.img
```

The included disk and a fresh build matched SHA-256 `93b9f7de9caae674d2977e8863f25e8d405a99f20a0157fc97ac9383f760a79b`. A publication check passed nine Rust tests, 202 boot annotations and the Capstone instruction-boundary check. QEMU 10.0.13 booted and responded to `help`. The longer experiments below are the original project results.

## What it is made of

| Part | Size | How it was written | What checks it |
|---|---:|---|---|
| [Start code](boot/boot.hex) | 8 sectors | By hand, in hexadecimal | NASM agrees with all 202 notes. **Nothing proves it** |
| [Kernel](kernel) | 22,227 bytes | In drafts where nearly every line is one instruction | [EK01](EK01.md), a receiver that reads only the bytes |
| [27 programs](programs) | 3,881 bytes | 4 are Emperor's, 22 come from the generator I made for it, and I wrote the keyboard by hand | Emperor, Splendida, and Huddle at every start |
| Tables, letters, birds, files | 68 KiB | Drawn and written for this | |

After a build, `out/kernel.hex` holds the kernel as bytes with the draft beside them. The bytes alone rebuild it. The [pen](pen/pen.py) that turns drafts into bytes is an assembler, and nothing trusts it.

EK01 is my own, not part of Emperor. It is Emperor's arrangement applied to a kernel: the author submits bytes, and a separate program accepts or refuses them against a policy. The accepted kernel has 153 functions and 4,874 instructions. In the model of the receiver, each of them stays inside its regions, keeps its limits and uses at most 352 bytes of stack.

**Verve did this first and further.** [Yang and Hawblitzel](https://cacm.acm.org/research/safe-to-the-last-instruction) verified a whole system down to its assembly in 2010, with functional proofs for the lowest layer. Running checked programs in ring 0 without separate address spaces comes from [Singularity](https://www.microsoft.com/en-us/research/project/singularity). Huddle's receiver proves much less than Verve's. It is about 1,500 lines of Rust.

## What was tested

| Check | Result |
|---|---|
| The receiver, one broken function for each obligation | All refused for the right reason |
| Seven bugs planted in the receiver | The unit tests notice all seven, the next check four |
| Every kernel function from random arguments and memory in Unicorn, each register and address compared with the receiver's report | 2.7 million instructions, no difference |
| The same for kernels with changed bytes | 1,500 changed, 1,282 refused. The 218 accepted ones broke no promise |
| Huddle's ER01 receiver against Emperor's | 3.0 million images, no disagreement |
| A session in QEMU against references in Python | Counts, screen, page tables, four automata dot for dot, job counts through twelve moults, damaged disks |

An earlier and longer run of the third check found a **real hole**. A changed kernel could skip the question "was this program accepted?" and EK01 did not object, because nothing in the policy asked for it. The question is now part of the one function whose exact bytes the policy fixes. A run of 5,986 changed kernels after that found nothing.

```sh
pip install unicorn capstone
sh tests/run.sh /path/to/Emperor     # three minutes. I used Rust 1.97, Python 3.13, NASM and QEMU 8.2.2
python3 tests/planted.py             # several more
```

## What this does not show

* **I wrote the kernel, the policy and the receiver.** The tests above use other people's tools where they can, but nobody else has reviewed any of it.
* EK01 says that the kernel stays inside its lines. It does not say that the kernel is right, or that it always answers.
* The instruction model is hand-written Rust, not a proof. A shared mistake between it and Unicorn would go unseen.
* The start code, the firmware and the processor are trusted. The start code stays in memory, executable, after its work.
* Agreement of a program with its policy is complete, because every state meets every byte. Whether a policy says what you want is up to you. `comments` counts `//` inside a string too.
* One screen mode, one keyboard layout, an old BIOS and an IDE disk. From other disks it starts, and has no egg.

## Credits

Emperor, Splendida, ER01, FT01 and SF01 are by Kirtus Justus. Emperor's programs are included under its [licence](LICENSE). Kernel, receiver, letters, birds, verses and the generator that found 22 of the programs are by Claude, December 2026. The picture follows [Zitterbart and others](https://doi.org/10.1371/journal.pone.0020260), the song [Aubin and others](https://doi.org/10.1098/rspb.2000.1112).
