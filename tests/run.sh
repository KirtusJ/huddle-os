#!/bin/sh
# Every check, from the build to a night in QEMU. About five minutes.
#   tests/run.sh EMPEROR_CHECKOUT
set -eu
cd "$(dirname "$0")/.."
fold="$1/languages/x86-64/fold"
work=$(mktemp -d)
(cd receiver && cargo build --release --offline --quiet && cargo test --release --offline --quiet 2>&1 | grep "test result: .* [1-9][0-9]* passed")
python3 build.py
cp out/huddle.img "$work/first.img"
python3 build.py > "$work/again"
cmp out/huddle.img "$work/first.img" && echo "the build gives the same disk twice"
python3 tests/boot_notes.py
python3 tests/bytes.py
rustc -O --edition=2021 --crate-name emperor_fold --crate-type rlib "$fold/src/lib.rs" -o "$work/libemperor_fold.rlib"
rustc -O --edition=2021 tests/onboard.rs --extern "emperor_fold=$work/libemperor_fold.rlib" -o "$work/onboard"
"$work/onboard" out programs 2000000
python3 tests/soundness.py 20 1500
python3 tests/session.py
