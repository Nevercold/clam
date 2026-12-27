#!/bin/sh
# Runs all tests and fails when less than 90 % of the lines of an area were
# executed. Needs jq and the component llvm-tools of rustup.
set -eu
cd "$(dirname "$0")/.."
minimum=90

target=$PWD/target/coverage
tools=$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin
export CARGO_TARGET_DIR="$target"
export RUSTC_WORKSPACE_WRAPPER="$PWD/tools/coverage-rustc.sh"
export LLVM_PROFILE_FILE="$target/profiles/%p-%m.profraw"

cargo test --workspace --locked --no-run --message-format=json-render-diagnostics > "$target.json"
rm -rf "$target/profiles"
cargo test --workspace --locked

"$tools/llvm-profdata" merge -sparse "$target"/profiles/*.profraw -o "$target/all.profdata"
jq -r 'select(.executable != null) | "--object=" + .executable' "$target.json" | sort -u |
    xargs "$tools/llvm-cov" export --summary-only --instr-profile="$target/all.profdata" \
        --ignore-filename-regex='(/tests/|/examples/|/\.cargo/|/\.toolchain/|/rustc/)' > "$target/summary.json"

jq -r --arg root "$PWD/" --argjson minimum "$minimum" '
    def percent: 10000 * .covered / .count | floor / 100;
    [.data[0].files[]
        | {area: (.filename | ltrimstr($root) | split("/src/")[0])} + .summary.lines]
    | group_by(.area)
    | map({area: .[0].area, count: (map(.count) | add), covered: (map(.covered) | add)})
    | (.[] | "\(percent) %\t\(.area)"),
      "\({count: (map(.count) | add), covered: (map(.covered) | add)} | percent) %\ttotal",
      (map(select(percent < $minimum) | .area)
        | if . == [] then empty else "less than \($minimum) %: \(join(", "))\n" | halt_error(1) end)
' "$target/summary.json"
