#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
cargo build --locked --release -p malt-host
cc -std=c11 -Wall -Wextra -Werror -Ibindings/include bindings/tests/native.c \
  -Ltarget/release -lmalt_host -Wl,-rpath,"$PWD/target/release" -o target/native-test
target/native-test
cargo build --locked --release --target wasm32-unknown-unknown -p malt-host
node bindings/tests/abi.mjs
