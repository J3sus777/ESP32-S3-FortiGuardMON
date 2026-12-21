#!/bin/sh
# Host-тести чистих функцій (util.cpp) — g++ на ПК, без ESP-IDF.
# Linux / macOS / WSL: sh test/host/run.sh
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/../.." && pwd)"
OUT="$DIR/build"
mkdir -p "$OUT"
CXX="${CXX:-g++}"
"$CXX" -std=c++17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined \
    -I"$DIR/stub" -I"$ROOT/main" \
    "$ROOT/main/util.cpp" "$DIR/test_util.cpp" -o "$OUT/test_util"
"$OUT/test_util"
