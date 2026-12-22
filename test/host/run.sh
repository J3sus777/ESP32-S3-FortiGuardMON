#!/bin/sh
# Host-тести — g++ і gcc на ПК, без ESP-IDF: чисті функції (util.cpp) і сповіщення про вразливості (psirt.cpp).
# Linux / macOS / WSL: sh test/host/run.sh
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/../.." && pwd)"
OUT="$DIR/build"
mkdir -p "$OUT"
CXX="${CXX:-g++}"
CC="${CC:-gcc}"
CJSON="$DIR/third_party/cjson"
SAN="-O1 -g -fsanitize=address,undefined"
CXXFLAGS="-std=c++17 -Wall -Wextra -Werror $SAN"
# Обидва тести збираються одночасно
"$CXX" $CXXFLAGS -I"$DIR/stub" -I"$ROOT/main" \
    "$ROOT/main/util.cpp" "$DIR/test_util.cpp" -o "$OUT/test_util" &
UTIL_PID=$!
"$CC" $SAN -c "$CJSON/cJSON.c" -o "$OUT/cJSON.o"
# snprintf у psirt.cpp обрізає навмисно (розміри з запасом) — нові g++ попереджають про це на -O1
"$CXX" $CXXFLAGS -Wno-format-truncation -I"$DIR/stub" -I"$ROOT/main" -I"$CJSON" \
    "$ROOT/main/util.cpp" "$ROOT/main/products.cpp" "$DIR/test_psirt.cpp" "$OUT/cJSON.o" -o "$OUT/test_psirt"
wait "$UTIL_PID"
# Обидва тести — завжди, навіть якщо перший не пройшов
RC=0
"$OUT/test_util" || RC=1
"$OUT/test_psirt" || RC=1
exit $RC
