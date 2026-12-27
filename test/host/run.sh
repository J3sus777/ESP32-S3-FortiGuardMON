#!/bin/sh
# Host-тести — g++ і gcc на ПК, без ESP-IDF: чисті функції (util.cpp), вразливості (psirt.cpp), релізи (fortios.cpp)
# і бот (telegram.cpp).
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
# Тести збираються одночасно
"$CXX" $CXXFLAGS -I"$DIR/stub" -I"$ROOT/main" \
    "$ROOT/main/util.cpp" "$DIR/test_util.cpp" -o "$OUT/test_util" &
UTIL_PID=$!
"$CXX" $CXXFLAGS -Wno-format-truncation -I"$DIR/stub" -I"$ROOT/main" \
    "$ROOT/main/util.cpp" "$ROOT/main/products.cpp" "$DIR/test_fortios.cpp" -o "$OUT/test_fortios" &
FOS_PID=$!
"$CC" $SAN -c "$CJSON/cJSON.c" -o "$OUT/cJSON.o"
"$CXX" $CXXFLAGS -Wno-format-truncation -I"$DIR/stub" -I"$ROOT/main" -I"$CJSON" \
    "$ROOT/main/util.cpp" "$ROOT/main/products.cpp" "$DIR/test_telegram.cpp" "$OUT/cJSON.o" -o "$OUT/test_telegram" &
TG_PID=$!
# snprintf у psirt.cpp обрізає навмисно (розміри з запасом) — нові g++ попереджають про це на -O1
"$CXX" $CXXFLAGS -Wno-format-truncation -I"$DIR/stub" -I"$ROOT/main" -I"$CJSON" \
    "$ROOT/main/util.cpp" "$ROOT/main/products.cpp" "$ROOT/main/kev.cpp" "$DIR/test_psirt.cpp" "$OUT/cJSON.o" -o "$OUT/test_psirt"
wait "$UTIL_PID"
wait "$FOS_PID"
wait "$TG_PID"
# Усі тести — завжди, навіть якщо якийсь не пройшов
RC=0
"$OUT/test_util" || RC=1
"$OUT/test_psirt" || RC=1
"$OUT/test_fortios" || RC=1
"$OUT/test_telegram" || RC=1
exit $RC
