#!/bin/sh
# Build minimal BearSSL RSA subset for HyperStuff kernel module.
# Only br_rsa_i62_public + dependencies (pure C, no FPU/SSE).

set -e

BEARSSL_SRC="${BEARSSL_SRC:-/home/krzysztofm/Documents/github/HyperStuff/kstuff-lite/ps5-kstuff/BearSSL}"
OUTDIR="$(dirname "$0")/bearssl_obj"
SCRIPT_DIR="$(dirname "$0")"

CC="${CC:-gcc}"
CFLAGS="-O2 -ffreestanding -fno-pic -fno-plt \
  -fno-stack-protector -fno-stack-clash-protection \
  -fomit-frame-pointer -fno-asynchronous-unwind-tables \
  -fcf-protection=none -mno-red-zone -mgeneral-regs-only \
  -ffunction-sections -fdata-sections -fvisibility=hidden \
  -Wall -Wno-unused-parameter -Wno-sign-compare \
  -include ${SCRIPT_DIR}/bearssl_overrides.h \
  -I${BEARSSL_SRC}/src -I${BEARSSL_SRC}/inc"

mkdir -p "$OUTDIR"

SRCS="
  src/int/i31_add.c
  src/int/i31_bitlen.c
  src/int/i31_decode.c
  src/int/i31_decmod.c
  src/int/i31_encode.c
  src/int/i31_fmont.c
  src/int/i31_modpow.c
  src/int/i31_modpow2.c
  src/int/i31_montmul.c
  src/int/i31_muladd.c
  src/int/i31_ninv31.c
  src/int/i31_sub.c
  src/int/i31_tmont.c
  src/int/i32_div32.c
  src/int/i62_modpow2.c
  src/codec/ccopy.c
  src/rsa/rsa_i62_pub.c
"

for src in $SRCS; do
    obj="$OUTDIR/$(basename "$src" .c).o"
    echo "[bearssl] $src"
    $CC $CFLAGS -c "$BEARSSL_SRC/$src" -o "$obj"
done

ar crs "$OUTDIR/libbearssl_minimal.a" "$OUTDIR"/*.o
echo "[bearssl] libbearssl_minimal.a ready ($(ls "$OUTDIR"/*.o | wc -l) objects)"
