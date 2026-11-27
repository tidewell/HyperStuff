#!/bin/sh
# Build minimal ISA-L crypto subset for HyperStuff kernel module.
# AES-XTS-128 (enc/dec), AES-CBC-128 (dec), AES key expansion, SHA-256.
# Requires NASM for assembly files.

set -e

ISAL_SRC="${ISAL_SRC:-/home/krzysztofm/Documents/github/HyperStuff/kstuff-lite/ps5-kstuff/isa-l_crypto}"
KSTUFF_SRC="${KSTUFF_SRC:-/home/krzysztofm/Documents/github/HyperStuff/kstuff-lite/ps5-kstuff}"
SCRIPT_DIR="$(dirname "$0")"
OUTDIR="$SCRIPT_DIR/isal_obj"

CC="${CC:-gcc}"
AS="${AS:-nasm}"
AR="${AR:-ar}"

CFLAGS="-O3 -fPIC -ffunction-sections -fdata-sections \
  -fno-stack-protector -U_FORTIFY_SOURCE \
  -DNO_COMPAT_ISAL_CRYPTO_API_2_24 -DSAFE_PARAM \
  -I${ISAL_SRC}/include"

ASFLAGS="-f elf64 -D SAFE_DATA \
  -I${ISAL_SRC}/ \
  -I${ISAL_SRC}/include/ \
  -I${ISAL_SRC}/aes/ \
  -I${ISAL_SRC}/sha256_mb/ \
  -I${ISAL_SRC}/intel-ipsec-mb/lib/"

mkdir -p "$OUTDIR"
rm -f "$OUTDIR"/*.o "$OUTDIR"/libisal_minimal.a

echo "[isal] wrapper C"
$CC $CFLAGS -c "$SCRIPT_DIR/isal_wrapper.c" -o "$OUTDIR/isal_wrapper.o"

echo "[isal] keyexp_128.asm"
$AS $ASFLAGS "$ISAL_SRC/aes/keyexp_128.asm" -o "$OUTDIR/keyexp_128.o"

echo "[isal] cbc_dec_128_x8_avx.asm"
$AS $ASFLAGS "$ISAL_SRC/aes/cbc_dec_128_x8_avx.asm" -o "$OUTDIR/cbc_dec_128_x8_avx.o"

echo "[isal] XTS_AES_128_enc_expanded_key_avx.asm"
$AS $ASFLAGS "$ISAL_SRC/aes/XTS_AES_128_enc_expanded_key_avx.asm" \
  -o "$OUTDIR/XTS_AES_128_enc_expanded_key_avx.o"

echo "[isal] XTS_AES_128_dec_expanded_key_avx.asm"
$AS $ASFLAGS "$ISAL_SRC/aes/XTS_AES_128_dec_expanded_key_avx.asm" \
  -o "$OUTDIR/XTS_AES_128_dec_expanded_key_avx.o"

echo "[isal] sha256_ni_x1_zen2.asm"
$AS $ASFLAGS "$SCRIPT_DIR/sha256_ni_x1_zen2.asm" -o "$OUTDIR/sha256_ni_x1_zen2.o"

echo "[isal] sha256_ni_x1.asm"
$AS $ASFLAGS "$ISAL_SRC/sha256_mb/sha256_ni_x1.asm" -o "$OUTDIR/sha256_ni_x1.o"

$AR crs "$OUTDIR/libisal_minimal.a" "$OUTDIR"/*.o
echo "[isal] libisal_minimal.a ready ($(ls "$OUTDIR"/*.o | wc -l) objects)"
