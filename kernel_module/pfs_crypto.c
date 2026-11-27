/*
 * Copyright (C) 2026 tidewell / Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * PFS crypto engine for HyperStuff kernel module.
 * RSA key derivation (BearSSL), XTS-AES-128 (ISA-L), HMAC-SHA256 (ISA-L).
 * All operations wrapped with FPU save/restore for kernel context.
 */

#include <stdint.h>
#include <stddef.h>
#include "pfs_crypto.h"
#include "fpu.h"
#include "km_sha256.h"

/* BearSSL RSA public-key operation (pure integer math, no SSE) */
#include "../../kstuff-lite/ps5-kstuff/BearSSL/inc/bearssl.h"

/* ISA-L AES key expansion and XTS */
#include <isa-l_crypto/aes_keyexp.h>
#include <isa-l_crypto/aes_xts.h>

/* ================================================================
 * Inline helpers (no libc)
 * ================================================================ */

static void *pfs_memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = dst;
    const uint8_t *s = src;
    while (n--)
        *d++ = *s++;
    return dst;
}

static void *pfs_memset(void *dst, int c, size_t n)
{
    uint8_t *d = dst;
    while (n--)
        *d++ = (uint8_t)c;
    return dst;
}

static int pfs_memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *p = a, *q = b;
    for (size_t i = 0; i < n; i++)
        if (p[i] != q[i])
            return (int)p[i] - (int)q[i];
    return 0;
}

/* ================================================================
 * RSA public key for ypkg derivation
 * ================================================================ */

static const uint8_t ypkg_n[256] = {
    0xc6, 0xcf, 0x71, 0xe7, 0xe5, 0x9a, 0xf0, 0xd1,
    0x2a, 0x2c, 0x45, 0x8b, 0xf9, 0x2a, 0x0e, 0xc1,
    0x43, 0x05, 0x8b, 0xc3, 0x71, 0x17, 0x80, 0x1d,
    0xcd, 0x49, 0x7d, 0xde, 0x35, 0x9d, 0x25, 0x9b,
    0xa0, 0xd7, 0xa0, 0xf2, 0x7d, 0x6c, 0x08, 0x7e,
    0xaa, 0x55, 0x02, 0x68, 0x2b, 0x23, 0xc6, 0x44,
    0xb8, 0x44, 0x18, 0xeb, 0x56, 0xcf, 0x16, 0xa2,
    0x48, 0x03, 0xc9, 0xe7, 0x4f, 0x87, 0xeb, 0x3d,
    0x30, 0xc3, 0x15, 0x88, 0xbf, 0x20, 0xe7, 0x9d,
    0xff, 0x77, 0x0c, 0xde, 0x1d, 0x24, 0x1e, 0x63,
    0xa9, 0x4f, 0x8a, 0xbf, 0x5b, 0xbe, 0x60, 0x19,
    0x68, 0x33, 0x3b, 0xfc, 0xed, 0x9f, 0x47, 0x4e,
    0x5f, 0xf8, 0xea, 0xcb, 0x3d, 0x00, 0xbd, 0x67,
    0x01, 0xf9, 0x2c, 0x6d, 0xc6, 0xac, 0x13, 0x64,
    0xe7, 0x67, 0x14, 0xf3, 0xdc, 0x52, 0x69, 0x6a,
    0xb9, 0x83, 0x2c, 0x42, 0x30, 0x13, 0x1b, 0xb2,
    0xd8, 0xa5, 0x02, 0x0d, 0x79, 0xed, 0x96, 0xb1,
    0x0d, 0xf8, 0xcc, 0x0c, 0xdf, 0x81, 0x95, 0x4f,
    0x03, 0x58, 0x09, 0x57, 0x0e, 0x80, 0x69, 0x2e,
    0xfe, 0xff, 0x52, 0x77, 0xea, 0x75, 0x28, 0xa8,
    0xfb, 0xc9, 0xbe, 0xbf, 0x9f, 0xbb, 0xb7, 0x79,
    0x8e, 0x18, 0x05, 0xe1, 0x80, 0xbd, 0x50, 0x34,
    0x94, 0x81, 0xd3, 0x53, 0xc2, 0x69, 0xa2, 0xd2,
    0x4c, 0xcf, 0x6c, 0xf4, 0x57, 0x2c, 0x10, 0x4a,
    0x3f, 0xfb, 0x22, 0xfd, 0x8b, 0x97, 0xe2, 0xc9,
    0x5b, 0xa6, 0x2b, 0xcd, 0xd6, 0x1b, 0x6b, 0xdb,
    0x68, 0x7f, 0x4b, 0xc2, 0xa0, 0x50, 0x34, 0xc0,
    0x05, 0xe5, 0x8d, 0xef, 0x24, 0x67, 0xff, 0x93,
    0x40, 0xcf, 0x2d, 0x62, 0xa2, 0xa0, 0x50, 0xb1,
    0xf1, 0x3a, 0xa8, 0x3d, 0xfd, 0x80, 0xd1, 0xf9,
    0xb8, 0x05, 0x22, 0xaf, 0xc8, 0x35, 0x45, 0x90,
    0x58, 0x8e, 0xe3, 0x3a, 0x7c, 0xbd, 0x3e, 0x27,
};

static const uint8_t ypkg_d[256] = {
    0x7f, 0x76, 0xcd, 0x0e, 0xe2, 0xd4, 0xde, 0x05,
    0x1c, 0xc6, 0xd9, 0xa8, 0x0e, 0x8d, 0xfa, 0x7b,
    0xca, 0x1e, 0xaa, 0x27, 0x1a, 0x40, 0xf8, 0xf1,
    0x22, 0x87, 0x35, 0xdd, 0xdb, 0xfd, 0xee, 0xf8,
    0xc2, 0xbc, 0xbd, 0x01, 0xfb, 0x8b, 0xe2, 0x3e,
    0x63, 0xb2, 0xb1, 0x22, 0x5c, 0x56, 0x49, 0x6e,
    0x11, 0xbe, 0x07, 0x44, 0x0b, 0x9a, 0x26, 0x66,
    0xd1, 0x49, 0x2c, 0x8f, 0xd3, 0x1b, 0xcf, 0xa4,
    0xa1, 0xb8, 0xd1, 0xfb, 0xa4, 0x9e, 0xd2, 0x21,
    0x28, 0x83, 0x09, 0x8a, 0xf6, 0xa0, 0x0b, 0xa3,
    0xd6, 0x0f, 0x9b, 0x63, 0x68, 0xcc, 0xbc, 0x0c,
    0x4e, 0x14, 0x5b, 0x27, 0xa4, 0xa9, 0xf4, 0x2b,
    0xb9, 0xb8, 0x7b, 0xc0, 0xe6, 0x51, 0xad, 0x1d,
    0x77, 0xd4, 0x6b, 0xb9, 0xce, 0x20, 0xd1, 0x26,
    0x66, 0x7e, 0x5e, 0x9e, 0xa2, 0xe9, 0x6b, 0x90,
    0xf3, 0x73, 0xb8, 0x52, 0x8f, 0x44, 0x11, 0x03,
    0x0c, 0x13, 0x97, 0x39, 0x3d, 0x13, 0x22, 0x58,
    0xd5, 0x43, 0x82, 0x49, 0xda, 0x6e, 0x7c, 0xa1,
    0xc5, 0x8c, 0xa5, 0xb0, 0x09, 0xe0, 0xce, 0x3d,
    0xdf, 0xf4, 0x9d, 0x3c, 0x97, 0x15, 0xe2, 0x6a,
    0xc7, 0x2b, 0x3c, 0x50, 0x93, 0x23, 0xdb, 0xba,
    0x4a, 0x22, 0x66, 0x44, 0xac, 0x78, 0xbb, 0x0e,
    0x1a, 0x27, 0x43, 0xb5, 0x71, 0x67, 0xaf, 0xf4,
    0xab, 0x48, 0x46, 0x93, 0x73, 0xd0, 0x42, 0xab,
    0x93, 0x63, 0xe5, 0x6c, 0x9a, 0xde, 0x50, 0x24,
    0xc0, 0x23, 0x7d, 0x99, 0x79, 0x3f, 0x22, 0x07,
    0xe0, 0xc1, 0x48, 0x56, 0x1b, 0xdf, 0x83, 0x09,
    0x12, 0xb4, 0x2d, 0x45, 0x6b, 0xc9, 0xc0, 0x68,
    0x85, 0x99, 0x90, 0x79, 0x96, 0x1a, 0xd7, 0xf5,
    0x4d, 0x1f, 0x37, 0x83, 0x40, 0x4a, 0xec, 0x39,
    0x37, 0xa6, 0x80, 0x92, 0x7d, 0xc5, 0x80, 0xc7,
    0xd6, 0x6f, 0xfe, 0x8a, 0x79, 0x89, 0xc6, 0xb1,
};

static const br_rsa_public_key ypkg = {
    .n    = (void *)ypkg_n,
    .nlen = sizeof(ypkg_n),
    .e    = (void *)ypkg_d,
    .elen = sizeof(ypkg_d),
};

/* ================================================================
 * HMAC-SHA256
 * ================================================================ */

enum {
    HMAC_BLOCK_SIZE  = 64,
    HMAC_DIGEST_SIZE = 32,
};

static int hmac_sha256_seed(struct km_sha256_context *inner,
                            struct km_sha256_context *outer,
                            const uint8_t key[32])
{
    uint8_t pad[HMAC_BLOCK_SIZE];

    pfs_memset(pad, 0x36, sizeof(pad));
    for (size_t i = 0; i < 32; i++)
        pad[i] ^= key[i];
    km_sha256_init(inner);
    if (km_sha256_update(inner, pad, sizeof(pad)))
        return -1;

    pfs_memset(pad, 0x5c, sizeof(pad));
    for (size_t i = 0; i < 32; i++)
        pad[i] ^= key[i];
    km_sha256_init(outer);
    if (km_sha256_update(outer, pad, sizeof(pad)))
        return -1;

    return 0;
}

static int hmac_sha256_finalize(const struct km_sha256_context *outer_seed,
                                struct km_sha256_context *inner,
                                uint8_t out[HMAC_DIGEST_SIZE])
{
    uint8_t inner_hash[HMAC_DIGEST_SIZE];
    if (km_sha256_final(inner, inner_hash))
        return -1;
    *inner = *outer_seed;
    if (km_sha256_update(inner, inner_hash, sizeof(inner_hash)))
        return -1;
    return km_sha256_final(inner, out);
}

static int hmac_sha256_once(uint8_t out[HMAC_DIGEST_SIZE], const uint8_t key[32],
                            const void *part1, size_t part1_len,
                            const void *part2, size_t part2_len)
{
    struct km_sha256_context inner, outer, ctx;
    if (hmac_sha256_seed(&inner, &outer, key))
        return -1;
    ctx = inner;
    if (part1_len && km_sha256_update(&ctx, part1, part1_len))
        return -1;
    if (part2_len && km_sha256_update(&ctx, part2, part2_len))
        return -1;
    return hmac_sha256_finalize(&outer, &ctx, out);
}

/* ================================================================
 * HMAC-SHA256 key cache
 * ================================================================ */

static int hmac_cache_matches(const struct hmac_sha256_cache_entry *e,
                              int key_id, const uint8_t *key)
{
    return e->valid && e->key_id == key_id &&
           !pfs_memcmp(e->key, key, PFS_CRYPTO_KEY_SIZE);
}

static struct hmac_sha256_cache_entry *
select_hmac_slot(struct crypto_request_cache *c, int key_id,
                 const uint8_t *key, int *matched)
{
    struct hmac_sha256_cache_entry *empty = NULL;
    for (size_t i = 0; i < PFS_HMAC_SHA256_CACHE_SLOTS; i++) {
        struct hmac_sha256_cache_entry *e = &c->hmac[i];
        if (hmac_cache_matches(e, key_id, key)) {
            *matched = 1;
            return e;
        }
        if (!e->valid && !empty)
            empty = e;
    }
    *matched = 0;
    if (empty)
        return empty;
    struct hmac_sha256_cache_entry *e = &c->hmac[c->hmac_next_slot];
    c->hmac_next_slot++;
    if (c->hmac_next_slot == PFS_HMAC_SHA256_CACHE_SLOTS)
        c->hmac_next_slot = 0;
    return e;
}

static int get_hmac_entry(struct crypto_request_cache *c, int key_id,
                          const uint8_t *key,
                          const struct hmac_sha256_cache_entry **out)
{
    int matched;
    struct hmac_sha256_cache_entry *e = select_hmac_slot(c, key_id, key, &matched);
    if (matched) { *out = e; return 0; }

    struct hmac_sha256_cache_entry tmp;
    tmp.key_id = key_id;
    pfs_memcpy(tmp.key, key, sizeof(tmp.key));
    if (hmac_sha256_seed(&tmp.inner_ctx, &tmp.outer_ctx, key))
        return -1;
    e->valid = 0;
    pfs_memcpy(e, &tmp, sizeof(tmp));
    e->valid = 1;
    *out = e;
    return 0;
}

/* ================================================================
 * XTS-AES-128 key cache
 * ================================================================ */

static int xts_cache_matches(const struct xts_key_cache_entry *e,
                             int key_id, const uint8_t *key)
{
    return e->valid && e->key_id == key_id &&
           !pfs_memcmp(e->key, key, PFS_CRYPTO_KEY_SIZE);
}

static struct xts_key_cache_entry *
select_xts_slot(struct crypto_request_cache *c, int key_id,
                const uint8_t *key, int *matched)
{
    struct xts_key_cache_entry *empty = NULL;
    for (size_t i = 0; i < PFS_XTS_KEY_CACHE_SLOTS; i++) {
        struct xts_key_cache_entry *e = &c->xts[i];
        if (xts_cache_matches(e, key_id, key)) {
            *matched = 1;
            return e;
        }
        if (!e->valid && !empty)
            empty = e;
    }
    *matched = 0;
    if (empty)
        return empty;
    struct xts_key_cache_entry *e = &c->xts[c->xts_next_slot];
    c->xts_next_slot++;
    if (c->xts_next_slot == PFS_XTS_KEY_CACHE_SLOTS)
        c->xts_next_slot = 0;
    return e;
}

static int get_xts_entry(struct crypto_request_cache *c, int key_id,
                         const uint8_t *key,
                         const struct xts_key_cache_entry **out)
{
    int matched;
    struct xts_key_cache_entry *e = select_xts_slot(c, key_id, key, &matched);
    if (matched) { *out = e; return 0; }

    struct xts_key_cache_entry tmp;
    tmp.key_id = key_id;
    pfs_memcpy(tmp.key, key, sizeof(tmp.key));
    if (isal_aes_keyexp_128(key + 16, tmp.data_key_enc, tmp.data_key_dec))
        return -1;
    if (isal_aes_keyexp_128(key, tmp.tweak_key_enc, tmp.tweak_key_dec))
        return -1;
    e->valid = 0;
    pfs_memcpy(e, &tmp, sizeof(tmp));
    e->valid = 1;
    *out = e;
    return 0;
}

/* ================================================================
 * Public API
 * ================================================================ */

static int pfs_gen_key(uint32_t idx, const uint8_t *seed,
                       const uint8_t *ekpfs, uint8_t *out)
{
    return hmac_sha256_once(out, ekpfs, &idx, sizeof(idx), seed, 16);
}

int pfs_derive_fake_keys(const uint8_t *p_eekpfs, const uint8_t *crypt_seed,
                         uint8_t *ek, uint8_t *sk)
{
    if (km_fpu_enter())
        return 0;

    int ok = 0;
    uint8_t eekpfs[256];
    pfs_memcpy(eekpfs, p_eekpfs, 256);

    if (!br_rsa_i62_public(eekpfs, 256, &ypkg))
        goto out;
    if (eekpfs[0] != 0 || eekpfs[1] != 2)
        goto out;

    size_t idx = 1;
    while (idx < 256 && eekpfs[idx])
        idx++;
    if (idx != 255 - 32)
        goto out;

    uint8_t *ekpfs = eekpfs + idx + 1;
    if (pfs_gen_key(1, crypt_seed, ekpfs, ek))
        goto out;
    if (pfs_gen_key(2, crypt_seed, ekpfs, sk))
        goto out;
    ok = 1;

out:
    km_fpu_exit();
    return ok;
}

int pfs_hmac(struct crypto_request_cache *cache, uint8_t *out,
             int key_id, const uint8_t *key,
             const void *data, size_t data_size)
{
    if (km_fpu_enter())
        return -1;

    const struct hmac_sha256_cache_entry *hmac_keys;
    if (get_hmac_entry(cache, key_id, key, &hmac_keys)) {
        km_fpu_exit();
        return -1;
    }

    struct km_sha256_context ctx = hmac_keys->inner_ctx;
    if (data_size && km_sha256_update(&ctx, data, data_size)) {
        km_fpu_exit();
        return -1;
    }

    int rc = hmac_sha256_finalize(&hmac_keys->outer_ctx, &ctx, out);
    km_fpu_exit();
    return rc;
}

int pfs_xts(struct crypto_request_cache *cache,
            void *dst, const void *src,
            int key_id, const uint8_t *key,
            uint64_t start_sector, uint32_t count, int is_encrypt)
{
    if (km_fpu_enter())
        return -1;

    const struct xts_key_cache_entry *xts_keys;
    if (get_xts_entry(cache, key_id, key, &xts_keys)) {
        km_fpu_exit();
        return -1;
    }

    const uint8_t *s = src;
    uint8_t *d = dst;

    while (count--) {
        uint64_t tweak[2] = {start_sector, 0};
        int err;
        if (is_encrypt)
            err = isal_aes_xts_enc_128_expanded_key(
                xts_keys->tweak_key_enc, xts_keys->data_key_enc,
                (const uint8_t *)tweak, PFS_SECTOR_SIZE, s, d);
        else
            err = isal_aes_xts_dec_128_expanded_key(
                xts_keys->tweak_key_enc, xts_keys->data_key_dec,
                (const uint8_t *)tweak, PFS_SECTOR_SIZE, s, d);
        if (err) {
            km_fpu_exit();
            return -1;
        }
        s += PFS_SECTOR_SIZE;
        d += PFS_SECTOR_SIZE;
        start_sector++;
    }

    km_fpu_exit();
    return 0;
}
