/*
 * Copyright (C) 2026 tidewell / Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "km_sha256.h"

enum {
    PFS_AES128_EXPKEY_SIZE       = 16 * 11,
    PFS_CRYPTO_KEY_SIZE          = 32,
    PFS_HMAC_SHA256_CACHE_SLOTS  = 2,
    PFS_XTS_KEY_CACHE_SLOTS      = 2,
    PFS_SECTOR_SIZE              = 4096,
};

struct xts_key_cache_entry {
    int     key_id;
    uint8_t key[PFS_CRYPTO_KEY_SIZE];
    uint8_t data_key_enc[PFS_AES128_EXPKEY_SIZE] __attribute__((aligned(16)));
    uint8_t data_key_dec[PFS_AES128_EXPKEY_SIZE] __attribute__((aligned(16)));
    uint8_t tweak_key_enc[PFS_AES128_EXPKEY_SIZE] __attribute__((aligned(16)));
    uint8_t tweak_key_dec[PFS_AES128_EXPKEY_SIZE] __attribute__((aligned(16)));
    uint8_t valid;
};

struct hmac_sha256_cache_entry {
    int     key_id;
    uint8_t key[PFS_CRYPTO_KEY_SIZE];
    struct km_sha256_context inner_ctx;
    struct km_sha256_context outer_ctx;
    uint8_t valid;
};

struct crypto_request_cache {
    struct xts_key_cache_entry    xts[PFS_XTS_KEY_CACHE_SLOTS];
    struct hmac_sha256_cache_entry hmac[PFS_HMAC_SHA256_CACHE_SLOTS];
    uint8_t xts_next_slot;
    uint8_t hmac_next_slot;
};

int pfs_derive_fake_keys(const uint8_t *eekpfs, const uint8_t *crypt_seed,
                         uint8_t *ek, uint8_t *sk);

int pfs_hmac(struct crypto_request_cache *cache, uint8_t *out,
             int key_id, const uint8_t *key,
             const void *data, size_t data_size);

int pfs_xts(struct crypto_request_cache *cache,
            void *dst, const void *src,
            int key_id, const uint8_t *key,
            uint64_t start_sector, uint32_t count, int is_encrypt);
