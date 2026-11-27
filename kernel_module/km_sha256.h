/*
 * Copyright (C) 2026 tidewell / Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <isa-l_crypto/sha256_mb.h>

enum { KM_SHA256_DIGEST_SIZE = 32 };

struct km_sha256_context {
    ISAL_SHA256_HASH_CTX ctx __attribute__((aligned(16)));
    uint8_t next_flags;
};

void km_sha256_init(struct km_sha256_context *ctx);
int km_sha256_update(struct km_sha256_context *ctx, const void *data, size_t len);
int km_sha256_final(struct km_sha256_context *ctx, uint8_t out[KM_SHA256_DIGEST_SIZE]);
