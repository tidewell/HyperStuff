/*
 * Copyright (C) 2026 tidewell / Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "km_sha256.h"
#include <isa-l_crypto/multi_buffer.h>

int isal_sha256_ctx_submit_single(ISAL_SHA256_HASH_CTX *ctx, const void *buffer,
                                  uint32_t len, ISAL_HASH_CTX_FLAG flags);

static void sha256_words_to_bytes(uint8_t out[KM_SHA256_DIGEST_SIZE],
                                  const uint32_t digest[ISAL_SHA256_DIGEST_NWORDS])
{
    for (size_t i = 0; i < ISAL_SHA256_DIGEST_NWORDS; i++) {
        uint32_t w = digest[i];
        out[i * 4 + 0] = (uint8_t)(w >> 24);
        out[i * 4 + 1] = (uint8_t)(w >> 16);
        out[i * 4 + 2] = (uint8_t)(w >> 8);
        out[i * 4 + 3] = (uint8_t)w;
    }
}

static int sha256_submit(struct km_sha256_context *ctx, const void *data,
                         uint32_t len, uint8_t flags)
{
    return isal_sha256_ctx_submit_single(&ctx->ctx, data, len,
                                         (ISAL_HASH_CTX_FLAG)flags) ? -1 : 0;
}

void km_sha256_init(struct km_sha256_context *ctx)
{
    isal_hash_ctx_init(&ctx->ctx);
    ctx->next_flags = ISAL_HASH_FIRST;
}

int km_sha256_update(struct km_sha256_context *ctx, const void *data, size_t len)
{
    const uint8_t *p = data;
    while (len) {
        uint32_t chunk = len > UINT32_MAX ? UINT32_MAX : (uint32_t)len;
        if (sha256_submit(ctx, p, chunk, ctx->next_flags))
            return -1;
        ctx->next_flags = ISAL_HASH_UPDATE;
        p += chunk;
        len -= chunk;
    }
    return 0;
}

int km_sha256_final(struct km_sha256_context *ctx, uint8_t out[KM_SHA256_DIGEST_SIZE])
{
    uint8_t flags = (ctx->next_flags == ISAL_HASH_FIRST) ? ISAL_HASH_ENTIRE : ISAL_HASH_LAST;
    if (sha256_submit(ctx, NULL, 0, flags))
        return -1;
    ctx->next_flags = ISAL_HASH_LAST;
    sha256_words_to_bytes(out, ctx->ctx.job.result_digest);
    return 0;
}
