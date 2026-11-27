/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stdint.h>
#include <stddef.h>

#define HYPERSTUFF_STAGE        3

/* Diagnostic: enable individual stage-2 hooks */
#define HOOK_ENABLE_ISLOADABLE2 1
#define HOOK_ENABLE_MAILBOX     1
#define HOOK_ENABLE_WIRE_FLAG   1

#define HYPERSTUFF_VERSION      "1.0.0"
#define HYPERSTUFF_BASE         "kstuff-lite 1.11-opt"
#define HYPERSTUFF_AUTHOR       "tidewell"

#define NCPUS           16

#define KEKCALL_SYSCALL_NR   0x27
#define KEKCALL_CHECK_MAGIC  0x4B45

#define SHARED_FAKE_KEY_SLOTS             63
#define SHARED_PPR_PLAINTEXT_LATCH_SLOTS  8
#define SHARED_FPKG_SCOPE_SLOTS           8
#define SHARED_AREA_SIZE                  8192

#define FAKE_KEY_HANDLE_BASE   0x13374100
#define IDX_TO_HANDLE(x)       (FAKE_KEY_HANDLE_BASE | ((uint8_t)((x) + 1)))
#define HANDLE_TO_IDX(x)       ((int)((uint8_t)(x)) - 1)
#define IS_FAKE_HANDLE(x)      (((x) & 0xFFFFFF00) == FAKE_KEY_HANDLE_BASE)

#define SELF_BLOCK_SIZE  16384

struct shellcore_patch {
    uint64_t offset;
    const char *data;
    size_t size;
};
