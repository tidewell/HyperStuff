#pragma once

/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stdint.h>
#include "include/hyperstuff.h"

struct kstuff_ppr_plaintext_latch {
    uint64_t td;
    uint64_t state;
};

struct kstuff_fpkg_scope {
    uint64_t td;
    uint64_t state;
};

struct kstuff_ppr_plaintext_staging {
    uint64_t td;
    uint64_t ready;
    uint64_t bytes_written;
    uint64_t reserved;
    uint8_t  fih[0x1000];
    uint8_t  superblock[0x5a0];
};

struct shared_area {
    uint64_t bitmask;
    uint64_t ready_mask;
    uint8_t  pad[16];
    uint8_t  key_data[SHARED_FAKE_KEY_SLOTS][32];
    struct kstuff_ppr_plaintext_latch ppr_plaintext_latches[SHARED_PPR_PLAINTEXT_LATCH_SLOTS];
    struct kstuff_fpkg_scope fpkg_scopes[SHARED_FPKG_SCOPE_SLOTS];
    struct kstuff_ppr_plaintext_staging ppr_plaintext_staging;
    uint64_t ppr_plaintext_key_pairs_outstanding;
};
