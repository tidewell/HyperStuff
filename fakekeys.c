/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stdint.h>
#include <string.h>

#include "include/hyperstuff.h"
#include "fakekeys.h"

static struct {
    uint64_t bitmask;
    uint64_t ready_mask;
    uint8_t  key_data[SHARED_FAKE_KEY_SLOTS][32];
} fake_key_store;

int register_fake_key(const uint8_t key_data[32])
{
    uint64_t mask, mask1;
    mask = __atomic_load_n(&fake_key_store.bitmask, __ATOMIC_ACQUIRE);
    do {
        mask1 = (mask | (mask + 1)) & ((1ULL << 63) - 1);
        if (mask1 == mask)
            return -1;
    } while (!__atomic_compare_exchange_n(&fake_key_store.bitmask, &mask, mask1,
                                           1, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE));
    int key_idx = 63 - __builtin_clzll(mask ^ mask1);
    memcpy(fake_key_store.key_data[key_idx], key_data, 32);
    __atomic_fetch_or(&fake_key_store.ready_mask, 1ULL << key_idx, __ATOMIC_RELEASE);
    return key_idx;
}

int unregister_fake_key(int key_id)
{
    if (key_id < 0 || key_id >= 63)
        return 0;
    uint64_t bit = 1ULL << key_id;
    uint64_t mask, mask1;
    mask = __atomic_load_n(&fake_key_store.ready_mask, __ATOMIC_ACQUIRE);
    do {
        if (!(mask & bit))
            return 0;
        mask1 = mask & ~bit;
    } while (!__atomic_compare_exchange_n(&fake_key_store.ready_mask, &mask, mask1,
                                           1, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    __atomic_fetch_and(&fake_key_store.bitmask, ~bit, __ATOMIC_RELEASE);
    return 1;
}

int get_fake_key(int key_id, uint8_t key_data[32])
{
    if (key_id < 0 || key_id >= 63)
        return 0;
    uint64_t bit = 1ULL << key_id;
    uint64_t mask = __atomic_load_n(&fake_key_store.ready_mask, __ATOMIC_ACQUIRE);
    if (!(mask & bit))
        return 0;
    memcpy(key_data, fake_key_store.key_data[key_id], 32);
    return 1;
}
