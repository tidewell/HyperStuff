/*
 * Copyright (C) 2026 tidewell / Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * FPU save/restore for kernel module crypto operations.
 * Direct ring-0 implementation  -  no gadgets needed post-HV.
 */

#include <stdint.h>
#include "fpu.h"

enum {
    XSAVE_AREA_SIZE      = 4096,
    XSAVE_MIN_AREA_SIZE  = 512 + 64,
    XSAVE_MODE_UNINIT    = 0,
    XSAVE_MODE_XSAVE     = 1,
    XSAVE_MODE_XSAVEC    = 2,
    XSAVE_MODE_UNUSABLE   = 3,
    CR0_TS               = (1u << 3),
};

static __attribute__((aligned(64))) char xsave_area[XSAVE_AREA_SIZE];
static uint32_t xsave_eax, xsave_edx;
static uint32_t xsave_mode;
static uint64_t saved_cr0;
static uint32_t fpu_depth;
static uint32_t fpu_state_saved;
static volatile uint32_t fpu_lock;

static inline void cpuid(uint32_t leaf, uint32_t sub,
                         uint32_t *ea, uint32_t *eb, uint32_t *ec, uint32_t *ed)
{
    __asm__ volatile("cpuid"
        : "=a"(*ea), "=b"(*eb), "=c"(*ec), "=d"(*ed)
        : "a"(leaf), "c"(sub));
}

static inline uint64_t read_cr0(void)
{
    uint64_t v;
    __asm__ volatile("mov %%cr0, %0" : "=r"(v));
    return v;
}

static inline void write_cr0(uint64_t v)
{
    __asm__ volatile("mov %0, %%cr0" :: "r"(v) : "memory");
}

static int init_xsave(void)
{
    uint32_t mode = __atomic_load_n(&xsave_mode, __ATOMIC_ACQUIRE);
    if (mode != XSAVE_MODE_UNINIT)
        return (mode == XSAVE_MODE_XSAVE || mode == XSAVE_MODE_XSAVEC) ? 0 : 1;

    uint32_t ea, eb, ec, ed;
    cpuid(0, 0, &ea, &eb, &ec, &ed);
    if (ea < 1) { mode = XSAVE_MODE_UNUSABLE; goto done; }

    cpuid(1, 0, &ea, &eb, &ec, &ed);
    if (ea < 0x0d || !(ec & (1u << 26)) || !(ec & (1u << 27)))
        { mode = XSAVE_MODE_UNUSABLE; goto done; }

    __asm__ volatile("xgetbv" : "=d"(xsave_edx), "=a"(xsave_eax) : "c"(0));

    cpuid(0x0d, 0, &ea, &eb, &ec, &ed);
    uint32_t xsave_size = eb;

    uint32_t d1ea;
    cpuid(0x0d, 1, &d1ea, &eb, &ec, &ed);

    if (xsave_size < XSAVE_MIN_AREA_SIZE || xsave_size > sizeof(xsave_area))
        mode = XSAVE_MODE_UNUSABLE;
    else if (d1ea & (1u << 1))
        mode = XSAVE_MODE_XSAVEC;
    else
        mode = XSAVE_MODE_XSAVE;

done:
    __atomic_store_n(&xsave_mode, mode, __ATOMIC_RELEASE);
    return (mode == XSAVE_MODE_XSAVE || mode == XSAVE_MODE_XSAVEC) ? 0 : 1;
}

static void save_fpu_state(void)
{
    if (xsave_mode == XSAVE_MODE_XSAVEC)
        __asm__ volatile("xsavec %0" : "=m"(xsave_area)
                         : "a"(xsave_eax), "d"(xsave_edx));
    else
        __asm__ volatile("xsave %0" : "=m"(xsave_area)
                         : "a"(xsave_eax), "d"(xsave_edx));
}

static void restore_fpu_state(void)
{
    __asm__ volatile("xrstor %0" :: "m"(xsave_area),
                     "a"(xsave_eax), "d"(xsave_edx));
}

static inline void spin_lock(volatile uint32_t *lock)
{
    while (__atomic_exchange_n(lock, 1, __ATOMIC_ACQUIRE))
        __asm__ volatile("pause");
}

static inline void spin_unlock(volatile uint32_t *lock)
{
    __atomic_store_n(lock, 0, __ATOMIC_RELEASE);
}

int km_fpu_enter(void)
{
    spin_lock(&fpu_lock);

    if (fpu_depth++) {
        spin_unlock(&fpu_lock);
        return 0;
    }

    fpu_state_saved = 0;
    if (init_xsave()) {
        fpu_depth = 0;
        spin_unlock(&fpu_lock);
        return 1;
    }

    uint64_t cr0 = read_cr0();
    saved_cr0 = cr0;
    if (cr0 & CR0_TS)
        write_cr0(cr0 & ~(uint64_t)CR0_TS);

    save_fpu_state();
    __asm__ volatile("finit");
    uint32_t mxcsr = 0x1f80;
    __asm__ volatile("ldmxcsr %0" :: "m"(mxcsr));
    fpu_state_saved = 1;
    return 0;
}

void km_fpu_exit(void)
{
    if (!fpu_depth)
        return;
    if (--fpu_depth) {
        spin_unlock(&fpu_lock);
        return;
    }
    if (!fpu_state_saved) {
        spin_unlock(&fpu_lock);
        return;
    }

    restore_fpu_state();
    if (saved_cr0 & CR0_TS)
        write_cr0(saved_cr0);
    fpu_state_saved = 0;
    spin_unlock(&fpu_lock);
}
