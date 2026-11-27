/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stdint.h>
#include "include/hyperstuff.h"

int kekcall_install(void);

static inline int64_t kekcall_check(void)
{
    int64_t ret;
    __asm__ volatile (
        "movabs $0xFFFFFFFF00000027, %%rax\n\t"
        "syscall"
        : "=a" (ret)
        :
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline int64_t kekcall_rdmsr(uint32_t msr_id)
{
    int64_t ret;
    register uint64_t rdi __asm__("rdi") = msr_id;
    __asm__ volatile (
        "movabs $0x0000000300000027, %%rax\n\t"
        "syscall"
        : "=a" (ret)
        : "r" (rdi)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline int64_t kekcall_remote_syscall(uint32_t pid, uint32_t sysc_no,
                                             uint64_t arg0, uint64_t arg1,
                                             uint64_t arg2, uint64_t arg3)
{
    int64_t ret;
    register uint64_t rdi __asm__("rdi") = pid;
    register uint64_t rsi __asm__("rsi") = sysc_no;
    register uint64_t rdx __asm__("rdx") = arg0;
    register uint64_t r10 __asm__("r10") = arg1;
    register uint64_t r8  __asm__("r8")  = arg2;
    register uint64_t r9  __asm__("r9")  = arg3;
    __asm__ volatile (
        "movabs $0x0000000500000027, %%rax\n\t"
        "syscall"
        : "=a" (ret)
        : "r" (rdi), "r" (rsi), "r" (rdx), "r" (r10), "r" (r8), "r" (r9)
        : "rcx", "r11", "memory"
    );
    return ret;
}
