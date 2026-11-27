/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stdio.h>
#include <ps5/kernel.h>

#include "include/util.h"
#include "include/kdlsym.h"
#include "offsets/offsets.h"
#include "syscall_hooks.h"

/*
 * Static kernel patches applied directly to kernel .text.
 * Post-HV, these are simple NOPs and branch modifications.
 */

static int patch_mprotect_fix(void)
{
    /*
     * The mprotect syscall checks prevent RWX memory mappings.
     * Patch the check to always allow RWX (NOP over the conditional jump).
     * This is needed for homebrew apps that require executable + writable memory.
     *
     * kstuff-lite achieves this by trapping at mprotect_fix_start and skipping
     * past the check. Post-HV, we just NOP the check directly.
     */
    uint64_t addr = ktext(OFF_MPROTECT_CHECK);

    uint8_t nops[6] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
    kwrite(addr, nops, OFF_MPROTECT_CHECK_SIZE);
    printf("[+] mprotect RWX fix applied at 0x%lx\n", (unsigned long)addr);
    return 0;
}

int syscall_hooks_install(void)
{
    int ret;

    ret = patch_mprotect_fix();
    if (ret) return ret;

    printf("[+] Static kernel patches applied (mprotect RWX)\n");
    return 0;
}
