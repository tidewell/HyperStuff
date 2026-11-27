/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stdio.h>

#include "kekcall.h"

/*
 * KEKCALL protocol: syscall #0x27 (getppid) with command in high bits.
 *
 * All KEKCALL handling is now in the kernel module (kmod.c).
 * The sysent[SYS_getppid].sy_call entry is patched by kmod_loader.c
 * to point to kekcall_entry in the module binary.
 *
 * Supported commands:
 *   cmd==0          -> original getppid (passthrough)
 *   cmd==0xFFFFFFFF -> CHECK (returns 0x4B45)
 *   cmd==5          -> remote syscall (ShadowMountPlus)
 *   all others      -> ENOSYS
 */

int kekcall_install(void)
{
    printf("[+] KEKCALL: handled by kernel module\n");
    return 0;
}
