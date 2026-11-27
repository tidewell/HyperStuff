/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stdio.h>

#include "fself.h"

/*
 * FSELF auth spoofing for HyperStuff.
 *
 * All FSELF handling is now in the kernel module (kmod.c):
 *   - sceSblAuthMgrSmIsLoadable2 -> isloadable2_entry
 *     Populates the FSELF context cache, selects auth info,
 *     writes to the output buffer, marks context as debug.
 *   - sceSblServiceMailbox -> mailbox_entry
 *     Dispatches by caller return address:
 *       verifyHeader       -> header swap with mini_syscore_header
 *       loadSelfSegment    -> return 0 for FSELFs
 *       decryptSelfBlock   -> memcpy via DMAP
 *       decryptMultipleSelfBlocks -> batch memcpy via DMAP
 *
 * Hooks installed by kmod_loader.c.
 */

int fself_install(void)
{
    printf("[+] FSELF: handled by kernel module\n");
    return 0;
}
