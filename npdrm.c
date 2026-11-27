/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stdio.h>

#include "npdrm.h"

/* NPDRM handled entirely by the kernel module (kmod.c).
 * Debug RIF decryption with AES-128-CBC is active. */

int npdrm_install(void)
{
    printf("[+] NPDRM: handled by kernel module (debug RIF)\n");
    return 0;
}
