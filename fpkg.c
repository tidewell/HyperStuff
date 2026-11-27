/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stdio.h>
#include <ps5/kernel.h>

#include "include/util.h"
#include "include/kdlsym.h"
#include "include/hyperstuff.h"
#include "offsets/offsets.h"
#include "fpkg.h"

/* FPKG system stub. Not implemented. */

int fpkg_install(void)
{
    printf("[+] FPKG: not implemented\n");
    return 0;
}
