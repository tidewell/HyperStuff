/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <ps5/kernel.h>

#include "kdlsym.h"
#include "offsets/offsets.h"

uint64_t ktext(uint64_t offset)
{
    return KERNEL_ADDRESS_TEXT_BASE + offset;
}

uint64_t kdlsym_allproc(void)
{
    return ktext(OFF_ALLPROC);
}

uint64_t kdlsym_sysent(void)
{
    return ktext(OFF_SYSENT);
}

uint64_t kdlsym_data_cave(void)
{
    return ktext(OFF_DATA_CAVE);
}

uint64_t kdlsym_pmap_store(void)
{
    return ktext(OFF_PMAP_STORE);
}

uint64_t kdlsym_printf(void)
{
    return ktext(OFF_PRINTF);
}
