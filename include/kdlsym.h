/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stdint.h>

uint64_t ktext(uint64_t offset);
uint64_t kdlsym_allproc(void);
uint64_t kdlsym_sysent(void);
uint64_t kdlsym_data_cave(void);
uint64_t kdlsym_pmap_store(void);
uint64_t kdlsym_printf(void);
