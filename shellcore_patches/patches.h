/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * ShellCore patch dispatcher.
 * Adding a new firmware: create shellcore_patches/XX_YY.h and add a case here.
 *
 * ShellCore patches are firmware-specific binary patches to the ShellCore
 * userland process. They cannot be derived from kernel offsets and require
 * per-firmware ShellCore binary analysis.
 *
 * Currently only FW 11.40 has ShellCore patches available.
 */
#pragma once

#if defined(FW_1140)
#include "11_40.h"
#else
#include "include/hyperstuff.h"
static struct shellcore_patch shellcore_patches_empty[] = {{0, "", 0}};
#define shellcore_patches_retail   shellcore_patches_empty
#define SHELLCORE_PATCH_COUNT      ((size_t)0)
#endif
