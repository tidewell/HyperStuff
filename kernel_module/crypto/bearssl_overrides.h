/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * BearSSL freestanding overrides for kernel context.
 * Force pure-C 64-bit bigint path, disable SSE/AES-NI codepaths.
 */
#undef __linux__
#undef __unix__

#define BR_64 1
#define BR_INT128 1

/* Prevent BearSSL from auto-detecting AES-NI / SSE intrinsics */
#define BR_AES_X86NI 0
#define BR_SSE2 0
#define BR_POWER8 0
#define BR_LOMUL 0
