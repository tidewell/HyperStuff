/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef HYPERSTUFF_OFFSETS_10_60_H
#define HYPERSTUFF_OFFSETS_10_60_H

#include <stdint.h>

/*
 * FW 10.60 kernel offsets for HyperStuff.
 * NOT VERIFIED ON REAL HARDWARE - only FW 11.40 is verified.
 *
 * All offsets are ktext-relative: address = KERNEL_ADDRESS_TEXT_BASE + offset.
 *
 * T = kdata_base - ktext_base = 0xCC0000
 * T source: LOW CONFIDENCE - single runtime reading
 *
 * Converted from kstuff-lite (data-relative):
 *   ktext_relative = T + signed_data_offset
 */

/* Firmware identification */
#define FW_MASK         0xFFFF0000U
#define FW_MATCH        0x10600000U
#define FW_STRING       "10.60"

/* kdata_base - ktext_base */
#define T_OFFSET        0xCC0000

/* OFF_DATA_CAVE                 MISSING - requires Byepervisor or kernel dump */
/* OFF_RESUME_ORACLE             MISSING - HyperStuff-specific, requires kernel dump */
/* OFF_RESUME_STASH              MISSING - HyperStuff-specific, requires kernel dump */
#define RESUME_MARK_DONE              0x444F4E452D415031ULL

/* OFF_PRINTF                    MISSING - requires Byepervisor or ps5-linux-loader */
#define OFF_PMAP_STORE                0x39B0EF8   /* [KS] */
#define OFF_ALLPROC                   0x3425D70   /* [KS] */
#define OFF_SYSENT                    0xE6D120    /* [KS] */

/* Mailbox / auth function offsets (ktext-relative) */
#define OFF_SCESBLSERVICEMAILBOX             0x5C86E0  /* [KS] */
#define OFF_SCESBLAUTHMGRSM_ISLOADABLE2      0x3800A0  /* [KS] */

/* FSELF mailbox caller return addresses (ktext-relative) */
#define OFF_MAILBOX_LR_VERIFY_HEADER                 0x3803B9  /* [KS] */
#define OFF_MAILBOX_LR_LOAD_SELF_SEGMENT             0x38072C  /* [KS] */
#define OFF_MAILBOX_LR_DECRYPT_SELF_BLOCK            0x380CE3  /* [KS] */
#define OFF_MAILBOX_LR_DECRYPT_MULTIPLE_SELF_BLOCKS  0x3814AE  /* [KS] */

/* NPDRM mailbox caller return addresses */
#define OFF_MAILBOX_LR_NPDRM_CMD_5   0x973A96    /* [KS] */
#define OFF_MAILBOX_LR_NPDRM_CMD_6   0x973CCB    /* [KS] */

/* FPKG mailbox caller return addresses */
#define OFF_MAILBOX_LR_VERIFY_SUPER_BLOCK     0x2D6B87  /* [KS] */
#define OFF_MAILBOX_LR_VERIFY_IMAGE           0x2D50B0  /* [KS] */
#define OFF_MAILBOX_LR_PFS_CLEAR_KEY_1        0x2D650E  /* [KS] */
#define OFF_MAILBOX_LR_PFS_CLEAR_KEY_2        0x2D6573  /* [KS] */

/* FPKG crypto functions (ktext-relative) */
#define OFF_SCESBLSERVICECRYPTASYNC         0x336C70  /* [KS] */
#define OFF_SCESBLPFSSETKEYS               0x2D5990  /* [KS] */
#define OFF_CRYPT_MESSAGE_RESOLVE          0x80B930  /* [KS] */

/* Syscall fixes - kernel code patch points */
#define OFF_MPROTECT_CHECK            0x318F6D    /* [KS] */
#define OFF_MPROTECT_CHECK_SIZE       6           /* [KS] mprotect_fix_end - start */
#define OFF_ASLR_RANDOMIZE            0x3D0EC3    /* [KS] */
/* OFF_ASLR_RANDOMIZE_SIZE       MISSING - varies by FW, requires kernel dump */
/* OFF_ASLR_PATCH_SIZE           MISSING - varies by FW, requires kernel dump */
/* OFF_ASLR_CONTINUATION         MISSING - requires kernel dump */

/* Process structure field offsets */
#define OFF_PROC_P_LIST               0x0
#define OFF_PROC_P_THREADS            0x10
#define OFF_PROC_P_UCRED              0x40
#define OFF_PROC_P_PID                0xBC
#define OFF_PROC_P_VMSPACE            0x200
#define OFF_PROC_P_TEXTVP             0x2A8
/* OFF_PROC_P_APPINFO            MISSING */
#define OFF_PROC_P_SYSENT             0xA00       /* [KS] */

/* Thread structure field offsets */
#define OFF_TD_PROC                   0x8
#define OFF_TD_RETVAL                 0x408
#define OFF_TD_PCB                    0x400

/* ucred field offsets */
#define OFF_UCRED_CR_SCEAUTHID        0x58

/* vmspace / vm_map offsets */
#define OFF_VM_MAP_FLAGS              0x11C

/* appinfo offsets */
#define OFF_APPINFO_APPTYPE           0x0
/* OFF_APPINFO_WIRE_FLAG         MISSING - requires kernel dump */

/* image_params offset */
/* OFF_IMGP_PATH                 MISSING - requires kernel dump */

/* sysent entry layout */
#define SYSENT_SIZE                   0x30
#define SYSENT_SY_CALL                0x8

#define OFF_MINI_SYSCORE_HEADER       0x1B496D8   /* [KS] */

/* OFF_TEXT_CAVE                  MISSING - requires kernel dump scan for INT3 padding */

/* OFF_WBINVD_GADGET             MISSING - requires kernel dump */

/* OFF_SBL_PFN_BASE              MISSING - requires reverse engineering */

/* Direct-map physical memory base */
#define OFF_DMAP_BASE                 0x0
/* OFF_DMPML4I                   MISSING - requires Byepervisor */
/* OFF_DMPDPI                    MISSING - requires Byepervisor */
/* OFF_PML4PML4I                 MISSING - requires Byepervisor */
#define OFF_PMAP_PM_PML4              0x20

#endif
