/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef HYPERSTUFF_OFFSETS_4_02_H
#define HYPERSTUFF_OFFSETS_4_02_H

#include <stdint.h>

/*
 * FW 4.02 kernel offsets for HyperStuff.
 * NOT VERIFIED ON REAL HARDWARE - only FW 11.40 is verified.
 *
 * All offsets are ktext-relative: address = KERNEL_ADDRESS_TEXT_BASE + offset.
 *
 * T = kdata_base - ktext_base = 0xC00000
 * T source: ps5-linux-loader cross-reference
 *
 * Converted from kstuff-lite (data-relative):
 *   ktext_relative = T + signed_data_offset
 */

/* Firmware identification */
#define FW_MASK         0xFFFF0000U
#define FW_MATCH        0x04020000U
#define FW_STRING       "4.02"

/* kdata_base - ktext_base */
#define T_OFFSET        0xC00000

/* OFF_DATA_CAVE                 MISSING - requires Byepervisor or kernel dump */
/* OFF_RESUME_ORACLE             MISSING - HyperStuff-specific, requires kernel dump */
/* OFF_RESUME_STASH              MISSING - HyperStuff-specific, requires kernel dump */
#define RESUME_MARK_DONE              0x444F4E452D415031ULL

#define OFF_PRINTF                    0x4A3240    /* [PLL] */
#define OFF_PMAP_STORE                0x3E57A78   /* [KS] */
#define OFF_ALLPROC                   0x33EDCB8   /* [KS] */
#define OFF_SYSENT                    0xD709C0    /* [KS] */

/* Mailbox / auth function offsets (ktext-relative) */
#define OFF_SCESBLSERVICEMAILBOX             0x57DB40  /* [KS] */
#define OFF_SCESBLAUTHMGRSM_ISLOADABLE2      0x35A3C0  /* [KS] */

/* FSELF mailbox caller return addresses (ktext-relative) */
#define OFF_MAILBOX_LR_VERIFY_HEADER                 0x35A744  /* [KS] */
#define OFF_MAILBOX_LR_LOAD_SELF_SEGMENT             0x35AABF  /* [KS] */
#define OFF_MAILBOX_LR_DECRYPT_SELF_BLOCK            0x35AFEC  /* [KS] */
#define OFF_MAILBOX_LR_DECRYPT_MULTIPLE_SELF_BLOCKS  0x35B774  /* [KS] */

/* NPDRM mailbox caller return addresses */
#define OFF_MAILBOX_LR_NPDRM_CMD_5   0x8E7582    /* [KS] */
#define OFF_MAILBOX_LR_NPDRM_CMD_6   0x8E7836    /* [KS] */

/* FPKG mailbox caller return addresses */
#define OFF_MAILBOX_LR_VERIFY_SUPER_BLOCK     0x2B5810  /* [KS] */
#define OFF_MAILBOX_LR_VERIFY_IMAGE           0x2B3BD1  /* [KS] */
#define OFF_MAILBOX_LR_PFS_CLEAR_KEY_1        0x2B525C  /* [KS] */
#define OFF_MAILBOX_LR_PFS_CLEAR_KEY_2        0x2B52D2  /* [KS] */

/* FPKG crypto functions (ktext-relative) */
#define OFF_SCESBLSERVICECRYPTASYNC         0x3126C0  /* [KS] */
#define OFF_SCESBLPFSSETKEYS               0x2B5560  /* [KS] */
#define OFF_CRYPT_MESSAGE_RESOLVE          0x786210  /* [KS] */

/* Syscall fixes - kernel code patch points */
#define OFF_MPROTECT_CHECK            0x2F539F    /* [KS] */
#define OFF_MPROTECT_CHECK_SIZE       6           /* [KS] mprotect_fix_end - start */
#define OFF_ASLR_RANDOMIZE            0x3A5CEE    /* [KS] */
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
#define OFF_PROC_P_SYSENT             0x9C0       /* [KS] */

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

#define OFF_MINI_SYSCORE_HEADER       0x19C16E8   /* [KS] */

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
