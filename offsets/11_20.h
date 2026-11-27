/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef HYPERSTUFF_OFFSETS_11_20_H
#define HYPERSTUFF_OFFSETS_11_20_H

#include <stdint.h>

/*
 * FW 11.20 kernel offsets for HyperStuff.
 * NOT VERIFIED ON REAL HARDWARE - only FW 11.40 is verified.
 *
 * All offsets are ktext-relative: address = KERNEL_ADDRESS_TEXT_BASE + offset.
 *
 * T = kdata_base - ktext_base = 0xD30000 (cross-ref 11.60 kstuff-lite/Byepervisor, same family)
 *
 * Conversion from kstuff-lite (data-relative):
 *   ktext_relative = T + signed_data_offset
 *
 * Sources:
 *   [KS]  = kstuff-lite prosper0gdb/offsets (converted: + T)
 */

/* Firmware identification */
#define FW_MASK         0xFFFF0000U
#define FW_MATCH        0x11200000U
#define FW_STRING       "11.20"

/* kdata_base - ktext_base */
#define T_OFFSET        0xD30000

/* Byepervisor data cave and verification */
/* OFF_DATA_CAVE: NOT AVAILABLE - requires kernel dump or Byepervisor port */
#define OFF_RESUME_ORACLE             0x440
#define OFF_RESUME_STASH              0x3400
#define RESUME_MARK_DONE              0x444F4E452D415031ULL

/* Core kernel symbols (ktext-relative) */
/* OFF_PRINTF: NOT AVAILABLE - requires Byepervisor port or kernel dump */
#define OFF_PMAP_STORE                0x3B34F18   /* [KS] 0x2E04F18 + T */
#define OFF_ALLPROC                   0x35A5D70   /* [KS] 0x2875D70 + T */
#define OFF_SYSENT                    0xEE0B70    /* [KS] 0x1B0B70 + T */

/* Mailbox / auth function offsets (ktext-relative) */
#define OFF_SCESBLSERVICEMAILBOX             0x6286B0  /* [KS] T + (-0x707950) */
#define OFF_SCESBLAUTHMGRSM_ISLOADABLE2      0x3DCFA0  /* [KS] T + (-0x953060) */

/* FSELF mailbox caller return addresses (ktext-relative) */
#define OFF_MAILBOX_LR_VERIFY_HEADER                    0x3DD2B9  /* [KS] T + (-0x952D47) */
#define OFF_MAILBOX_LR_LOAD_SELF_SEGMENT                0x3DD637  /* [KS] T + (-0x9529C9) */
#define OFF_MAILBOX_LR_DECRYPT_SELF_BLOCK               0x3DDBF3  /* [KS] T + (-0x95240D) */
#define OFF_MAILBOX_LR_DECRYPT_MULTIPLE_SELF_BLOCKS     0x3DE3BE  /* [KS] T + (-0x951C42) */

/* NPDRM mailbox caller return addresses */
#define OFF_MAILBOX_LR_NPDRM_CMD_5   0x9E3656    /* [KS] T + (-0x34C9AA) */
#define OFF_MAILBOX_LR_NPDRM_CMD_6   0x9E388B    /* [KS] T + (-0x34C775) */

/* FPKG mailbox caller return addresses */
#define OFF_MAILBOX_LR_VERIFY_SUPER_BLOCK  0x33139F  /* [KS] T + (-0x9FEC61) */
#define OFF_MAILBOX_LR_VERIFY_IMAGE        0x32F890  /* [KS] T + (-0xA00770) */
#define OFF_MAILBOX_LR_PFS_CLEAR_KEY_1     0x330D0E  /* [KS] T + (-0x9FF2F2) */
#define OFF_MAILBOX_LR_PFS_CLEAR_KEY_2     0x330D73  /* [KS] T + (-0x9FF28D) */

/* FPKG crypto functions (ktext-relative) */
#define OFF_SCESBLSERVICECRYPTASYNC         0x391680  /* [KS] T + (-0x99E980) */
#define OFF_SCESBLPFSSETKEYS               0x330170  /* [KS] T + (-0x9FFE90) */
#define OFF_CRYPT_MESSAGE_RESOLVE          0x876BE0  /* [KS] T + (-0x4B9420) */

/* Syscall fixes - kernel code patch points */
#define OFF_MPROTECT_CHECK            0x3737BD    /* [KS] T + (-0x9BC843) */
#define OFF_MPROTECT_CHECK_SIZE       6
#define OFF_ASLR_RANDOMIZE            0x42E5B3    /* [KS] T + (-0x901A4D) */
#define OFF_ASLR_RANDOMIZE_SIZE       4           /* [KS] aslr_fix_end - start */
/* OFF_ASLR_PATCH_SIZE: NOT AVAILABLE - requires kernel dump analysis */
/* OFF_ASLR_CONTINUATION: NOT AVAILABLE - requires kernel dump analysis */

/* Process structure field offsets */
#define OFF_PROC_P_LIST               0x0
#define OFF_PROC_P_THREADS            0x10
#define OFF_PROC_P_UCRED              0x40
#define OFF_PROC_P_PID                0xBC
#define OFF_PROC_P_VMSPACE            0x200
#define OFF_PROC_P_TEXTVP             0x2A8
#define OFF_PROC_P_APPINFO            0x570
#define OFF_PROC_P_SYSENT             0xA00       /* [KS] p_sysent absolute */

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
#define OFF_APPINFO_WIRE_FLAG         0x140

/* image_params offset (used at ASLR hook point, RBX = imgp) */
#define OFF_IMGP_PATH                 0x78

/* sysent entry layout */
#define SYSENT_SIZE                   0x30
#define SYSENT_SY_CALL                0x8

/* mini_syscore_header offset */
#define OFF_MINI_SYSCORE_HEADER       0x1C71068   /* [KS] 0xF41068 + T */

/* OFF_TEXT_CAVE: NOT AVAILABLE - requires kernel dump scan for 0xCC padding */

/* wbinvd gadget: NOT AVAILABLE - requires kernel dump disassembly */
/* #define OFF_WBINVD_GADGET */

/* OFF_SBL_PFN_BASE: NOT AVAILABLE - requires kernel dump analysis */

/* Direct-map physical memory base */
#define OFF_DMAP_BASE                 0x0
/* OFF_DMPML4I: NOT AVAILABLE - requires kernel dump or Byepervisor port */
/* OFF_DMPDPI: NOT AVAILABLE - requires kernel dump or Byepervisor port */
/* OFF_PML4PML4I: NOT AVAILABLE - requires kernel dump or Byepervisor port */
#define OFF_PMAP_PM_PML4              0x20

#endif
