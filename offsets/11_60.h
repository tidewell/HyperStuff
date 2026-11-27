/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef HYPERSTUFF_OFFSETS_11_60_H
#define HYPERSTUFF_OFFSETS_11_60_H

#include <stdint.h>

/*
 * FW 11.60 kernel offsets for HyperStuff.
 * NOT VERIFIED ON REAL HARDWARE - only FW 11.40 is verified.
 *
 * All offsets are ktext-relative: address = KERNEL_ADDRESS_TEXT_BASE + offset.
 *
 * T = kdata_base - ktext_base = 0xD30000 (cross-ref kstuff-lite kernel_pmap_store vs Byepervisor)
 *
 * Conversion from kstuff-lite (data-relative):
 *   ktext_relative = T + signed_data_offset
 *
 * Sources:
 *   [KS]  = kstuff-lite prosper0gdb/offsets (converted: + T)
 *   [BP]  = Byepervisor-Reborn include/offsets (ktext-relative)
 */

/* Firmware identification */
#define FW_MASK         0xFFFF0000U
#define FW_MATCH        0x11600000U
#define FW_STRING       "11.60"

/* kdata_base - ktext_base */
#define T_OFFSET        0xD30000

/* Byepervisor data cave and verification */
#define OFF_DATA_CAVE                 0x2D02000   /* [BP] */
#define OFF_RESUME_ORACLE             0x440
#define OFF_RESUME_STASH              0x3400
#define RESUME_MARK_DONE              0x444F4E452D415031ULL

/* Core kernel symbols (ktext-relative) */
#define OFF_PRINTF                    0x535A50    /* [BP] */
#define OFF_PMAP_STORE                0x3B34F18   /* [KS] 0x2E04F18 + T */
#define OFF_ALLPROC                   0x35A5D70   /* [KS] 0x2875D70 + T */
#define OFF_SYSENT                    0xEE08E0    /* [KS] 0x1B08E0 + T */

/* Mailbox / auth function offsets (ktext-relative) */
#define OFF_SCESBLSERVICEMAILBOX             0x628820  /* [KS] T + (-0x7077E0) */
#define OFF_SCESBLAUTHMGRSM_ISLOADABLE2      0x3DCBC0  /* [KS] T + (-0x953440) */

/* FSELF mailbox caller return addresses (ktext-relative) */
#define OFF_MAILBOX_LR_VERIFY_HEADER                    0x3DCED9  /* [KS] T + (-0x953127) */
#define OFF_MAILBOX_LR_LOAD_SELF_SEGMENT                0x3DD257  /* [KS] T + (-0x952DA9) */
#define OFF_MAILBOX_LR_DECRYPT_SELF_BLOCK               0x3DD813  /* [KS] T + (-0x9527ED) */
#define OFF_MAILBOX_LR_DECRYPT_MULTIPLE_SELF_BLOCKS     0x3DDFDE  /* [KS] T + (-0x952022) */

/* NPDRM mailbox caller return addresses */
#define OFF_MAILBOX_LR_NPDRM_CMD_5   0x9E3C96    /* [KS] T + (-0x34C36A) */
#define OFF_MAILBOX_LR_NPDRM_CMD_6   0x9E3ECB    /* [KS] T + (-0x34C135) */

/* FPKG mailbox caller return addresses */
#define OFF_MAILBOX_LR_VERIFY_SUPER_BLOCK  0x330FBF  /* [KS] T + (-0x9FF041) */
#define OFF_MAILBOX_LR_VERIFY_IMAGE        0x32F4B0  /* [KS] T + (-0xA00B50) */
#define OFF_MAILBOX_LR_PFS_CLEAR_KEY_1     0x33092E  /* [KS] T + (-0x9FF6D2) */
#define OFF_MAILBOX_LR_PFS_CLEAR_KEY_2     0x330993  /* [KS] T + (-0x9FF66D) */

/* FPKG crypto functions (ktext-relative) */
#define OFF_SCESBLSERVICECRYPTASYNC         0x3912A0  /* [KS] T + (-0x99ED60) */
#define OFF_SCESBLPFSSETKEYS               0x32FD90  /* [KS] T + (-0xA00270) */
#define OFF_CRYPT_MESSAGE_RESOLVE          0x876FB0  /* [KS] T + (-0x4B9050) */

/* Syscall fixes - kernel code patch points */
#define OFF_MPROTECT_CHECK            0x3733DD    /* [KS] T + (-0x9BCC23) */
#define OFF_MPROTECT_CHECK_SIZE       6
#define OFF_ASLR_RANDOMIZE            0x42E1E3    /* [KS] T + (-0x901E1D) */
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
#define OFF_MINI_SYSCORE_HEADER       0x1C71088   /* [KS] 0xF41088 + T */

/* OFF_TEXT_CAVE: NOT AVAILABLE - requires kernel dump scan for 0xCC padding */

/* wbinvd gadget: NOT AVAILABLE - requires kernel dump disassembly */
/* #define OFF_WBINVD_GADGET */

/* OFF_SBL_PFN_BASE: NOT AVAILABLE - requires kernel dump analysis */

/* Direct-map physical memory base */
#define OFF_DMAP_BASE                 0x0
#define OFF_DMPML4I                   0x3B351B4   /* [BP] */
#define OFF_DMPDPI                    0x3B351B8   /* [BP] */
#define OFF_PML4PML4I                 0x3B33D6C   /* [BP] */
#define OFF_PMAP_PM_PML4              0x20

#endif
