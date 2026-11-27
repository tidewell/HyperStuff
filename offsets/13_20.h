/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef HYPERSTUFF_OFFSETS_13_20_H
#define HYPERSTUFF_OFFSETS_13_20_H

#include <stdint.h>

/*
 * FW 13.20 kernel offsets for HyperStuff.
 * NOT VERIFIED ON REAL HARDWARE - only FW 11.40 is verified.
 *
 * All offsets are ktext-relative: address = KERNEL_ADDRESS_TEXT_BASE + offset.
 *
 * T = kdata_base - ktext_base = 0xCB0000 (cross-ref kstuff-lite kernel_pmap_store vs Byepervisor-Reborn)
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
#define FW_MATCH        0x13200000U
#define FW_STRING       "13.20"

/* kdata_base - ktext_base */
#define T_OFFSET        0xCB0000

/* Byepervisor data cave and verification */
#define OFF_DATA_CAVE                 0x2D29000   /* [BP] */
#define OFF_RESUME_ORACLE             0x440
#define OFF_RESUME_STASH              0x3400
#define RESUME_MARK_DONE              0x444F4E452D415031ULL

/* Core kernel symbols (ktext-relative) */
#define OFF_PRINTF                    0x4ABB80    /* [BP] */
#define OFF_PMAP_STORE                0x3B24FF8   /* [KS] 0x2E74FF8 + T */
#define OFF_ALLPROC                   0x3575E00   /* [KS] 0x28C5E00 + T */
#define OFF_SYSENT                    0xE66AC0    /* [KS] 0x1B6AC0 + T */

/* Mailbox / auth function offsets (ktext-relative) */
#define OFF_SCESBLSERVICEMAILBOX             0x5A1D80  /* [KS] T + (-0x70E280) */
#define OFF_SCESBLAUTHMGRSM_ISLOADABLE2      0x337440  /* [KS] T + (-0x978BC0) */

/* FSELF mailbox caller return addresses (ktext-relative) */
#define OFF_MAILBOX_LR_VERIFY_HEADER                    0x33775C  /* [KS] T + (-0x9788A4) */
#define OFF_MAILBOX_LR_LOAD_SELF_SEGMENT                0x337AD7  /* [KS] T + (-0x978529) */
#define OFF_MAILBOX_LR_DECRYPT_SELF_BLOCK               0x338093  /* [KS] T + (-0x977F6D) */
#define OFF_MAILBOX_LR_DECRYPT_MULTIPLE_SELF_BLOCKS     0x33884E  /* [KS] T + (-0x9777B2) */

/* NPDRM mailbox caller return addresses */
#define OFF_MAILBOX_LR_NPDRM_CMD_5   0x968306    /* [KS] T + (-0x347CFA) */
#define OFF_MAILBOX_LR_NPDRM_CMD_6   0x96853B    /* [KS] T + (-0x347AC5) */

/* FPKG mailbox caller return addresses */
#define OFF_MAILBOX_LR_VERIFY_SUPER_BLOCK  0x288DBA  /* [KS] T + (-0xA27246) */
#define OFF_MAILBOX_LR_VERIFY_IMAGE        0x287163  /* [KS] T + (-0xA28E9D) */
#define OFF_MAILBOX_LR_PFS_CLEAR_KEY_1     0x28872E  /* [KS] T + (-0xA278D2) */
#define OFF_MAILBOX_LR_PFS_CLEAR_KEY_2     0x288793  /* [KS] T + (-0xA2786D) */

/* FPKG crypto functions (ktext-relative) */
#define OFF_SCESBLSERVICECRYPTASYNC         0x2E8DE0  /* [KS] T + (-0x9C7220) */
#define OFF_SCESBLPFSSETKEYS               0x287A40  /* [KS] T + (-0xA285C0) */
#define OFF_CRYPT_MESSAGE_RESOLVE          0x7F8DD0  /* [KS] T + (-0x4B7230) */

/* Syscall fixes - kernel code patch points */
#define OFF_MPROTECT_CHECK            0x2CBDAD    /* [KS] T + (-0x9E4253) */
#define OFF_MPROTECT_CHECK_SIZE       6
#define OFF_ASLR_RANDOMIZE            0x38F098    /* [KS] T + (-0x920F68) */
/* OFF_ASLR_RANDOMIZE_SIZE: NOT AVAILABLE - requires kernel dump - 12.xx+ uses different patch structure */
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
#define OFF_PROC_P_SYSENT             0xA08       /* [KS] p_sysent absolute */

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
#define OFF_MINI_SYSCORE_HEADER       0x1BF5868   /* [KS] 0xF45868 + T */

/* OFF_TEXT_CAVE: NOT AVAILABLE - requires kernel dump scan for 0xCC padding */

/* wbinvd gadget: NOT AVAILABLE - requires kernel dump disassembly */
/* #define OFF_WBINVD_GADGET */

/* OFF_SBL_PFN_BASE: NOT AVAILABLE - requires kernel dump analysis */

/* Direct-map physical memory base */
#define OFF_DMAP_BASE                 0x0
#define OFF_DMPML4I                   0x3B25294   /* [BP] */
#define OFF_DMPDPI                    0x3B25298   /* [BP] */
#define OFF_PML4PML4I                 0x3B23E4C   /* [BP] */
#define OFF_PMAP_PM_PML4              0x20

#endif
