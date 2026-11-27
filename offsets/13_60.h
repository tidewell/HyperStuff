/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef HYPERSTUFF_OFFSETS_13_60_H
#define HYPERSTUFF_OFFSETS_13_60_H

#include <stdint.h>

/*
 * FW 13.60 kernel offsets for HyperStuff.
 * NOT VERIFIED ON REAL HARDWARE - only FW 11.40 is verified.
 *
 * All offsets are ktext-relative: address = KERNEL_ADDRESS_TEXT_BASE + offset.
 *
 * T = kdata_base - ktext_base = 0xCC0000 (cross-ref kstuff-lite kernel_pmap_store vs Byepervisor (haxxordan fork))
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
#define FW_MATCH        0x13600000U
#define FW_STRING       "13.60"

/* kdata_base - ktext_base */
#define T_OFFSET        0xCC0000

/* Byepervisor data cave and verification */
#define OFF_DATA_CAVE                 0x2D39000   /* [BP] */
#define OFF_RESUME_ORACLE             0x440
#define OFF_RESUME_STASH              0x3400
#define RESUME_MARK_DONE              0x444F4E452D415031ULL

/* Core kernel symbols (ktext-relative) */
#define OFF_PRINTF                    0x4ADD60    /* [BP] */
#define OFF_PMAP_STORE                0x3B48FF8   /* [KS] 0x2E88FF8 + T */
#define OFF_ALLPROC                   0x3589E80   /* [KS] 0x28C9E80 + T */
#define OFF_SYSENT                    0xE76E50    /* [KS] 0x1B6E50 + T */

/* Mailbox / auth function offsets (ktext-relative) */
#define OFF_SCESBLSERVICEMAILBOX             0x5A4610  /* [KS] T + (-0x71B9F0) */
#define OFF_SCESBLAUTHMGRSM_ISLOADABLE2      0x337DA0  /* [KS] T + (-0x988260) */

/* FSELF mailbox caller return addresses (ktext-relative) */
#define OFF_MAILBOX_LR_VERIFY_HEADER                    0x3380BC  /* [KS] T + (-0x987F44) */
#define OFF_MAILBOX_LR_LOAD_SELF_SEGMENT                0x338437  /* [KS] T + (-0x987BC9) */
#define OFF_MAILBOX_LR_DECRYPT_SELF_BLOCK               0x3389F3  /* [KS] T + (-0x98760D) */
#define OFF_MAILBOX_LR_DECRYPT_MULTIPLE_SELF_BLOCKS     0x3391AE  /* [KS] T + (-0x986E52) */

/* NPDRM mailbox caller return addresses */
#define OFF_MAILBOX_LR_NPDRM_CMD_5   0x970646    /* [KS] T + (-0x34F9BA) */
#define OFF_MAILBOX_LR_NPDRM_CMD_6   0x97087B    /* [KS] T + (-0x34F785) */

/* FPKG mailbox caller return addresses */
#define OFF_MAILBOX_LR_VERIFY_SUPER_BLOCK  0x288E5A  /* [KS] T + (-0xA371A6) */
#define OFF_MAILBOX_LR_VERIFY_IMAGE        0x287203  /* [KS] T + (-0xA38DFD) */
#define OFF_MAILBOX_LR_PFS_CLEAR_KEY_1     0x2887CE  /* [KS] T + (-0xA37832) */
#define OFF_MAILBOX_LR_PFS_CLEAR_KEY_2     0x288833  /* [KS] T + (-0xA377CD) */

/* FPKG crypto functions (ktext-relative) */
#define OFF_SCESBLSERVICECRYPTASYNC         0x2E9020  /* [KS] T + (-0x9D6FE0) */
#define OFF_SCESBLPFSSETKEYS               0x287AE0  /* [KS] T + (-0xA38520) */
#define OFF_CRYPT_MESSAGE_RESOLVE          0x7FF710  /* [KS] T + (-0x4C08F0) */

/* Syscall fixes - kernel code patch points */
#define OFF_MPROTECT_CHECK            0x2CBFED    /* [KS] T + (-0x9F4013) */
#define OFF_MPROTECT_CHECK_SIZE       6
#define OFF_ASLR_RANDOMIZE            0x38FA98    /* [KS] T + (-0x930568) */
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
#define OFF_MINI_SYSCORE_HEADER       0x1C05A88   /* [KS] 0xF45A88 + T */

/* OFF_TEXT_CAVE: NOT AVAILABLE - requires kernel dump scan for 0xCC padding */

/* wbinvd gadget: NOT AVAILABLE - requires kernel dump disassembly */
/* #define OFF_WBINVD_GADGET */

/* OFF_SBL_PFN_BASE: NOT AVAILABLE - requires kernel dump analysis */

/* Direct-map physical memory base */
#define OFF_DMAP_BASE                 0x0
#define OFF_DMPML4I                   0x3B49294   /* [BP] */
#define OFF_DMPDPI                    0x3B49298   /* [BP] */
#define OFF_PML4PML4I                 0x3B47E4C   /* [BP] */
#define OFF_PMAP_PM_PML4              0x20

#endif
