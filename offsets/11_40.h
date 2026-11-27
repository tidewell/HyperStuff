/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef HYPERSTUFF_OFFSETS_11_40_H
#define HYPERSTUFF_OFFSETS_11_40_H

#include <stdint.h>

/*
 * FW 11.40 kernel offsets for HyperStuff.
 *
 * All offsets are ktext-relative: address = KERNEL_ADDRESS_TEXT_BASE + offset.
 *
 * T = kdata_base - ktext_base = 0xD30000
 *
 * Conversion from kstuff-lite (data-relative):
 *   ktext_relative = T + signed_data_offset
 *
 * Verified sources:
 *   [BP]  = Byepervisor-Reborn include/offsets/11_40.h (tested on HW)
 *   [PLL] = ps5-linux-loader 11.40 (tested on HW)
 *   [KS]  = kstuff-lite prosper0gdb/offsets/11_40.h (converted: + T)
 */

/* Firmware identification */
#define FW_MASK         0xFFFF0000U
#define FW_MATCH        0x11400000U
#define FW_STRING       "11.40"

/* kdata_base - ktext_base */
#define T_OFFSET        0xD30000

/* Byepervisor data cave and verification */
#define OFF_DATA_CAVE                 0x2D02000   /* [PLL] */
#define OFF_RESUME_ORACLE             0x440
#define OFF_RESUME_STASH              0x3400
#define RESUME_MARK_DONE              0x444F4E452D415031ULL

/* Core kernel symbols (ktext-relative) */
#define OFF_PRINTF                    0x5362F0    /* [PLL/BP] */
#define OFF_PMAP_STORE                0x3B34F18   /* [BP] = KS 0x2E04F18 + T */
#define OFF_ALLPROC                   0x35A5D70   /* [KS] 0x2875D70 + T */
#define OFF_SYSENT                    0xEE0B20    /* [KS] 0x1B0B20 + T */

/* Mailbox / auth function offsets (ktext-relative) */
#define OFF_SCESBLSERVICEMAILBOX             0x6290C0  /* [KS] T + (-0x706F40) */
#define OFF_SCESBLAUTHMGRSM_ISLOADABLE2      0x3DD9A0  /* [KS] T + (-0x952660) */

/* FSELF mailbox caller return addresses (ktext-relative) */
#define OFF_MAILBOX_LR_VERIFY_HEADER                    0x3DDCB9  /* [KS] T + (-0x952347) */
#define OFF_MAILBOX_LR_LOAD_SELF_SEGMENT                0x3DE037  /* [KS] T + (-0x951FC9) */
#define OFF_MAILBOX_LR_DECRYPT_SELF_BLOCK               0x3DE5F3  /* [KS] T + (-0x951A0D) */
#define OFF_MAILBOX_LR_DECRYPT_MULTIPLE_SELF_BLOCKS     0x3DEDBE  /* [KS] T + (-0x951242) */

/* NPDRM mailbox caller return addresses */
#define OFF_MAILBOX_LR_NPDRM_CMD_5   0x9E4216    /* [KS] T + (-0x34BDEA) */
#define OFF_MAILBOX_LR_NPDRM_CMD_6   0x9E444B    /* [KS] T + (-0x34BBB5) */

/* FPKG mailbox caller return addresses */
#define OFF_MAILBOX_LR_VERIFY_SUPER_BLOCK  0x331D9F  /* [KS] T + (-0x9FE261) */
#define OFF_MAILBOX_LR_VERIFY_IMAGE        0x330290  /* [KS] T + (-0x9FFD70) */
#define OFF_MAILBOX_LR_PFS_CLEAR_KEY_1     0x33170E  /* [KS] T + (-0x9FE8F2) */
#define OFF_MAILBOX_LR_PFS_CLEAR_KEY_2     0x331773  /* [KS] T + (-0x9FE88D) */

/* FPKG crypto functions (ktext-relative) */
#define OFF_SCESBLSERVICECRYPTASYNC         0x392080  /* [KS] T + (-0x99DF80) */
#define OFF_SCESBLPFSSETKEYS               0x330B70  /* [KS] T + (-0x9FF490) */
#define OFF_CRYPT_MESSAGE_RESOLVE          0x877790  /* [KS] T + (-0x4B8870) */

/* Syscall fixes - kernel code patch points */
#define OFF_MPROTECT_CHECK            0x3741BD    /* [KS] T + (-0x9BBE43) */
#define OFF_MPROTECT_CHECK_SIZE       6           /* [KS] mprotect_fix_end - start */
#define OFF_ASLR_RANDOMIZE            0x42EFC3    /* [KS] T + (-0x90103D) */
#define OFF_ASLR_RANDOMIZE_SIZE       4           /* [KS] aslr_fix_end - start */
#define OFF_ASLR_PATCH_SIZE           18          /* test+jz + ASLR-disable + jmp (all replaced by JMP+NOP) */
#define OFF_ASLR_CONTINUATION         0x42EFF9    /* past ASLR-disable + randomize code */

/* Process structure field offsets */
#define OFF_PROC_P_LIST               0x0
#define OFF_PROC_P_THREADS            0x10
#define OFF_PROC_P_UCRED              0x40
#define OFF_PROC_P_PID                0xBC
#define OFF_PROC_P_VMSPACE            0x200
#define OFF_PROC_P_TEXTVP             0x2A8
#define OFF_PROC_P_APPINFO            0x570       /* [KS] confirmed in kernel dump */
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
#define OFF_APPINFO_WIRE_FLAG         0x140       /* [KS] uint16  -  bit 0x100 -> vm_map bit 0x4 */

/* image_params offset (used at ASLR hook point, RBX = imgp) */
#define OFF_IMGP_PATH                 0x78        /* [KS] kernel pointer to exec path string */

/* sysent entry layout */
#define SYSENT_SIZE                   0x30
#define SYSENT_SY_CALL                0x8

/* mini_syscore_header offset */
#define OFF_MINI_SYSCORE_HEADER       0x1C71088   /* [KS] 0xF41088 + T */

/* .text cave: INT3 padding area safe to overwrite with kmod code.
 * Must be within .text segment (< T_OFFSET = 0xD30000).
 * Verified: 941 KB of contiguous 0xCC from 0x120000 to 0x20B56E. */
#define OFF_TEXT_CAVE                 0x120000


/* wbinvd gadget  -  standalone function: push rbp; mov rbp,rsp; wbinvd; ...; pop rbp; ret */
#define OFF_WBINVD_GADGET             0x8966C0

/* SBL auth manager  -  PFN base for SELF header VA computation.
 * verifyHeader: header_pa = (ctx[0x30] << 12) + *(pfn_base_global)
 * header_va = dmap_base + header_pa */
#define OFF_SBL_PFN_BASE              0x2DA4560   /* T + 0x2074560, value = phys base */

/* Direct-map physical memory base */
#define OFF_DMAP_BASE                 0x0
#define OFF_DMPML4I                   0x3B351B4   /* [BP] */
#define OFF_DMPDPI                    0x3B351B8   /* [BP] */
#define OFF_PML4PML4I                 0x3B33D6C   /* [BP] recursive page table index */
#define OFF_PMAP_PM_PML4              0x20        /* [BP] pmap->pm_pml4 offset in struct */

#endif
