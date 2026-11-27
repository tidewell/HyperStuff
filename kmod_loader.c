/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Kernel module loader for HyperStuff.
 *
 * Loads the compiled kernel module (kmod.bin) into a .text cave
 * (INT3 padding area made RWX by Byepervisor), fills the config
 * block, flushes dirty cache lines to DRAM via CLFLUSH, and
 * installs all entry point hooks:
 *   - sys_getppid prologue -> JMP to kekcall_entry (+ CLFLUSH pipeline)
 *   - sceSblAuthMgrSmIsLoadable2 prologue -> isloadable2_entry (stage 2+)
 *   - sceSblServiceMailbox prologue -> mailbox_entry (+ trampoline, stage 2+)
 *   - ASLR site -> wire_flag_entry (stage 2+)
 *
 * The cave is a cold address (never fetched into L1I).  On Zen 2,
 * kwrite deposits code in L1D but I-fetch reads L1I -> L2 -> DRAM.
 * CLFLUSH writes each dirty L1D line back to DRAM, then a JMP from
 * a HOT function (sys_getppid, in L1I) triggers SMC so I-fetch at
 * the cave pulls correct code from L2/DRAM.
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>

#include <ps5/kernel.h>

#include "include/util.h"
#include "include/kdlsym.h"
#include "include/hyperstuff.h"
#include "offsets/offsets.h"
#include "kmod_loader.h"

#include "kernel_module/kmod.h"

/* Module layout offsets (auto-generated values in kmod_offsets.h) */
#define KMOD_OFF_CONFIG           0x000
#define KMOD_OFF_KEKCALL_ENTRY    0x100
#define KMOD_OFF_ISLOADABLE2_ENTRY 0x125
#define KMOD_OFF_MAILBOX_ENTRY    0x176
#define KMOD_OFF_WIRE_FLAG_ENTRY  0x1f0
#include "kernel_module/kmod_offsets.h"

/* Config struct field offsets  -  must match kmod.c struct kmod_config */
#define CFG_KTEXT_BASE       0x00
#define CFG_ALLPROC          0x08
#define CFG_SYSENT_BASE      0x10
#define CFG_ORIG_GETPPID     0x18
#define CFG_ORIG_ISLOADABLE2 0x20
#define CFG_DMAP_BASE        0x28
#define CFG_MAILBOX_TRAMP    0x30
#define CFG_LR_VERIFY_HDR    0x38
#define CFG_LR_LOAD_SEGMENT  0x40
#define CFG_LR_DECRYPT_SELF  0x48
#define CFG_LR_DECRYPT_MULTI 0x50
#define CFG_LR_NPDRM_5      0x58
#define CFG_LR_NPDRM_6      0x60
#define CFG_MINI_SYSCORE_HDR 0x68
#define CFG_ISLOADABLE2_TRAMP 0x70
#define CFG_SELF_HEADER_BASE 0x78
#define CFG_KERN_PRINTF      0x80

/*
 * Hook size: 6 bytes = E9 rel32 + NOP, aligned to the first clean
 * instruction boundary (push rbp; mov rbp, rsp; push rNN = 6 bytes
 * on both isLoadable2 and mailbox).  The rel32 JMP reaches the
 * .text cave easily (within ±2 GB).
 */
#define HOOK_PATCH_SIZE  6
#define TRAMPOLINE_SIZE  (HOOK_PATCH_SIZE + 6)

static uint64_t resolve_dmap_base(void)
{
    uint64_t dmpml4i = kread32(ktext(OFF_DMPML4I));
    uint64_t dmpdpi  = kread32(ktext(OFF_DMPDPI));
    return (dmpml4i << 39) | (dmpdpi << 30) | 0xFFFF800000000000ULL;
}

static void install_jmp_hook(uint64_t target_func, uint64_t hook_addr,
                             uint8_t *saved_prologue)
{
    kread(target_func, saved_prologue, HOOK_PATCH_SIZE);

    int32_t rel = (int32_t)((int64_t)hook_addr - (int64_t)(target_func + 5));
    uint8_t patch[HOOK_PATCH_SIZE];
    patch[0] = 0xE9;
    memcpy(patch + 1, &rel, 4);
    patch[5] = 0x90;

    kwrite(target_func, patch, HOOK_PATCH_SIZE);
}

static uint64_t build_trampoline(uint64_t tramp_addr,
                                 const uint8_t *saved_prologue,
                                 uint64_t original_func)
{
    uint8_t tramp[TRAMPOLINE_SIZE];

    memcpy(tramp, saved_prologue, HOOK_PATCH_SIZE);

    uint64_t resume_addr = original_func + HOOK_PATCH_SIZE;
    tramp[HOOK_PATCH_SIZE + 0] = 0xFF;
    tramp[HOOK_PATCH_SIZE + 1] = 0x25;
    tramp[HOOK_PATCH_SIZE + 2] = 0x00;
    tramp[HOOK_PATCH_SIZE + 3] = 0x00;
    tramp[HOOK_PATCH_SIZE + 4] = 0x00;
    tramp[HOOK_PATCH_SIZE + 5] = 0x00;

    kwrite(tramp_addr, tramp, TRAMPOLINE_SIZE);
    kwrite(tramp_addr + TRAMPOLINE_SIZE, &resume_addr, 8);

    return tramp_addr;
}

int kmod_load_and_install(void)
{
    uint64_t ktext_base = KERNEL_ADDRESS_TEXT_BASE;
    uint64_t mod_base = ktext(OFF_TEXT_CAVE);

    printf("[+] Loading kernel module (%u bytes) at 0x%lx (.text cave)\n",
           kmod_bin_len, (unsigned long)mod_base);

    /* Step 1: Copy module binary to .text cave (-> L1D dirty).
       Write in 4KB chunks  -  FreeBSD pipe_write switches to direct-write
       mode above PIPE_MINDIRECT (8KB), bypassing our buffer redirection. */
    {
        const uint8_t *src = kmod_bin;
        uint64_t dst = mod_base;
        size_t remaining = kmod_bin_len;
        while (remaining > 0) {
            size_t chunk = remaining > 4096 ? 4096 : remaining;
            kwrite(dst, src, chunk);
            dst += chunk;
            src += chunk;
            remaining -= chunk;
        }
    }
    printf("[D] step 1: %u bytes written to cave\n", kmod_bin_len);

    /* Step 2: Resolve runtime values */
    uint64_t sysent_base = kdlsym_sysent();
    uint64_t allproc = kdlsym_allproc();
    uint64_t dmap_base = resolve_dmap_base();
    uint64_t pfn_base = kread64(ktext(OFF_SBL_PFN_BASE));
    uint64_t self_header_base = dmap_base + pfn_base;

    uint64_t getppid_entry = sysent_base + SYS_getppid * SYSENT_SIZE;
    uint64_t orig_h = kread64(getppid_entry + SYSENT_SY_CALL);

    /* Decode sys_getppid: if it starts with E9 (JMP rel32 trampoline),
       compute the actual implementation address for KEKCALL passthrough.
       Confirmed on hardware: sys_getppid starts with E9 xx xx xx xx. */
    uint8_t orig_h_bytes[HOOK_PATCH_SIZE];
    kread(orig_h, orig_h_bytes, sizeof(orig_h_bytes));

    uint64_t real_getppid_impl;
    if (orig_h_bytes[0] == 0xE9) {
        int32_t rel;
        memcpy(&rel, &orig_h_bytes[1], 4);
        real_getppid_impl = orig_h + 5 + (int64_t)rel;
        printf("[D] sys_getppid: JMP tramp -> impl 0x%lx\n",
               (unsigned long)real_getppid_impl);
    } else {
        real_getppid_impl = orig_h;
        printf("[D] sys_getppid: direct at 0x%lx\n",
               (unsigned long)orig_h);
    }

    uint64_t isloadable2_func = ktext(OFF_SCESBLAUTHMGRSM_ISLOADABLE2);
    uint8_t orig_il2_prologue[HOOK_PATCH_SIZE];
    kread(isloadable2_func, orig_il2_prologue, HOOK_PATCH_SIZE);

    uint64_t mailbox_func = ktext(OFF_SCESBLSERVICEMAILBOX);
    uint8_t orig_mbox_prologue[HOOK_PATCH_SIZE];
    kread(mailbox_func, orig_mbox_prologue, HOOK_PATCH_SIZE);

    uint64_t mini_syscore = ktext(OFF_MINI_SYSCORE_HEADER);

    printf("[+]   ktext_base  = 0x%lx\n", (unsigned long)ktext_base);
    printf("[+]   allproc     = 0x%lx\n", (unsigned long)allproc);
    printf("[+]   sysent      = 0x%lx\n", (unsigned long)sysent_base);
    printf("[+]   dmap_base   = 0x%lx\n", (unsigned long)dmap_base);
    printf("[+]   pfn_base    = 0x%lx\n", (unsigned long)pfn_base);
    printf("[+]   shdr_base   = 0x%lx\n", (unsigned long)self_header_base);
    printf("[+]   orig_h      = 0x%lx\n", (unsigned long)orig_h);

    /* Step 3: Build trampolines (past the module binary, still in cave) */
    uint64_t tramp_area = mod_base + ((kmod_bin_len + 0xFF) & ~0xFFULL);

    uint64_t mbox_tramp = build_trampoline(tramp_area,
                                           orig_mbox_prologue, mailbox_func);

    uint64_t il2_tramp_area = tramp_area + TRAMPOLINE_SIZE + 8;
    uint64_t il2_tramp = build_trampoline(il2_tramp_area,
                                          orig_il2_prologue, isloadable2_func);

    uint64_t cave_end = il2_tramp_area + TRAMPOLINE_SIZE + 8;
    printf("[D] step 3: trampolines at 0x%lx, 0x%lx\n",
           (unsigned long)mbox_tramp, (unsigned long)il2_tramp);

    /* Step 4: Fill the config block at module offset 0 */
    uint64_t cfg = mod_base + KMOD_OFF_CONFIG;

    kwrite64(cfg + CFG_KTEXT_BASE,        ktext_base);
    kwrite64(cfg + CFG_ALLPROC,           allproc);
    kwrite64(cfg + CFG_SYSENT_BASE,       sysent_base);
    kwrite64(cfg + CFG_ORIG_GETPPID,      real_getppid_impl);
    kwrite64(cfg + CFG_ORIG_ISLOADABLE2,  isloadable2_func);
    kwrite64(cfg + CFG_DMAP_BASE,         dmap_base);
    kwrite64(cfg + CFG_MAILBOX_TRAMP,     mbox_tramp);
    kwrite64(cfg + CFG_ISLOADABLE2_TRAMP, il2_tramp);
    kwrite64(cfg + CFG_LR_VERIFY_HDR,     ktext(OFF_MAILBOX_LR_VERIFY_HEADER));
    kwrite64(cfg + CFG_LR_LOAD_SEGMENT,   ktext(OFF_MAILBOX_LR_LOAD_SELF_SEGMENT));
    kwrite64(cfg + CFG_LR_DECRYPT_SELF,   ktext(OFF_MAILBOX_LR_DECRYPT_SELF_BLOCK));
    kwrite64(cfg + CFG_LR_DECRYPT_MULTI,  ktext(OFF_MAILBOX_LR_DECRYPT_MULTIPLE_SELF_BLOCKS));
    kwrite64(cfg + CFG_LR_NPDRM_5,       ktext(OFF_MAILBOX_LR_NPDRM_CMD_5));
    kwrite64(cfg + CFG_LR_NPDRM_6,       ktext(OFF_MAILBOX_LR_NPDRM_CMD_6));
    kwrite64(cfg + CFG_MINI_SYSCORE_HDR,  mini_syscore);
    kwrite64(cfg + CFG_SELF_HEADER_BASE, self_header_base);
    kwrite64(cfg + CFG_KERN_PRINTF,      ktext(OFF_PRINTF));
    printf("[D] step 4: config done\n");

    /* Step 5: Write .data globals in the module (before CLFLUSH!) */
    kwrite64(mod_base + KMOD_OFF_MAILBOX_RESUME, mbox_tramp);
    kwrite64(mod_base + KMOD_OFF_ISLOADABLE2_RESUME, il2_tramp);
    kwrite64(mod_base + KMOD_OFF_ASLR_CONTINUATION,
             ktext(OFF_ASLR_CONTINUATION));
    printf("[D] step 5: .data globals done\n");

    /* Step 6: Install .text JMP hooks BEFORE CLFLUSH.
       kwrite deposits each hook in L1D.  CLFLUSH (step 7) will push
       them to DRAM so all cores see the patched code on I-fetch. */
#if HYPERSTUFF_STAGE >= 2
#if HOOK_ENABLE_ISLOADABLE2
    {
        uint64_t il2_handler = mod_base + KMOD_OFF_ISLOADABLE2_ENTRY;
        uint8_t il2_save[HOOK_PATCH_SIZE];
        install_jmp_hook(isloadable2_func, il2_handler, il2_save);
        printf("[+] isLoadable2 hook at 0x%lx\n",
               (unsigned long)isloadable2_func);
    }
#else
    printf("[D] isLoadable2 hook DISABLED (diagnostic)\n");
#endif
#if HOOK_ENABLE_MAILBOX
    {
        uint64_t mbox_handler = mod_base + KMOD_OFF_MAILBOX_ENTRY;
        uint8_t mb_save[HOOK_PATCH_SIZE];
        install_jmp_hook(mailbox_func, mbox_handler, mb_save);
        printf("[+] Mailbox hook at 0x%lx\n",
               (unsigned long)mailbox_func);
    }
#else
    printf("[D] Mailbox hook DISABLED (diagnostic)\n");
#endif
#if HOOK_ENABLE_WIRE_FLAG
    {
        uint64_t aslr_site = ktext(OFF_ASLR_RANDOMIZE);
        uint64_t wire_entry = mod_base + KMOD_OFF_WIRE_FLAG_ENTRY;

        int32_t rel = (int32_t)((int64_t)wire_entry - (int64_t)(aslr_site + 5));
        uint8_t patch[OFF_ASLR_PATCH_SIZE];
        patch[0] = 0xE9;
        memcpy(patch + 1, &rel, 4);
        memset(patch + 5, 0x90, OFF_ASLR_PATCH_SIZE - 5);

        kwrite(aslr_site, patch, OFF_ASLR_PATCH_SIZE);
        printf("[+] Wire flag hook at 0x%lx -> 0x%lx\n",
               (unsigned long)aslr_site, (unsigned long)wire_entry);
    }
#else
    printf("[D] Wire flag hook DISABLED (diagnostic)\n");
#endif
#endif

    /* Step 7: CLFLUSH  -  flush ALL dirty L1D cache lines to DRAM.
       Covers: (a) the entire .text cave (module + trampolines),
               (b) every .text hook site (isLoadable2, mailbox,
                   wire_flag, mprotect NOP).

       Without CLFLUSH, dirty L1D lines are invisible to I-fetch on
       other cores (AMD Zen 2: I-fetch path is L1I->L2->DRAM, does NOT
       read L1D).  CLFLUSH writes each dirty line back to DRAM and
       invalidates it in ALL caches, so I-fetch from any core sees
       the correct code.

       Vehicle: patch sys_getppid (HOT, in L1I after warmup call) with
       a CLFLUSH stub, call getppid() to execute it.  NO SLEEP between
       kwrite and getppid  -  the stub must execute while orig_h is still
       in L1I (each getppid() re-warms L1I for the next iteration's
       SMC trigger). */
    {
        getppid();
        sceKernelUsleep(50000);

        uint8_t hot_save[16];
        kread(orig_h, hot_save, sizeof(hot_save));

        /* Build list of addresses to CLFLUSH: cave + hook sites */
        uint64_t total_len = cave_end - mod_base;
        uint64_t n_cave_lines = (total_len + 63) / 64;

        /* Hook site addresses (each needs 1 cache line CLFLUSHed) */
        uint64_t hook_addrs[4];
        int n_hooks = 0;
#if HYPERSTUFF_STAGE >= 2
#if HOOK_ENABLE_ISLOADABLE2
        hook_addrs[n_hooks++] = isloadable2_func & ~63ULL;
#endif
#if HOOK_ENABLE_MAILBOX
        hook_addrs[n_hooks++] = mailbox_func & ~63ULL;
#endif
#if HOOK_ENABLE_WIRE_FLAG
        hook_addrs[n_hooks++] = ktext(OFF_ASLR_RANDOMIZE) & ~63ULL;
#endif
#endif
        hook_addrs[n_hooks++] = ktext(OFF_MPROTECT_CHECK) & ~63ULL;

        uint64_t n_total = n_cave_lines + (uint64_t)n_hooks;
        printf("[D] step 7: CLFLUSH %lu cave + %d hook lines\n",
               (unsigned long)n_cave_lines, n_hooks);

        for (uint64_t i = 0; i < n_total; i++) {
            uint64_t line_addr;
            if (i < n_cave_lines)
                line_addr = mod_base + i * 64;
            else
                line_addr = hook_addrs[i - n_cave_lines];

            uint8_t clf[16] = {
                0x48, 0xBF,
                0, 0, 0, 0, 0, 0, 0, 0,
                0x0F, 0xAE, 0x3F,
                0x31, 0xC0,
                0xC3
            };
            memcpy(&clf[2], &line_addr, 8);
            kwrite(orig_h, clf, sizeof(clf));
            getppid();
        }

        kwrite(orig_h, hot_save, sizeof(hot_save));
        printf("[D] step 7: CLFLUSH done\n");
    }

    /* Step 8: WB verify  -  spot-check DRAM at entry point. */
    {
        uint8_t vbuf[16];
        kread(mod_base + KMOD_OFF_KEKCALL_ENTRY, vbuf, 16);
        if (memcmp(vbuf, kmod_bin + KMOD_OFF_KEKCALL_ENTRY, 16) != 0) {
            printf("[!] WB verify MISMATCH at kekcall_entry  -  aborting\n");
            return -1;
        }
        printf("[+] WB verify kekcall_entry: MATCH\n");
    }

    /* Step 9: Install KEKCALL  -  JMP from sys_getppid to kekcall_entry.
       This is the LAST kwrite to orig_h.  orig_h is HOT in L1I from
       the CLFLUSH loop's getppid() calls -> kwrite triggers AMD SMC ->
       pipeline flush -> I-cache invalidated.  I-fetch at kekcall_entry
       hits DRAM (just CLFLUSHed). */
    {
        uint64_t kekcall = mod_base + KMOD_OFF_KEKCALL_ENTRY;
        int32_t kek_rel = (int32_t)((int64_t)kekcall
                                  - (int64_t)(orig_h + 5));
        uint8_t jmp_patch[5];
        jmp_patch[0] = 0xE9;
        memcpy(&jmp_patch[1], &kek_rel, 4);
        kwrite(orig_h, jmp_patch, sizeof(jmp_patch));
        printf("[+] KEKCALL: sys_getppid -> 0x%lx (JMP rel32)\n",
               (unsigned long)kekcall);
    }

#if HYPERSTUFF_STAGE >= 2
    printf("[+] Kernel module: KEKCALL + FSELF + NPDRM + wire_flag active\n");
#else
    printf("[+] Kernel module: KEKCALL active (stage %d)\n",
           HYPERSTUFF_STAGE);
#endif
    return 0;
}
