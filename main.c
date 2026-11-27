/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * HyperStuff  -  PS5 homebrew enabler (post-Byepervisor).
 * Replaces kstuff-lite with direct kernel patching.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/iommu.h>

#include "include/util.h"
#include "include/kdlsym.h"
#include "include/hyperstuff.h"
#include "offsets/offsets.h"

#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/mman.h>

#include "verify.h"
#include "syscall_hooks.h"
#include "kmod_loader.h"
#include "kekcall.h"
#include "fself.h"
#include "fpkg.h"
#include "npdrm.h"
#include "shellcore_patches.h"
#include "shellui_patch.h"
#include "loader.h"

int sceSystemStateMgrEnterStandby(void);
extern unsigned long KERNEL_ADDRESS_DMAP_BASE;

static pid_t find_proc_by_name(const char *needle)
{
    int mib[4] = {1, 14, 8, 0};
    size_t buf_size;
    if (sysctl(mib, 4, NULL, &buf_size, NULL, 0))
        return -1;
    uint8_t *buf = malloc(buf_size);
    if (!buf) return -1;
    if (sysctl(mib, 4, buf, &buf_size, NULL, 0)) {
        free(buf);
        return -1;
    }
    pid_t mypid = getpid();
    pid_t found = -1;
    for (size_t off = 0; off < buf_size;) {
        int entry_sz;
        if (buf_size - off < sizeof(entry_sz)) break;
        memcpy(&entry_sz, buf + off, sizeof(entry_sz));
        if (entry_sz < 448 || (size_t)entry_sz > buf_size - off) break;
        pid_t entry_pid;
        memcpy(&entry_pid, buf + off + 72, sizeof(entry_pid));
        const char *entry_name = (const char *)buf + off + 447;
        if (entry_pid != mypid && strstr(entry_name, needle))
            found = entry_pid;
        off += (size_t)entry_sz;
    }
    free(buf);
    return found;
}

/*
 * Build stage:
 *   0 = diagnostic only (read + print, no writes)
 *   1 = KEKCALL only (sysent replacement, no JMP hooks)
 *   2 = + NOP patches + JMP hooks (FSELF/mailbox)
 *   3 = + ShellCore + ShellUI + loader (full)
 */

int main(void)
{
    uint32_t fw;

    setvbuf(stdout, NULL, _IONBF, 0);

    printf("[+] HyperStuff v%s by %s (stage %d)\n",
           HYPERSTUFF_VERSION, HYPERSTUFF_AUTHOR, HYPERSTUFF_STAGE);
    printf("[+] Based on %s (GPL-3.0-or-later)\n", HYPERSTUFF_BASE);

    fw = kernel_get_fw_version();
    printf("[+] Firmware: %x.%02x\n",
           (fw & 0xFF000000) >> 24, (fw & 0x00FF0000) >> 16);

    if ((fw & FW_MASK) != FW_MATCH) {
        printf("[!] Unsupported firmware (expected %s)\n", FW_STRING);
        notifyf("HyperStuff: Unsupported firmware.\nExpected %s, got %x.%02x", FW_STRING,
                (fw >> 24) & 0xff, (fw >> 16) & 0xff);
        return 0;
    }

    /* Full privilege escalation  -  matches elfldr_raise_privileges() */
    printf("[D] elevating privileges...\n");
    {
        pid_t mypid = getpid();
        static const uint8_t caps[16] = {
            0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
            0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
        };

        kernel_set_ucred_authid(mypid, 0x4800000000000007ULL);

        intptr_t rootvnode = kernel_get_root_vnode();
        if (!rootvnode) {
            printf("[!] kernel_get_root_vnode failed\n");
        } else {
            kernel_set_proc_rootdir(mypid, rootvnode);
            kernel_set_proc_jaildir(mypid, 0);
        }

        kernel_set_ucred_uid(mypid, 0);
        kernel_set_ucred_ruid(mypid, 0);
        kernel_set_ucred_svuid(mypid, 0);
        kernel_set_ucred_rgid(mypid, 0);
        kernel_set_ucred_caps(mypid, caps);

        printf("[+] Sandbox escape: authid + rootvnode + uid=0 + caps\n");
    }
    printf("[D] pinning to core 0...\n");

    /* Pin to core 0  -  NX clear + invlpg + execution must stay on same CPU */
    pin_to_core(0);
    printf("[D] pinned to core 0\n");

    /* Step 1: Verify Byepervisor defeated the hypervisor */
    printf("[+] Verifying hypervisor status...\n");
    if (verify_hv_defeated() != 0) {
        printf("[!] HV verification failed, aborting\n");
        return 0;
    }
    printf("[D] verify passed, continuing\n");

#if HYPERSTUFF_STAGE == 0
    /* Diagnostic mode: print addresses, don't patch anything */
    {
        uint64_t kbase = KERNEL_ADDRESS_TEXT_BASE;
        uint64_t cave = kdlsym_data_cave();
        uint64_t sysent = kdlsym_sysent();
        uint64_t allproc = kdlsym_allproc();
        uint64_t cave_pde = 0;

        printf("[D] ktext_base     = 0x%lx\n", (unsigned long)kbase);
        printf("[D] data_cave      = 0x%lx\n", (unsigned long)cave);
        printf("[D] sysent         = 0x%lx\n", (unsigned long)sysent);
        printf("[D] allproc        = 0x%lx\n", (unsigned long)allproc);

        uint64_t getppid_entry = sysent + SYS_getppid * SYSENT_SIZE;
        uint64_t orig_getppid = kread64(getppid_entry + SYSENT_SY_CALL);
        printf("[D] sysent[getppid] = 0x%lx (at 0x%lx)\n",
               (unsigned long)orig_getppid, (unsigned long)getppid_entry);

        uint64_t il2 = kbase + OFF_SCESBLAUTHMGRSM_ISLOADABLE2;
        uint64_t mbox = kbase + OFF_SCESBLSERVICEMAILBOX;
        printf("[D] isLoadable2    = 0x%lx\n", (unsigned long)il2);
        printf("[D] mailbox        = 0x%lx\n", (unsigned long)mbox);

        uint8_t il2_bytes[16], mbox_bytes[16];
        kread(il2, il2_bytes, 16);
        kread(mbox, mbox_bytes, 16);
        printf("[D] il2  prologue: %02x %02x %02x %02x %02x %02x %02x %02x"
               " %02x %02x %02x %02x %02x %02x\n",
               il2_bytes[0], il2_bytes[1], il2_bytes[2], il2_bytes[3],
               il2_bytes[4], il2_bytes[5], il2_bytes[6], il2_bytes[7],
               il2_bytes[8], il2_bytes[9], il2_bytes[10], il2_bytes[11],
               il2_bytes[12], il2_bytes[13]);
        printf("[D] mbox prologue: %02x %02x %02x %02x %02x %02x %02x %02x"
               " %02x %02x %02x %02x %02x %02x\n",
               mbox_bytes[0], mbox_bytes[1], mbox_bytes[2], mbox_bytes[3],
               mbox_bytes[4], mbox_bytes[5], mbox_bytes[6], mbox_bytes[7],
               mbox_bytes[8], mbox_bytes[9], mbox_bytes[10], mbox_bytes[11],
               mbox_bytes[12], mbox_bytes[13]);

        uint64_t mprotect_addr = kbase + OFF_MPROTECT_CHECK;
        uint8_t mp_bytes[8];
        kread(mprotect_addr, mp_bytes, 8);
        printf("[D] mprotect check @ 0x%lx: %02x %02x %02x %02x %02x %02x\n",
               (unsigned long)mprotect_addr,
               mp_bytes[0], mp_bytes[1], mp_bytes[2],
               mp_bytes[3], mp_bytes[4], mp_bytes[5]);

        uint64_t aslr_addr = kbase + OFF_ASLR_RANDOMIZE;
        uint8_t aslr_bytes[8];
        kread(aslr_addr, aslr_bytes, 8);
        printf("[D] ASLR randomize @ 0x%lx: %02x %02x %02x %02x\n",
               (unsigned long)aslr_addr,
               aslr_bytes[0], aslr_bytes[1], aslr_bytes[2],
               aslr_bytes[3]);

        uint64_t mini_sc = kbase + OFF_MINI_SYSCORE_HEADER;
        uint32_t mini_magic = kread32(mini_sc);
        printf("[D] mini_syscore @ 0x%lx: magic=0x%x\n",
               (unsigned long)mini_sc, mini_magic);

        /* PDE check for .text cave via recursive page table mapping */
        {
            uint64_t text_cave_va = kbase + OFF_TEXT_CAVE;
            uint32_t pml4pml4i = kread32(kbase + OFF_PML4PML4I);
            uint64_t pdmap = ((uint64_t)pml4pml4i << 39)
                           | ((uint64_t)pml4pml4i << 30)
                           | 0xFFFF800000000000ULL;

            printf("[D] PML4PML4I = %u (0x%x)\n", pml4pml4i, pml4pml4i);

            /* PDE for .text cave area */
            uint64_t cave_pde_addr = pdmap + 8 * ((text_cave_va >> 21) & 0x7FFFFFFULL);
            cave_pde = kread64(cave_pde_addr);
            printf("[D] .text cave PDE @ 0x%lx = 0x%lx %s %s %s\n",
                   (unsigned long)cave_pde_addr, (unsigned long)cave_pde,
                   (cave_pde & (1ULL << 7)) ? "[2MB]" : "[4KB]",
                   (cave_pde & (1ULL << 1)) ? "[RW]" : "[RO]",
                   (cave_pde & (1ULL << 63)) ? "[NX]" : "[X]");
        }

        /* Write/read test in .text cave (via IOMMU) */
        {
            uint64_t test_base = kbase + OFF_TEXT_CAVE;
            uint8_t orig[64];
            kread(test_base, orig, 64);
            uint8_t pattern[64];
            for (int i = 0; i < 64; i++)
                pattern[i] = (uint8_t)(i ^ 0xAA);
            printf("[D] step 1: IOMMU write 64B\n");
            int wrc = kwrite_iommu(test_base, pattern, 64);
            printf("[D] step 2: readback via text VA\n");
            uint8_t readback[64];
            kread(test_base, readback, 64);
            kwrite_iommu(test_base, orig, 64);
            int match = 1;
            for (int i = 0; i < 64; i++)
                if (readback[i] != pattern[i]) { match = 0; break; }
            printf("[D] iommu write/read 64B: rc=%d %s\n",
                   wrc, match ? "PASS" : "FAIL");
        }

        /* Page attribute diagnostics  -  no writes, no execution */
        sceKernelUsleep(100000);
        printf("[D] dmap_base=0x%lx\n",
               (unsigned long)KERNEL_ADDRESS_DMAP_BASE);
        {
            uint64_t test_addr = kbase + OFF_TEXT_CAVE;
            uint64_t cave_pte = 0;
            int text_rw_x = 0;

            if (cave_pde & (1ULL << 7)) {
                printf("[D] .text: 2MB page, %s %s\n",
                       (cave_pde & 2) ? "RW" : "RO",
                       (cave_pde & (1ULL << 63)) ? "NX" : "X");
                text_rw_x = (cave_pde & 2)
                          && !(cave_pde & (1ULL << 63));
            } else {
                uint64_t pt_phys = cave_pde & 0xFFFFFFFFFF000ULL;
                uint64_t pte_idx = (test_addr >> 12) & 0x1FFULL;
                uint64_t pte_dmap = KERNEL_ADDRESS_DMAP_BASE
                                  + pt_phys + pte_idx * 8;
                printf("[D] PTE addr=0x%lx\n", (unsigned long)pte_dmap);
                sceKernelUsleep(100000);
                cave_pte = kread64(pte_dmap);
                printf("[D] .text PTE=0x%lx %s %s\n",
                       (unsigned long)cave_pte,
                       (cave_pte & 2) ? "[RW]" : "[RO]",
                       (cave_pte & (1ULL << 63)) ? "[NX]" : "[X]");
                text_rw_x = (cave_pte & 2)
                          && !(cave_pte & (1ULL << 63));
            }
            sceKernelUsleep(100000);

            /* Data cave page attributes */
            uint32_t pp = kread32(kbase + OFF_PML4PML4I);
            uint64_t pm = ((uint64_t)pp << 39)
                        | ((uint64_t)pp << 30)
                        | 0xFFFF800000000000ULL;
            uint64_t dc_pde_a = pm
                + 8 * ((cave >> 21) & 0x7FFFFFFULL);
            uint64_t dc_pde = kread64(dc_pde_a);
            printf("[D] dcave PDE=0x%lx %s %s %s\n",
                   (unsigned long)dc_pde,
                   (dc_pde & (1ULL << 7)) ? "[2MB]" : "[4KB]",
                   (dc_pde & 2) ? "[RW]" : "[RO]",
                   (dc_pde & (1ULL << 63)) ? "[NX]" : "[X]");

            if (!(dc_pde & (1ULL << 7))) {
                uint64_t dc_pt = dc_pde & 0xFFFFFFFFFF000ULL;
                uint64_t dc_pi = (cave >> 12) & 0x1FFULL;
                uint64_t dc_pte = kread64(
                    KERNEL_ADDRESS_DMAP_BASE + dc_pt + dc_pi * 8);
                printf("[D] dcave PTE=0x%lx %s %s\n",
                       (unsigned long)dc_pte,
                       (dc_pte & 2) ? "[RW]" : "[RO]",
                       (dc_pte & (1ULL << 63)) ? "[NX]" : "[X]");
            }
            sceKernelUsleep(100000);

            /* Sysent PDE for reference */
            uint64_t sy_pde_a = pm
                + 8 * ((sysent >> 21) & 0x7FFFFFFULL);
            uint64_t sy_pde = kread64(sy_pde_a);
            printf("[D] sysent PDE=0x%lx %s %s %s\n",
                   (unsigned long)sy_pde,
                   (sy_pde & (1ULL << 7)) ? "[2MB]" : "[4KB]",
                   (sy_pde & 2) ? "[RW]" : "[RO]",
                   (sy_pde & (1ULL << 63)) ? "[NX]" : "[X]");

            /* Execution test  -  if .text cave final entry is RW+X */
            if (text_rw_x) {
                pid_t real_ppid = getppid();
                printf("[D] real getppid()=%d\n", real_ppid);
                sceKernelUsleep(100000);

                uint64_t sysent_val = kdlsym_sysent();
                uint64_t gpe = sysent_val + SYS_getppid * SYSENT_SIZE;
                uint64_t orig_h = kread64(gpe + SYSENT_SY_CALL);

                /* Diagnostic: kwrite + readback (populates test_addr cache) */
                uint8_t orig_bytes[16];
                kread(test_addr, orig_bytes, sizeof(orig_bytes));
                uint8_t test_func[] = { 0x31, 0xC0, 0xC3 };
                printf("[D] step 3: kwrite stub to .text VA\n");
                sceKernelUsleep(100000);
                kwrite(test_addr, test_func, sizeof(test_func));
                printf("[D] step 4: readback\n");
                sceKernelUsleep(100000);
                uint8_t rb[16];
                kread(test_addr, rb, sizeof(rb));
                int dm = 1;
                for (int i = 0; i < (int)sizeof(test_func); i++)
                    if (rb[i] != test_func[i]) { dm = 0; break; }
                printf("[D] kwrite readback: %s\n",
                       dm ? "MATCH" : "MISMATCH");
                kwrite(test_addr, orig_bytes, sizeof(orig_bytes));
                sceKernelUsleep(100000);

                /* Safe redirect: getppid -> getpid handler */
                uint64_t gpid_h = kread64(sysent_val + 20 * SYSENT_SIZE +
                                          SYSENT_SY_CALL);
                kwrite64_iommu(gpe + SYSENT_SY_CALL, gpid_h);
                sceKernelUsleep(150000);
                pid_t sr = getppid();
                kwrite64_iommu(gpe + SYSENT_SY_CALL, orig_h);
                pid_t mp = getpid();
                printf("[D] safe redir: getppid()=%d getpid()=%d %s\n",
                       sr, mp, sr == mp ? "REDIR OK" : "STALE");
                sceKernelUsleep(100000);

                /* HOT exec test: patch sys_getppid itself (hot in L1I).
                   AMD SMC only triggers when store address matches
                   an EXISTING L1I line.  test_addr (INT3 cave) was
                   never fetched -> no L1I entry -> no SMC -> stale.
                   sys_getppid WAS just called -> IS in L1I -> SMC fires. */
                pid_t warmup = getppid();
                printf("[D] warmup getppid()=%d\n", warmup);
                sceKernelUsleep(50000);

                uint64_t func_pde_a = pm
                    + 8 * ((orig_h >> 21) & 0x7FFFFFFULL);
                uint64_t func_pde = kread64(func_pde_a);
                int func_rw;
                if (func_pde & (1ULL << 7)) {
                    func_rw = !!(func_pde & 2);
                    printf("[D] getppid PDE=0x%lx [2MB] %s\n",
                           (unsigned long)func_pde,
                           func_rw ? "[RW]" : "[RO]");
                } else {
                    uint64_t fpt = func_pde & 0xFFFFFFFFFF000ULL;
                    uint64_t fpi = (orig_h >> 12) & 0x1FFULL;
                    uint64_t fpte = kread64(
                        KERNEL_ADDRESS_DMAP_BASE + fpt + fpi * 8);
                    func_rw = !!(fpte & 2);
                    printf("[D] getppid PTE=0x%lx [4KB] %s\n",
                           (unsigned long)fpte,
                           func_rw ? "[RW]" : "[RO]");
                }

                if (func_rw) {
                    uint8_t func_orig[16];
                    kread(orig_h, func_orig, sizeof(func_orig));
                    printf("[D] getppid @ 0x%lx: %02x %02x %02x %02x %02x\n",
                           (unsigned long)orig_h,
                           func_orig[0], func_orig[1], func_orig[2],
                           func_orig[3], func_orig[4]);

                    uint8_t stub3[] = { 0x31, 0xC0, 0xC3 };
                    printf("[D] HOT: kwrite stub to sys_getppid\n");
                    kwrite(orig_h, stub3, sizeof(stub3));
                    sceKernelUsleep(50000);

                    pid_t hresult = getppid();

                    kwrite(orig_h, func_orig, sizeof(func_orig));
                    printf("[D] HOT EXEC: getppid()=%d %s\n",
                           hresult,
                           hresult == 0 ? "PASS (SMC works)" : "FAIL");

                    /* CLFLUSH-writeback cold exec (v4).
                       kwrite -> L1D dirty -> CLFLUSH -> dirty
                       writeback to DRAM. Previous IOMMU+CLFLUSH
                       failed because IOMMU bypassed cache (clean
                       line, no writeback). With kwrite the line
                       IS dirty, so CLFLUSH writes it to DRAM.
                       Then I-fetch -> DRAM -> our code. */
                    sceKernelUsleep(100000);
                    printf("[D] --- cold exec v4 (CLF WB) ---\n");

                    printf("[D] cave orig:");
                    for (int oi = 0; oi < 16; oi++)
                        printf(" %02x", orig_bytes[oi]);
                    printf("\n");

                    uint64_t cave_phys;
                    if (cave_pde & (1ULL << 7))
                        cave_phys = (cave_pde & 0xFFFFFFFE00000ULL)
                                  | (test_addr & 0x1FFFFFULL);
                    else
                        cave_phys = (cave_pte & 0xFFFFFFFFFF000ULL)
                                  | (test_addr & 0xFFFULL);
                    printf("[D] phys=0x%lx\n",
                           (unsigned long)cave_phys);

                    /* Step 1: kwrite cave stub -> L1D dirty */
                    uint8_t cave_stub[] = {
                        0xC7, 0x87,
                        0x08, 0x04, 0x00, 0x00,
                        0x37, 0x13, 0x00, 0x00,
                        0x31, 0xC0, 0xC3
                    };
                    kwrite(test_addr, cave_stub,
                           sizeof(cave_stub));

                    uint8_t dcr[16];
                    kread(test_addr, dcr, sizeof(cave_stub));
                    int dcr_ok = 1;
                    for (int i = 0; i < (int)sizeof(cave_stub);
                         i++)
                        if (dcr[i] != cave_stub[i]) {
                            dcr_ok = 0; break;
                        }
                    printf("[D] D-cache: %s\n",
                           dcr_ok ? "MATCH" : "MISMATCH");

                    if (!dcr_ok) {
                        printf("[D] skip\n");
                    } else {
                        /* Step 2: CLFLUSH cave -> dirty L1D
                           written back to DRAM, caches cleared */
                        printf("[D] CLFLUSH cave (WB)\n");
                        uint8_t gp_save2[16];
                        kread(orig_h, gp_save2,
                              sizeof(gp_save2));
                        {
                            uint8_t cfp[16] = {
                                0x48, 0xBF,
                                0,0,0,0,0,0,0,0,
                                0x0F, 0xAE, 0x3F,
                                0x31, 0xC0, 0xC3
                            };
                            uint64_t ta = test_addr;
                            memcpy(&cfp[2], &ta, 8);
                            kwrite(orig_h, cfp, sizeof(cfp));
                            sceKernelUsleep(10000);
                            pid_t fr = getppid();
                            printf("[D] CLF cave: %d\n", fr);
                        }
                        kwrite(orig_h, gp_save2,
                               sizeof(gp_save2));

                        /* Step 3: text-VA readback after CLFLUSH.
                           All caches invalidated -> kread fetches
                           from DRAM through the SAME TLB path
                           I-fetch will use. MATCH = DRAM at our
                           PA has cave_stub. Also primes L2. */
                        uint8_t wb_rb[16];
                        kread(test_addr, wb_rb,
                              sizeof(cave_stub));
                        int wb_ok = 1;
                        for (int i = 0;
                             i < (int)sizeof(cave_stub); i++)
                            if (wb_rb[i] != cave_stub[i]) {
                                wb_ok = 0; break;
                            }
                        printf("[D] WB verify: %s\n",
                               wb_ok ? "MATCH" : "MISMATCH");

                        if (!wb_ok) {
                            printf("[D] skip (WB failed)\n");
                        } else {
                            /* Step 4: JMP from HOT sys_getppid
                               to cave. kwrite -> SMC on HOT addr.
                               No IOMMU sysent modify needed.
                               I-fetch at cave -> L2 (WB verify
                               primed it) or DRAM (CLFLUSH wrote
                               it back). */
                            int32_t joff = (int32_t)(
                                test_addr - (orig_h + 5));
                            uint8_t jp[5];
                            jp[0] = 0xE9;
                            memcpy(&jp[1], &joff, 4);
                            printf("[D] JMP off=%d\n", joff);
                            kwrite(orig_h, jp, sizeof(jp));

                            pid_t cold = getppid();
                            printf("[D] COLD EXEC: %d "
                                   "(expect 4919) %s\n",
                                   cold,
                                   cold == 0x1337
                                       ? "PASS!" : "FAIL");

                            /* Restore sys_getppid */
                            kwrite(orig_h, gp_save2,
                                   sizeof(gp_save2));
                            sceKernelUsleep(100000);
                        }
                    }

                    /* Restore cave */
                    kwrite(test_addr, orig_bytes,
                           sizeof(orig_bytes));
                } else {
                    printf("[D] sys_getppid page RO  -  hot test skipped\n");
                }
            } else {
                printf("[D] not RW+X  -  exec test skipped\n");
            }
        }

        notifyf("HyperStuff DIAG\nHV OK, stage 0\nCheck klog");
        printf("[+] Diagnostic complete, no patches applied\n");
    }
    return 0;
#endif

#if HYPERSTUFF_STAGE >= 1
    /* Guard: prevent double-load (overwriting running hooks -> panic) */
    {
        uint64_t cave = KERNEL_ADDRESS_TEXT_BASE + OFF_TEXT_CAVE;
        uint64_t cave_val = kread64(cave);
        if (cave_val != 0 && cave_val != 0xCCCCCCCCCCCCCCCCULL) {
            printf("[!] HyperStuff already loaded (module in .text cave)\n");
            notifyf("HyperStuff already loaded!\nRestart PS5 to reload.");
            return 0;
        }
    }

    /* Guard: detect kstuff running (cannot coexist) */
    {
        pid_t kstuff_pid = find_proc_by_name("kstuff");
        if (kstuff_pid > 0) {
            printf("[!] kstuff detected (PID %d)  -  cannot coexist\n",
                   kstuff_pid);
            notifyf("kstuff detected (PID %d)!\nRestart PS5, then load HyperStuff.",
                    kstuff_pid);
            return 0;
        }
    }

    /* Step 2: Load kernel module (KEKCALL only) */
    printf("[+] Loading kernel module...\n");
    if (kmod_load_and_install() != 0) {
        printf("[!] Kernel module load failed\n");
        notifyf("HyperStuff: kernel module load failed");
        return 0;
    }
    kekcall_install();

    /* Verify KEKCALL handler is alive */
    {
        printf("[+] KEKCALL check...\n");
        sceKernelUsleep(200000);

        pid_t pp = getppid();
        printf("[D] getppid() passthrough = %d\n", pp);

        pid_t pp_before = getppid();
        int64_t magic = kekcall_check();
        printf("[D] KEKCALL check = %ld (expect 0, ppid was %d)\n",
               (long)magic, pp_before);
        if (magic != 0) {
            printf("[!] KEKCALL handler not responding\n");
            notifyf("HyperStuff: KEKCALL check failed (%ld)",
                    (long)magic);
            return 0;
        }
        printf("[+] KEKCALL active\n");
    }
#endif

#if HYPERSTUFF_STAGE >= 2
    /* Step 3: Phase 1  -  Static kernel patches */
    printf("[+] Applying kernel patches...\n");
    if (syscall_hooks_install() != 0) {
        printf("[!] Kernel patches failed\n");
        notifyf("HyperStuff: kernel patches failed");
        return 0;
    }

    fself_install();
    fpkg_install();
    npdrm_install();

    /* Stage 2 tests */
    printf("\n=== Stage 2 Tests ===\n");
    {
        int pass = 0, fail = 0;

        /* Test 1: KEKCALL nr3  -  RDMSR (TSC, MSR 0x10) */
        {
            int64_t tsc = kekcall_rdmsr(0x10);
            printf("[T] RDMSR(TSC): 0x%lx\n", (unsigned long)tsc);
            if (tsc > 0) {
                printf("[T]   PASS  -  TSC value plausible\n");
                pass++;
            } else {
                printf("[T]   FAIL  -  TSC should be > 0\n");
                fail++;
            }
        }

        /* Test 2: mprotect RWX (patch removes the kernel check) */
        {
            void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p == MAP_FAILED) {
                printf("[T] mprotect RWX: mmap failed\n");
                fail++;
            } else {
                int r = mprotect(p, 4096,
                                 PROT_READ | PROT_WRITE | PROT_EXEC);
                printf("[T] mprotect RWX: %s (ret=%d)\n",
                       r == 0 ? "PASS" : "FAIL", r);
                if (r == 0) pass++; else fail++;
                munmap(p, 4096);
            }
        }

        /* Test 3: KEKCALL nr1  -  debug reg copyout (should return 0) */
        {
            int64_t ret;
            __asm__ volatile (
                "movabs $0x0000000100000027, %%rax\n\t"
                "syscall"
                : "=a" (ret)
                :
                : "rcx", "r11", "memory"
            );
            printf("[T] KEKCALL nr1 (dbg copyout): ret=%ld\n", (long)ret);
            if (ret == 0) {
                printf("[T]   PASS\n");
                pass++;
            } else {
                printf("[T]   FAIL  -  expected 0\n");
                fail++;
            }
        }

        /* Test 4: KEKCALL nr6  -  shared area snapshot (stub, expect ENOSYS) */
        {
            int64_t ret;
            __asm__ volatile (
                "movabs $0x0000000600000027, %%rax\n\t"
                "syscall"
                : "=a" (ret)
                :
                : "rcx", "r11", "memory"
            );
            printf("[T] KEKCALL nr6 (stub): ret=%ld (expect 78/ENOSYS)\n",
                   (long)ret);
            if (ret == 78) {
                printf("[T]   PASS\n");
                pass++;
            } else {
                printf("[T]   FAIL\n");
                fail++;
            }
        }

        printf("=== Results: %d pass, %d fail ===\n\n", pass, fail);
    }
#endif

#if HYPERSTUFF_STAGE >= 3
    /* Step 4: Phase 4  -  ShellCore patches */
    printf("[+] Applying ShellCore patches...\n");
    shellcore_patches_apply();

    /* Step 5: ShellUI trophy patch */
    printf("[+] Starting ShellUI trophy patch...\n");
    shellui_trophy_patch_start();

    /* Step 6: Loader (SQLite triggers, kstuff-lite blocking) */
    printf("[+] Starting loader...\n");
    loader_start();
#endif

    notifyf("HyperStuff loaded!\nVersion %s by %s\n"
            "PlayStation 5 FW %x.%02x",
            HYPERSTUFF_VERSION, HYPERSTUFF_AUTHOR,
            (fw >> 24) & 0xff, (fw >> 16) & 0xff);
    printf("[+] HyperStuff loaded (stage %d)\n", HYPERSTUFF_STAGE);

    return 0;
}
