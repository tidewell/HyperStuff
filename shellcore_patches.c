/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/sysctl.h>

#include <ps5/kernel.h>

#include "include/util.h"
#include "include/kdlsym.h"
#include "include/hyperstuff.h"
#include "offsets/offsets.h"
#include "shellcore_patches.h"
#include "shellcore_patches/patches.h"

static pid_t find_pid_by_substr(const char *needle)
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

static pid_t find_shellcore_pid(void)
{
    static const char *names[] = {
        "SceShellCore", "ShellCore", "SceSysCore",
        "shellcore", "sceShellCore", NULL
    };

    for (int i = 0; names[i]; i++) {
        pid_t pid = find_pid_by_substr(names[i]);
        if (pid > 0) {
            printf("[+] Found ShellCore: PID %d (matched '%s')\n", pid, names[i]);
            return pid;
        }
    }

    printf("[!] ShellCore not found\n");
    return -1;
}

static uint64_t sc_get_cr3_and_dmap(pid_t pid, uint64_t *dmap_out)
{
    uint64_t proc = kernel_get_proc(pid);
    if (!proc) return 0;

    uint64_t vmspace = kread64(proc + OFF_PROC_P_VMSPACE);
    if (!vmspace) return 0;

    uint64_t pmap = vmspace + 0x2E8;
    uint64_t pm_pml4 = kread64(pmap + 0x20);
    uint64_t pm_cr3 = kread64(pmap + 0x28);

    if (dmap_out)
        *dmap_out = pm_pml4 - pm_cr3;
    return pm_cr3;
}

static uint64_t sc_virt2phys(uint64_t addr, uint64_t dmap, uint64_t pml)
{
    pml &= ~0xFFFULL;

    for (int i = 39; i >= 12; i -= 9) {
        uint64_t idx = (addr >> i) & 0x1FF;
        uint64_t entry = kread64(dmap + pml + idx * 8);

        if (!(entry & 1))
            return (uint64_t)-1;

        if ((entry & 0x80) || i == 12) {
            uint64_t mask = (1ULL << i) - 1;
            return (entry & ((1ULL << 52) - (1ULL << i))) | (addr & mask);
        }
        pml = entry & ~0xFFFULL;
    }
    return (uint64_t)-1;
}

static int sc_phys_copyin(uint64_t vaddr, const void *src, size_t sz,
                          uint64_t dmap, uint64_t cr3)
{
    const uint8_t *p = (const uint8_t *)src;
    while (sz) {
        uint64_t phys = sc_virt2phys(vaddr, dmap, cr3);
        if (phys == (uint64_t)-1)
            return -1;

        uint64_t page_end = (phys | 0xFFF) + 1;
        size_t chunk = page_end - phys;
        if (chunk > sz) chunk = sz;

        kwrite(dmap + phys, p, chunk);

        vaddr += chunk;
        p += chunk;
        sz -= chunk;
    }
    return 0;
}

int shellcore_patches_apply(void)
{
    pid_t sc_pid = find_shellcore_pid();
    if (sc_pid < 0) {
        printf("[!] Cannot apply ShellCore patches: process not found\n");
        return -1;
    }

    intptr_t sc_base = kernel_dynlib_mapbase_addr(sc_pid, 0);
    if (!sc_base) {
        printf("[!] Cannot get ShellCore base address\n");
        return -1;
    }

    uint64_t dmap;
    uint64_t cr3 = sc_get_cr3_and_dmap(sc_pid, &dmap);
    if (!cr3) {
        printf("[!] Cannot get ShellCore CR3/DMAP\n");
        return -1;
    }

    printf("[+] ShellCore base: 0x%lx (PID %d, CR3=0x%lx)\n",
           (unsigned long)sc_base, sc_pid, (unsigned long)cr3);

    int applied = 0, fixed = 0;
    for (size_t i = 0; i < SHELLCORE_PATCH_COUNT; i++) {
        struct shellcore_patch *p = &shellcore_patches_retail[i];
        intptr_t addr = sc_base + p->offset;

        sc_phys_copyin((uint64_t)addr, p->data, p->size, dmap, cr3);

        uint8_t verify[64];
        kernel_proc_copyout(sc_pid, addr, verify, p->size);
        if (memcmp(verify, p->data, p->size) == 0) {
            applied++;
        } else {
            kernel_mprotect(sc_pid, addr & ~0xFFFLL, 0x1000, 7);
            kernel_proc_copyin(sc_pid, p->data, addr, p->size);
            kernel_mprotect(sc_pid, addr & ~0xFFFLL, 0x1000, 5);

            kernel_proc_copyout(sc_pid, addr, verify, p->size);
            if (memcmp(verify, p->data, p->size) == 0) {
                applied++;
                fixed++;
            } else {
                printf("[!] ShellCore patch %zu FAILED at 0x%lx\n",
                       i, (unsigned long)p->offset);
            }
        }
    }

    printf("[+] ShellCore patches: %d/%zu applied (%d via mprotect fallback)\n",
           applied, SHELLCORE_PATCH_COUNT, fixed);

    return 0;
}
