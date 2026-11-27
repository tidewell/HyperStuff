/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * ShellUI trophy patch.
 *
 * Monitors SceSysCore for child process execs via kqueue.
 * When SceShellUI (NPXS40087) launches, patches:
 *   sceNpTrophySystemIsServerAvailable -> always returns false
 *   sceNpTrophy2SystemIsServerAvailable -> always returns false
 *
 * This lets activated accounts open the trophies menu while connected.
 * Re-patches on ShellUI restart.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/event.h>
#include <sys/user.h>

#include <ps5/kernel.h>

#include "include/util.h"
#include "include/kdlsym.h"
#include "include/hyperstuff.h"
#include "offsets/offsets.h"
#include "shellui_patch.h"

typedef struct app_info {
    uint32_t app_id;
    uint64_t unknown1;
    char title_id[14];
    char unknown2[0x3c];
} app_info_t;

int sceKernelGetAppInfo(pid_t pid, app_info_t *info);

static uint64_t get_proc_cr3_and_dmap(pid_t pid, uint64_t *dmap_out)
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

static uint64_t virt2phys(uint64_t addr, uint64_t dmap, uint64_t pml)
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

static int phys_copyin(uint64_t vaddr, const void *src, size_t sz,
                       uint64_t dmap, uint64_t cr3)
{
    const uint8_t *p = (const uint8_t *)src;
    while (sz) {
        uint64_t phys = virt2phys(vaddr, dmap, cr3);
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

static int patch_shellui(pid_t pid)
{
    uint32_t handle;

    for (int i = 0; i < 60; i++) {
        if (kernel_dynlib_handle(pid, "libSceNpTrophy.sprx", &handle) == 0)
            break;
        usleep(500000);
        if (i == 59) {
            printf("[!] ShellUI: libSceNpTrophy not found\n");
            return -1;
        }
    }

    uint64_t addr1 = kernel_dynlib_resolve(pid, handle, "-qjm2fFE64M");
    if (!addr1) {
        printf("[!] ShellUI: sceNpTrophySystemIsServerAvailable not resolved\n");
        return -1;
    }

    for (int i = 0; i < 60; i++) {
        if (kernel_dynlib_handle(pid, "libSceNpTrophy2.sprx", &handle) == 0)
            break;
        usleep(500000);
        if (i == 59) {
            printf("[!] ShellUI: libSceNpTrophy2 not found\n");
            return -1;
        }
    }

    uint64_t addr2 = kernel_dynlib_resolve(pid, handle, "7xSkVM0yhV0");
    if (!addr2) {
        printf("[!] ShellUI: sceNpTrophy2SystemIsServerAvailable not resolved\n");
        return -1;
    }

    uint64_t dmap;
    uint64_t cr3 = get_proc_cr3_and_dmap(pid, &dmap);
    if (!cr3) {
        printf("[!] ShellUI: failed to get process CR3\n");
        return -1;
    }

    /* mov byte ptr [rdi], 0; xor eax, eax; ret */
    const uint8_t patch[] = { 0xC6, 0x07, 0x00, 0x31, 0xC0, 0xC3 };

    if (phys_copyin(addr1, patch, sizeof(patch), dmap, cr3)) {
        printf("[!] ShellUI: trophy1 patch failed\n");
        return -1;
    }

    if (phys_copyin(addr2, patch, sizeof(patch), dmap, cr3)) {
        printf("[!] ShellUI: trophy2 patch failed\n");
        return -1;
    }

    printf("[+] ShellUI trophy patch applied (PID %d)\n", pid);
    return 0;
}

static pid_t find_pid_by_name(const char *name)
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
    size_t name_len = strlen(name);

    for (size_t off = 0; off < buf_size;) {
        int entry_sz;
        if (buf_size - off < sizeof(entry_sz)) break;
        memcpy(&entry_sz, buf + off, sizeof(entry_sz));
        if (entry_sz < 448 || (size_t)entry_sz > buf_size - off) break;

        pid_t entry_pid;
        memcpy(&entry_pid, buf + off + 72, sizeof(entry_pid));
        const char *entry_name = (const char *)buf + off + 447;

        if (entry_pid != mypid &&
            strnlen(entry_name, name_len + 1) == name_len &&
            memcmp(name, entry_name, name_len) == 0)
            found = entry_pid;

        off += (size_t)entry_sz;
    }

    free(buf);
    return found;
}

static void *shellui_thread_fn(void *arg)
{
    (void)arg;
    pid_t patched_pid = -1;
    pid_t syscore_pid = -1;
    int kq = -1;

    while (1) {
        if (kq < 0) {
            kq = kqueue();
            if (kq < 0) { sleep(1); continue; }
        }

        if (syscore_pid < 0) {
            syscore_pid = find_pid_by_name("SceSysCore.elf");
            if (syscore_pid < 0) {
                pid_t ui = find_pid_by_name("SceShellUI");
                if (ui > 0 && ui != patched_pid) {
                    if (patch_shellui(ui) == 0)
                        patched_pid = ui;
                }
                sleep(1);
                continue;
            }

            struct kevent kev;
            EV_SET(&kev, syscore_pid, EVFILT_PROC,
                   EV_ADD | EV_ENABLE | EV_CLEAR,
                   NOTE_FORK | NOTE_EXEC | NOTE_TRACK | NOTE_EXIT,
                   0, NULL);
            if (kevent(kq, &kev, 1, NULL, 0, NULL) < 0) {
                close(kq); kq = -1;
                syscore_pid = -1;
                sleep(1);
                continue;
            }

            pid_t ui = find_pid_by_name("SceShellUI");
            if (ui > 0 && ui != patched_pid) {
                if (patch_shellui(ui) == 0)
                    patched_pid = ui;
            }
        }

        struct kevent event;
        struct timespec timeout = {2, 0};
        int nev = kevent(kq, NULL, 0, &event, 1, &timeout);
        if (nev < 0) {
            if (errno == EINTR) continue;
            close(kq); kq = -1;
            syscore_pid = -1;
            sleep(1);
            continue;
        }

        if (nev == 0) continue;

        if (event.flags & EV_ERROR) {
            close(kq); kq = -1;
            syscore_pid = -1;
            sleep(1);
            continue;
        }

        if (event.ident == (uintptr_t)syscore_pid &&
            (event.fflags & NOTE_EXIT)) {
            close(kq); kq = -1;
            syscore_pid = -1;
            patched_pid = -1;
            continue;
        }

        if (event.fflags & NOTE_TRACKERR) {
            close(kq); kq = -1;
            syscore_pid = -1;
            continue;
        }

        if (!(event.fflags & NOTE_EXEC))
            continue;

        pid_t new_pid = event.ident;
        app_info_t appinfo;
        if (sceKernelGetAppInfo(new_pid, &appinfo))
            continue;

        if (strncmp(appinfo.title_id, "NPXS40087",
                    sizeof(appinfo.title_id)) == 0) {
            if (patch_shellui(new_pid) == 0)
                patched_pid = new_pid;
        }
    }

    return NULL;
}

int shellui_trophy_patch_start(void)
{
    pthread_t thr;
    if (pthread_create(&thr, NULL, shellui_thread_fn, NULL) != 0) {
        printf("[!] ShellUI trophy patch thread creation failed\n");
        return -1;
    }
    pthread_detach(thr);
    printf("[+] ShellUI trophy patch thread started\n");
    return 0;
}
