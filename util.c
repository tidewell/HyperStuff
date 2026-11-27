/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <sys/types.h>
#include <sys/cpuset.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/iommu.h>

#include "util.h"

int kread(uint64_t kaddr, void *dst, size_t len)
{
    kernel_copyout(kaddr, dst, len);
    return 0;
}

int kwrite(uint64_t kaddr, const void *src, size_t len)
{
    kernel_copyin(src, kaddr, len);
    return 0;
}

uint32_t kread32(uint64_t kaddr)
{
    uint32_t v;
    kread(kaddr, &v, sizeof(v));
    return v;
}

uint64_t kread64(uint64_t kaddr)
{
    uint64_t v;
    kread(kaddr, &v, sizeof(v));
    return v;
}

void kwrite32(uint64_t kaddr, uint32_t val)
{
    kwrite(kaddr, &val, sizeof(val));
}

void kwrite64(uint64_t kaddr, uint64_t val)
{
    kwrite(kaddr, &val, sizeof(val));
}

int kwrite_iommu(uint64_t kaddr, const void *src, size_t len)
{
    return kernel_iommu_copyin(src, kaddr, len);
}

void kwrite64_iommu(uint64_t kaddr, uint64_t val)
{
    kernel_iommu_copyin(&val, kaddr, sizeof(val));
}

int pin_to_core(int num)
{
    uint64_t mask[2] = {};
    cpusetid_t new_id;

    if (cpuset(&new_id))
        return 1;

    mask[0] = 0xFFFF;
    mask[1] = 0;
    cpuset_setaffinity(3, 3, new_id, 8, (const cpuset_t *)mask);

    mask[0] = 1 << (15 - num);
    mask[1] = 0;
    return cpuset_setaffinity(3, 1, -1, 0x10, (const cpuset_t *)mask);
}

int get_cpu_core(void)
{
    return sceKernelGetCurrentCpu();
}

void notifyf(const char *fmt, ...)
{
    notify_request_t req;
    bzero(&req, sizeof req);
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(req.message, sizeof req.message, fmt, ap);
    va_end(ap);
    sceKernelSendNotificationRequest(0, &req, sizeof req, 0);
}

void klog(const char *fmt, ...)
{
    char buffer[512];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);
    sceKernelDebugOutText(0, buffer);
}
