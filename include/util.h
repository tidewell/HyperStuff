/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stdint.h>
#include <stddef.h>

typedef struct notify_request {
    char useless1[45];
    char message[3075];
} notify_request_t;

int sceKernelGetCurrentCpu(void);
int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);
int sceKernelSleep(int secs);
int sceKernelUsleep(int usecs);
int sceKernelDebugOutText(int channel, const char *text);
int sceKernelGetMainSocId(void);

int kread(uint64_t kaddr, void *dst, size_t len);
uint32_t kread32(uint64_t kaddr);
uint64_t kread64(uint64_t kaddr);
int kwrite(uint64_t kaddr, const void *src, size_t len);
void kwrite32(uint64_t kaddr, uint32_t val);
void kwrite64(uint64_t kaddr, uint64_t val);

/* IOMMU write path  -  bypasses CPU page table write checks */
int kwrite_iommu(uint64_t kaddr, const void *src, size_t len);
void kwrite64_iommu(uint64_t kaddr, uint64_t val);

int pin_to_core(int num);
int get_cpu_core(void);
void notifyf(const char *fmt, ...);
void klog(const char *fmt, ...);
