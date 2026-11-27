/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stdint.h>

struct Rif {
    uint32_t magic;
    uint16_t version;
    uint16_t unk06;
    uint64_t psnid;
    uint64_t startTimestamp;
    uint64_t endTimestamp;
    uint8_t  contentId[0x30];
    uint16_t type;
    uint16_t drmType;
    uint16_t contentType;
    uint16_t skuFlag;
    uint64_t extraFlags;
    uint32_t unk60;
    uint32_t unk64;
    uint32_t unk68;
    uint32_t unk6C;
    uint32_t unk70;
    uint32_t unk74;
    uint32_t unk78;
    uint32_t unk7C;
    uint8_t  unk80[0x10];
    uint8_t  unk90[0x1B0];
    uint8_t  discKey[0x20];
    uint8_t  rifIv[0x10];
    uint8_t  rifSecret[0x90];
    uint8_t  rifSignature[0x100];
};

struct RifOutput {
    uint32_t version;
    uint32_t unk04;
    uint64_t psnid;
    uint64_t startTimestamp;
    uint64_t endTimestamp;
    uint64_t extraFlags;
    uint32_t type;
    uint32_t contentType;
    uint32_t skuFlag;
    uint32_t unk34;
    uint32_t unk38;
    uint32_t unk3C;
    uint32_t unk40;
    uint32_t unk44;
    uint8_t  contentId[0x30];
    uint8_t  rifIv[0x10];
    uint32_t unk88;
    uint32_t unk8C;
    uint32_t unk90;
    uint32_t unk94;
    uint8_t  unk98[0x10];
};

struct NpDrmCmd5 {
    uint32_t cmd;
    uint32_t res;
    uint64_t rif_pa;
    uint32_t unk10;
};

struct NpDrmCmd6 {
    uint32_t cmd;
    uint32_t res;
    uint64_t rif_pa;
    uint8_t  unk10[0x10];
    uint8_t  unk20[0x10];
    uint32_t unk30;
};

int npdrm_install(void);
