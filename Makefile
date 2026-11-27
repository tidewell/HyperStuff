# Copyright (C) 2026 tidewell
# Based on kstuff-lite
# SPDX-License-Identifier: GPL-3.0-or-later

PS5_HOST ?= ps5
PS5_PORT ?= 9021
FW       ?= 1140

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

ELF := hyperstuff.elf

CFLAGS := -Wall -Werror -Wno-unused-function -Wno-unused-const-variable \
          -g -I./include -I. -DFW_$(FW) -lSceSystemService -L./lib -lsqlite3

SRCS := main.c verify.c util.c kdlsym.c \
        kmod_loader.c syscall_hooks.c kekcall.c \
        fself.c fpkg.c npdrm.c \
        pfs_crypto.c fakekeys.c \
        shellcore_patches.c shellui_patch.c loader.c

all: $(ELF)

$(ELF): $(SRCS)
	$(CC) $(CFLAGS) -o $@ $^

clean:
	rm -f $(ELF)

test: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $^

debug: $(ELF)
	gdb-multiarch \
	-ex "set architecture i386:x86-64" \
	-ex "target extended-remote $(PS5_HOST):2159" \
	-ex "file $(ELF)" \
	-ex "remote put $(ELF) /data/$(ELF)" \
	-ex "set remote exec-file /data/$(ELF)" \
	-ex "start"
