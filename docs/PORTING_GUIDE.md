# Porting Guide

How to add support for a new PS5 firmware version to HyperStuff. This covers offset extraction, cave scanning, ShellCore patches, and verification.

## Prerequisites

- A PS5 running the target firmware with the hypervisor defeated (Byepervisor-Reborn or equivalent)
- A kernel memory dump from the target firmware (see "Getting a Kernel Dump" below)
- Working HyperStuff build environment
- A tool for disassembling x86-64 (Ghidra, IDA, radare2, or objdump)

## Overview

Porting HyperStuff to a new firmware requires:

1. Creating `offsets/XX_YY.h` with kernel symbol offsets
2. Creating `shellcore_patches/XX_YY.h` with ShellCore binary patches
3. Adding `#elif` cases to both dispatchers
4. Building and testing with `make FW=XXYY`

The kernel module code and userspace logic are firmware-independent. Only the offsets and ShellCore patches change per firmware.

## Step 1: Getting a Kernel Dump

After the hypervisor is defeated, the kernel `.text` and `.data` are readable from userspace via `kread` (pipe-based `copyout`). To dump the kernel:

1. Determine the kernel base address. On post-HV PS5, the base can be found by reading the IDT (Interrupt Descriptor Table) base from the IDTR register or by scanning for known kernel signatures.

2. Dump the kernel text segment. The `.text` segment starts at the kernel base and extends for several megabytes. A conservative dump size is 16 MB from the base.

3. Dump the kernel data segment. The `.data` segment starts at `kbase + T_OFFSET`. See "Calculating T_OFFSET" below for how to find T on a new firmware.

The dump is a raw binary at the kernel's virtual addresses. Load it in your disassembler at the pre-KASLR base address (typically `0xFFFFFFFF80260000` on PS5, though this may change between firmware families).

## Step 2: Calculating T_OFFSET

`T_OFFSET` is the distance between the kernel text base (`ktext_base`) and the kernel data base (`kdata_base`):

```
T_OFFSET = kdata_base - ktext_base
```

### From kstuff-lite Sources

If kstuff-lite has offsets for your firmware, T can be calculated from the `kernel_pmap_store` offset. kstuff-lite stores offsets relative to `kdata_base`, while Byepervisor-Reborn uses `ktext_base`-relative offsets. If both sources have the same symbol:

```
T = byepervisor_offset - kstuff_offset
```

For example, on FW 11.40:
- Byepervisor: `kernel_pmap_store = 0x3BE4FF8`
- kstuff-lite: `kernel_pmap_store = 0x2EB4FF8`
- T = 0x3BE4FF8 - 0x2EB4FF8 = 0xD30000

### From Kernel Dump

If you have a kernel dump, find `kernel_pmap_store` (a pointer to the kernel's page map):

1. Search for the `pmap_init` function (cross-reference from the IDT handler or `kernel_pmap_store` symbol)
2. The first MOV instruction that loads an address from a `.data`-relative location gives you the data segment start
3. T = that address - ktext_base

### Known T Values

| Firmware Family | T_OFFSET |
|----------------|----------|
| 3.xx | 0xBD0000 |
| 4.xx | 0xC00000 |
| 9.xx | 0xCA0000 |
| 10.xx | 0xCC0000 |
| 11.xx | 0xD30000 |
| 12.xx | 0xD50000 |
| 13.00, 13.20 | 0xCB0000 |
| 13.60 | 0xCC0000 |

## Step 3: Extracting Offsets

### Core Symbol Offsets

The minimum set of offsets required for HyperStuff to function:

| Offset | Description | How to Find |
|--------|-------------|-------------|
| `OFF_PRINTF` | `kernel_printf` | String xref to any `%s` format in kernel .text |
| `OFF_PMAP_STORE` | `kernel_pmap_store` pointer | Xref from `pmap_init`, `pmap_bootstrap` |
| `OFF_ALLPROC` | Head of process list | Xref from `fork1`, `proc_find` |
| `OFF_SYSENT` | Syscall entry table | Xref from `syscall` handler (IST1 vector) |
| `OFF_SCESBLSERVICEMAILBOX` | SBL mailbox dispatcher | String xref to `sceSblServiceMailbox` |
| `OFF_SCESBLAUTHMGRSM_ISLOADABLE2` | SELF load check | Xref from mailbox callers |
| `OFF_MPROTECT_CHECK` | `mprotect` permission check | Disassemble `kern_mprotect`, find the flags check |
| `OFF_ASLR_RANDOMIZE` | ASLR randomization site | Disassemble `exec_new_vmspace`, find `arc4random` call |
| `OFF_DATA_CAVE` | Byepervisor data cave | From Byepervisor-Reborn offsets or scan for 0x00 padding after .data |
| `OFF_TEXT_CAVE` | .text segment padding | Scan for 0xCC padding (see below) |
| `OFF_RESUME_ORACLE` | Byepervisor verification offset | From Byepervisor source (fixed per FW) |
| `OFF_RESUME_STASH` | Register stash in data cave | From Byepervisor source (fixed per FW) |

### Mailbox Caller Return Addresses

The mailbox hook uses caller return addresses to identify which operation triggered the mailbox call. Each caller (verify_header, load_self_segment, decrypt_self_block, etc.) calls `sceSblServiceMailbox` and the return address (the instruction after the CALL) identifies the caller.

To find these:

1. Disassemble `sceSblServiceMailbox`
2. Find all XREF (callers) to this function
3. For each caller, note the address of the instruction AFTER the CALL
4. Map each caller to its function (verify_header, load_self_segment, etc.) by analyzing the caller's context

The required return addresses are:

```
OFF_MAILBOX_LR_VERIFY_HEADER
OFF_MAILBOX_LR_LOAD_SELF_SEGMENT
OFF_MAILBOX_LR_DECRYPT_SELF_BLOCK
OFF_MAILBOX_LR_DECRYPT_MULTIPLE_SELF_BLOCKS
OFF_MAILBOX_LR_NPDRM_CMD_5
OFF_MAILBOX_LR_NPDRM_CMD_6
OFF_MAILBOX_LR_VERIFY_SUPER_BLOCK
OFF_MAILBOX_LR_VERIFY_IMAGE
OFF_MAILBOX_LR_PFS_CLEAR_KEY_1
OFF_MAILBOX_LR_PFS_CLEAR_KEY_2
```

### Process Structure Offsets

These define field positions within kernel structures (`struct proc`, `struct thread`, `struct ucred`, etc.). They tend to be stable across firmware versions within the same major family but can shift between families.

To verify: dump a known `struct proc` instance (the `initproc` at `allproc` list head) and check that `p_pid` at `OFF_PROC_P_PID` equals 1.

### p_sysent Offset

The `p_sysent` field in `struct proc` varies across firmware families:

| Firmware | OFF_PROC_P_SYSENT |
|----------|-------------------|
| 3.xx - 4.xx | 0x9C0 |
| 9.xx | 0x9F8 |
| 10.xx - 11.xx | 0xA00 |
| 12.xx - 13.xx | 0xA08 |

## Step 4: Finding the .text Cave

The `.text` cave is a region of `0xCC` (INT3 opcode) padding at the end of the kernel's `.text` segment. HyperStuff uses this space to inject the kernel module.

### Scanning Method

In a kernel dump, search for a contiguous run of `0xCC` bytes in the `.text` region. The cave should be:

- At least 16 KB (the kernel module is ~8.5 KB, with room for growth)
- Within the `.text` segment (before T_OFFSET from the base)
- Aligned to a reasonable boundary (64 bytes minimum for cache line alignment)

```python
# Example scanner (python)
import sys

with open('kernel_dump.bin', 'rb') as f:
    data = f.read()

min_size = 16384  # 16 KB minimum
i = 0
while i < len(data):
    if data[i] == 0xCC:
        start = i
        while i < len(data) and data[i] == 0xCC:
            i += 1
        size = i - start
        if size >= min_size:
            print(f"Cave at offset 0x{start:X}, size 0x{size:X} ({size} bytes)")
    else:
        i += 1
```

The offset to use as `OFF_TEXT_CAVE` is the start of the cave, relative to the kernel text base.

### Verification

After finding a candidate cave, verify that:
1. The region is within the `.text` segment (before the data segment)
2. No kernel code jumps to addresses within the cave region
3. The region is large enough for the module plus configuration data

## Step 5: Converting kstuff-lite Offsets

If kstuff-lite has offsets for your target firmware, you can convert them to HyperStuff format.

kstuff-lite offsets are relative to `kdata_base`. HyperStuff offsets are relative to `ktext_base`. The conversion is:

```
hyperstuff_offset = T_OFFSET + kstuff_offset
```

Where `kstuff_offset` is the signed value from kstuff-lite. For negative kstuff offsets (pointing to `.text` addresses below `.data`):

```
# kstuff-lite: mailbox = -0x70E310  (signed, relative to kdata_base)
# T = 0xD30000
# HyperStuff: 0xD30000 + (-0x70E310) = 0xD30000 - 0x70E310 = ...
# Use two's complement: 0xD30000 + 0xFFFFFFFF8F1CE0 would overflow
# In practice: T + signed_offset (C integer arithmetic handles this)
```

In C, the conversion is simply:
```c
#define CONVERT(kstuff_data_offset) (T_OFFSET + (kstuff_data_offset))
```

Where `kstuff_data_offset` is a signed 64-bit value. The result is the ktext-relative offset.

### Offset Sources

Three public sources provide PS5 kernel offsets:

1. **kstuff-lite** (`prosper0gdb/offsets/`): Data-relative offsets. Convert with T_OFFSET. Covers FW 3.00 through 12.70+.
2. **Byepervisor-Reborn** (`include/offsets/`): ktext-relative offsets. Use directly. Covers FW 13.00+.
3. **ps5-linux-loader**: Selected offsets like `printf`. Use directly after verifying the base address convention.

Always cross-reference between sources when possible. If kstuff-lite and Byepervisor both have an offset, verify they agree after conversion.

## Step 6: ShellCore Patches

ShellCore patches are firmware-specific binary patches to the ShellCore process. These require a ShellCore binary dump from the target firmware.

### Getting ShellCore

ShellCore is loaded from `/system/vsh/app/NPXS40106/eboot.bin`. On a jailbroken PS5, this can be decrypted and dumped.

### Patch Development

Each patch targets a specific check or behavior in ShellCore. The patches are typically:
- NOP slides (replacing conditional jumps with NOP to skip checks)
- MOV overrides (changing comparison values)
- JMP redirects (skipping validation blocks)

For FW 11.40, the 47 patches are defined in `shellcore_patches/11_40.h`. Use these as a reference for the type and purpose of each patch when creating patches for a new firmware.

### Fallback

If ShellCore patches are not available for a firmware, HyperStuff compiles with an empty patch array. This means ShellCore is not patched, but all kernel-level functionality (KEKCALL, FSELF, NPDRM, syscall hooks) still works.

## Step 7: Building and Testing

### Build

```sh
# Replace XXYY with the firmware version (e.g., 1300 for 13.00)
cd kernel_module
bash build.sh
cd ..
make FW=XXYY
```

### Testing Checklist

1. **Basic load**: Does the payload load without panic?
2. **KEKCALL CHECK**: Does `syscall(0x27, 0xFFFFFFFF)` return 0?
3. **FSELF**: Can a fake-signed ELF be loaded?
4. **mprotect RWX**: Can a process `mprotect` a page as RWX?
5. **ShellCore**: Are the patches applied (if available)? Check the debug settings menu.
6. **ShadowMountPlus**: Does SMP detect kstuff and function?
7. **Game launch**: Can a game/app be launched from the home screen?

### Common Issues

| Symptom | Likely Cause |
|---------|-------------|
| Panic on load | Wrong `OFF_TEXT_CAVE` or `T_OFFSET`. Verify cave is within .text segment. |
| Panic after KEKCALL setup | Bad `OFF_SYSENT` or `sys_getppid` function offset. Verify sysent address and function prologue. |
| FSELF load fails | Incorrect mailbox caller return addresses. These shift with every firmware. |
| mprotect still restricted | Wrong `OFF_MPROTECT_CHECK`. Disassemble `kern_mprotect` on the new firmware. |
| ASLR still active | Wrong `OFF_ASLR_RANDOMIZE` or changed ASLR code structure. |
| ShellCore patches fail | Wrong virtual addresses. ShellCore binary changes with every firmware. |
| ShadowMountPlus not detecting | KEKCALL_CHECK return value wrong. Must be 0 in `td_retval[0]`. |

## Offset Header Template

```c
/*
 * Copyright (C) 2026 tidewell
 * Based on kstuff-lite
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef HYPERSTUFF_OFFSETS_XX_YY_H
#define HYPERSTUFF_OFFSETS_XX_YY_H

#include <stdint.h>

/*
 * FW XX.YY kernel offsets for HyperStuff.
 * NOT VERIFIED ON REAL HARDWARE - only FW 11.40 is verified.
 *
 * All offsets are ktext-relative: address = KERNEL_ADDRESS_TEXT_BASE + offset.
 *
 * T = kdata_base - ktext_base = 0x??????
 *
 * Sources:
 *   [KS]  = kstuff-lite prosper0gdb/offsets (converted: + T)
 *   [BP]  = Byepervisor-Reborn include/offsets (ktext-relative)
 */

#define FW_MASK         0xFFFF0000U
#define FW_MATCH        0xXXYY0000U
#define FW_STRING       "XX.YY"
#define T_OFFSET        0x??????

/* Fill in offsets below. Mark unavailable ones as comments:        */
/* OFF_TEXT_CAVE: NOT AVAILABLE - requires kernel dump scan for ... */

/* ... see offsets/11_40.h for the complete list ... */

#endif
```

## Adding the Dispatcher Entry

After creating the offset and ShellCore patch headers, add entries to both dispatchers:

### offsets/offsets.h

```c
#elif defined(FW_XXYY)
#include "XX_YY.h"
```

### shellcore_patches/patches.h

```c
#elif defined(FW_XXYY)
#include "XX_YY.h"
```

If ShellCore patches are not available, the existing fallback in `patches.h` handles it - no entry needed (the `#else` clause compiles with an empty patch array).
