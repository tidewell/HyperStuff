# HyperStuff

A direct-patch alternative to kstuff-lite for PS5 homebrew enablement after hypervisor defeat.

HyperStuff replaces kstuff-lite's complex trap-based mechanism (debug registers, IST switching, UELF/KELF traps) with direct kernel patches. After Byepervisor-Reborn defeats the hypervisor, kernel `.text` becomes writable, making the entire trap engine unnecessary.

**Only FW 11.40 is verified on real hardware.** Offset files for other firmwares (3.00 - 13.60) are derived from public sources and are unverified.

## Features

- KEKCALL protocol (full compatibility with ShadowMountPlus and other kstuff-aware payloads)
- FSELF auth spoofing (game/app launch via mailbox interception)
- NPDRM debug RIF decryption (AES-128-CBC)
- Syscall fixes (mprotect RWX, ASLR disable for homebrew, wire_flag)
- ShellCore binary patches (47 patches on FW 11.40)
- ShellUI trophy patch (kqueue-based, survives ShellUI restart)
- Loader (SQLite triggers, USB monitor, mount.lnk support)
- kstuff-lite blocking (prevents conflicts when both are present)
- Kernel module loaded into `.text` cave (position-independent, ~8.5 KB)

## How It Differs from kstuff-lite

| Aspect | kstuff-lite | HyperStuff |
|--------|------------|------------|
| Interception | Debug register breakpoints + IST switching | Direct JMP hooks in function prologues |
| Code execution | UELF traps + custom page tables | Kernel module in `.text` cave |
| Per-call overhead | ~hundreds of cycles (exception path) | ~10-20 cycles (direct JMP + ret) |
| FPU save/restore | Required on every trap (XSAVE/XRSTOR) | Not needed |
| Hypervisor | Works around it | Requires it defeated first |
| Code size | ~2000+ lines of mechanism code | Mechanism eliminated entirely |

The functional output is identical: same KEKCALL interface, same FSELF spoofing, same ShellCore patches, same loader.

## Requirements

- PS5 with defeated hypervisor (Byepervisor-Reborn or equivalent)
- elfldr or equivalent ELF loader
- Supported firmware (see `offsets/` for available versions)

## Firmware Compatibility

**Only FW 11.40 is supported.** It is the only firmware with complete kernel offsets, ShellCore patches, and hardware testing.

| Firmware | Status | Details |
|----------|--------|---------|
| **11.40** | **Supported** | Complete kernel offsets, 47 ShellCore patches, tested on real hardware. |
| All others | **Not supported** | Partial offset files included as a starting point for porting. |

### Why other firmwares are not supported

Offset files for 30 firmware versions (3.00 through 13.60) are included in `offsets/`, but they are **incomplete** and **not functional**:

1. **Incomplete kernel offsets.** The offset files were derived from public sources (kstuff-lite, Byepervisor-Reborn, ps5-linux-loader) and are missing critical definitions required by HyperStuff. Building for these firmwares will fail or crash.

2. **No ShellCore patches.** ShellCore is a userspace process whose binary layout changes every firmware update. The 47 binary patches that enable game launching, trophy unlocking, and UI-level integration must be extracted per firmware through binary analysis. Without them, user-facing features do not work.

3. **No hardware testing.** Even if offsets were complete, a single wrong value causes a kernel panic. No firmware other than 11.40 has been tested on real hardware.

### Porting to a new firmware

The included offset files are a starting point, not a finished port. See the [Porting Guide](docs/PORTING_GUIDE.md) for the full procedure:

1. Complete and verify kernel offsets for the target firmware
2. Create ShellCore patches through binary analysis of that firmware's ShellCore
3. Build with `make FW=XXYY` and test on real hardware

## Building

### Prerequisites

- [PS5 Payload SDK](https://github.com/ps5-payload-dev/sdk)
- x86_64 cross-toolchain with `ld.bfd` (for kernel module)

### Build

```sh
# Set SDK path
export PS5_PAYLOAD_SDK=/path/to/ps5-payload-dev-sdk

# Build kernel module first
cd kernel_module
bash build.sh

# Build main payload
cd ..
make
```

The default firmware target is 11.40. To build for a different firmware:

```sh
make FW=1300  # builds for FW 13.00
```

This sets `-DFW_1300`, which selects `offsets/13_00.h` via the dispatcher.

### Output

- `kernel_module/kmod.bin` - flat binary kernel module
- `hyperstuff.elf` - main payload ELF

## Deploying

Send the payload to elfldr:

```sh
nc <ps5-ip> 9021 < hyperstuff.elf
```

## Project Structure

```
main.c                    - Entry point, stage dispatcher
verify.c                  - Byepervisor defeat verification
kmod_loader.c             - .text cave injection (CLFLUSH + JMP pipeline)
kekcall.c / kekcall.h     - KEKCALL protocol (syscall 0x27 dispatch)
fself.c / fself.h         - FSELF auth spoofing
npdrm.c / npdrm.h         - NPDRM debug RIF decryption
fpkg.c / fpkg.h           - FPKG system stub (see docs/FPKG_STATUS.md)
pfs_crypto.c/h            - PFS crypto stub (handled by kernel module)
fakekeys.c / fakekeys.h   - 63-slot lock-free fake key store
syscall_hooks.c           - mprotect + ASLR + wire_flag patches
shellcore_patches.c       - ShellCore binary patching (sysctl + phys_copyin)
shellui_patch.c           - ShellUI trophy patch (kqueue monitor)
loader.c                  - USB monitor, SQLite triggers, mount helpers
kdlsym.c                  - KASLR-aware kernel symbol resolution
util.c                    - kread/kwrite, klog, notifications
shared_area.h             - Shared memory layout for kernel module state

include/
  hyperstuff.h            - Project-wide defines and constants
  kdlsym.h                - Symbol resolution interface
  util.h                  - Utility function declarations

offsets/
  offsets.h               - Firmware dispatcher (compile-time FW selection)
  11_40.h                 - FW 11.40 offsets (VERIFIED on hardware)
  *.h                     - Other firmware offsets (UNVERIFIED)

shellcore_patches/
  patches.h               - ShellCore patch dispatcher
  11_40.h                 - FW 11.40 ShellCore patches (47 patches)

kernel_module/
  entry.S                 - Ring-0 entry stubs (KEKCALL, isLoadable2, mailbox)
  kmod.c                  - Kernel module main (handlers, dispatch, trampoline)
  fpu.c/h                 - XSAVE/XSAVEC for FPU context in crypto operations
  pfs_crypto.c/h          - PFS crypto engine (XTS-AES, RSA, HMAC-SHA256)
  km_sha256.c/h           - SHA-256 implementation
  km_libc.c               - Freestanding libc stubs
  build.sh                - Kernel module build script
  link.ld                 - Linker script
  crypto/
    isal_wrapper.c        - ISA-L crypto wrapper (AES-NI + AVX)
    bearssl_overrides.h   - BearSSL freestanding overrides

docs/
  ARCHITECTURE.md         - Internal architecture and hooking mechanisms
  KERNEL_RESEARCH.md      - Research findings on .text injection, cache coherency
  PORTING_GUIDE.md        - How to port HyperStuff to new firmware versions
  FPKG_STATUS.md          - FPKG implementation status and rationale
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md) - How HyperStuff hooks the kernel
- [Kernel Research](docs/KERNEL_RESEARCH.md) - Deep technical findings on `.text` injection, cache coherency, page attributes, and AMD Zen 2 behavior on PS5
- [Porting Guide](docs/PORTING_GUIDE.md) - Step-by-step guide for adding new firmware support
- [FPKG Status](docs/FPKG_STATUS.md) - Why FPKG is not implemented and how to add it

## Known Limitations

- **Rest mode is not supported.** Entering rest mode invalidates the kernel state established by HyperStuff and Byepervisor. Resuming from rest mode will crash the console. Always perform a full shutdown or reboot instead.
- **FPKG installation is not implemented.** FSELF loading works (the primary use case). See [FPKG Status](docs/FPKG_STATUS.md) for details and implementation guidance.

## Payload Compatibility

HyperStuff presents itself as kstuff to all detection methods:
- `KEKCALL_CHECK` (syscall 0x27 with arg 0xFFFFFFFF) returns 0 (kstuff contract)
- Full `KEKCALL_REMOTE_SYSCALL` support with SMAP bypass
- ShadowMountPlus confirmed working

## Credits

Based on [kstuff-lite](https://github.com/EchoStretch/kstuff-lite) by sleirsgoevy.
Hypervisor defeat via [Byepervisor-Reborn](https://github.com/PS5Dev/Byepervisor-Reborn).

Kernel offset sources:
- kstuff-lite prosper0gdb/offsets (data-relative, converted to ktext-relative)
- Byepervisor-Reborn include/offsets (ktext-relative)
- ps5-linux-loader (selected offsets)

## License

SPDX-License-Identifier: GPL-3.0-or-later
