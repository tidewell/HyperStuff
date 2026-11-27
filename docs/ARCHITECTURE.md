# HyperStuff Architecture

## Overview

HyperStuff is a three-stage system that runs as a userspace payload after Byepervisor-Reborn defeats the PS5 hypervisor. It hooks the kernel through direct memory writes rather than the debug-register trap mechanism used by kstuff-lite.

The key insight: once the hypervisor is defeated, kernel `.text` is writable from userspace via `kwrite` (pipe-based copyin). This eliminates the need for kstuff-lite's entire trap infrastructure.

## Execution Flow

```
Byepervisor-Reborn (S3 resume exploit)
  |
  v
HyperStuff payload (userspace ELF via elfldr)
  |
  +-- verify.c: Confirm HV is defeated (oracle marker + stash check)
  |
  +-- Stage 1: KEKCALL
  |     kmod_loader.c: Load kernel module into .text cave
  |     syscall_hooks.c: Patch sys_getppid with JMP to KEKCALL handler
  |
  +-- Stage 2: Inline hooks
  |     syscall_hooks.c: NOP mprotect check, patch ASLR site
  |     main.c: JMP hooks on sceSblServiceMailbox, sceSblAuthMgrSmIsLoadable2
  |     (FSELF + NPDRM handlers wired through mailbox hook)
  |
  +-- Stage 3: Userspace
        shellcore_patches.c: 47 binary patches to ShellCore process
        shellui_patch.c: Trophy patch via kqueue monitor
        loader.c: SQLite triggers, USB monitor, mount.lnk
```

## Hooking Mechanisms

HyperStuff uses three distinct hooking techniques, chosen based on the target's memory permissions and execution context.

### 1. Sysent Table Redirect

For `sys_getppid` (KEKCALL entry point), HyperStuff does NOT modify the sysent table. Instead, it patches the function prologue of `sys_getppid` with a JMP to the KEKCALL handler in the `.text` cave.

**Why not modify sysent directly?** The sysent table resides on a read-only page (2MB, RO, NX). IOMMU-based sysent redirects to cave addresses cause consistent kernel panics within 150ms, likely due to sysent integrity monitoring or cross-core I-cache incoherence. Redirecting sysent to existing kernel functions works, but redirecting to injected code does not. The JMP-from-HOT-function approach avoids this entirely.

### 2. Inline JMP Hooks (HOT path)

For functions that are actively executed (resident in L1I cache):

```
kwrite(func_addr, jmp_patch, 5);  // 0xE9 rel32
```

The CPU's Self-Modifying Code (SMC) detection triggers when a store hits an address that has an existing L1I cache line. The pipeline flushes automatically, and the new code executes on the next fetch.

Targets:
- `sceSblServiceMailbox` prologue - JMP to mailbox dispatcher in cave
- `sceSblAuthMgrSmIsLoadable2` prologue - JMP to isLoadable2 handler
- `mprotect` check site - NOP out the permission check
- ASLR randomize site - redirect past randomization code

The mailbox and isLoadable2 hooks use a trampoline: the first 6 bytes of the original function are saved in the data cave, followed by a `jmp [rip+0]` back to original+6. This allows passthrough for unhandled operations.

### 3. Cold .text Cave Injection (CLFLUSH pipeline)

For the kernel module code written to addresses never previously fetched as instructions, SMC detection does not trigger. The full pipeline is:

```
Step 1: kwrite(cave_addr, code)        -> dirty L1D cache
Step 2: CLFLUSH each 64B cache line    -> writeback dirty L1D to DRAM
Step 3: kread(cave_addr) verification  -> confirm DRAM matches, prime L2
Step 4: JMP from HOT function to cave  -> SMC triggers on HOT address
Step 5: I-fetch from cave              -> L2/DRAM hit (correct data)
```

CLFLUSH is executed by temporarily patching `sys_getppid` with a CLFLUSH stub (16 bytes), calling it, then restoring the original code. This works because CLFLUSH has no VMCB intercept bit (unlike WBINVD, which is still intercepted post-Byepervisor).

See [Kernel Research](KERNEL_RESEARCH.md) for the full technical background on why this works and what does not.

## Kernel Module

The kernel module (`kernel_module/`) is a flat binary compiled with `-fpic` and linked at base address 0. It contains the ring-0 handlers for:

- **KEKCALL dispatcher** - syscall 0x27 command routing
- **isLoadable2 handler** - FSELF load permission checks
- **Mailbox handler** - FSELF/NPDRM mailbox operation interception
- **Wire flag handler** - appinfo wire_flag bit propagation to vm_map
- **PFS crypto engine** - XTS-AES, RSA, HMAC-SHA256 (for future FPKG use)

### Module Loading

`kmod_loader.c` handles the injection:

1. Write the flat binary to `.text` cave via `kwrite`
2. CLFLUSH each 64-byte cache line via patched `sys_getppid`
3. Verify DRAM contents via `kread` (WB verify)
4. Write configuration struct at cave+0x000 (kernel addresses, function pointers)
5. Patch `sys_getppid` with JMP to cave+KEKCALL_ENTRY

The module communicates with the userspace payload through a configuration struct at the beginning of the cave (the `.config` section in the linker script).

### Entry Points

Each handler has a dedicated entry stub in `entry.S`:

- `kekcall_entry` (offset 0x100) - saves registers, calls `kekcall_handler_c`, restores and returns
- `isloadable2_entry` - saves context, calls handler, jumps back to original function via resume pointer
- `mailbox_entry` - saves context, calls handler, dispatches to trampoline or return
- `wire_flag_entry` - inline handler in the ASLR hook path

The entry stubs use the `.config` section to find resume addresses and pass control back to the original kernel code path after handling.

### Position Independence

The module MUST be compiled with `-fpic`. Without it, GCC generates absolute addresses for string literals and global variables. Since the module is linked at base 0 but loaded at the cave address (kbase + 0x120000 on FW 11.40), absolute addresses point to invalid memory and cause page faults.

External symbols defined in `entry.S` (like `g_mailbox_resume`) are resolved as absolute addresses by the linker even with `-fpic`. The fix is to access these values through the config struct (a RIP-relative memory access) rather than through extern declarations.

## Firmware Abstraction

All firmware-specific values are isolated in `offsets/XX_YY.h` headers. The dispatcher `offsets/offsets.h` selects the correct header at compile time based on the `-DFW_XXXX` flag.

Adding a new firmware requires:
1. Creating `offsets/XX_YY.h` with the kernel offsets
2. Creating `shellcore_patches/XX_YY.h` with ShellCore binary patches (or using the empty fallback)
3. Adding the `#elif` case to both dispatchers
4. Building with `make FW=XXYY`

See [Porting Guide](PORTING_GUIDE.md) for details.

## ShellCore Patching

ShellCore is a userspace process, so its code pages have different permissions than kernel `.text`. HyperStuff applies ShellCore patches using `phys_copyin`:

1. Find ShellCore PID via `sysctl kern.proc.all`
2. For each patch: walk the page table to find the physical address
3. Write patch bytes via DMAP (`dmap_base + physical_address`)

This bypasses the read-only page permissions that block `kernel_proc_copyin`. The page table walk uses the recursive mapping (PML4PML4I) to resolve virtual addresses to physical addresses, handling both 2MB large pages and 4KB pages.

## KEKCALL Protocol

The KEKCALL interface is a compatibility contract with existing payloads (ShadowMountPlus, etc.):

| Command | Syscall arg | Function |
|---------|-------------|----------|
| CHECK | 0xFFFFFFFF00000027 | Returns 0 in td_retval (kstuff detection) |
| COPYIN | 0x0000000200000027 | Write to kernel memory |
| RDMSR | 0x0000000300000027 | Read model-specific register |
| REMOTE_SYSCALL | 0x0000000500000027 | Execute syscall in another process |
| SHARED_SNAPSHOT | 0x0000000600000027 | Shared area state dump |
| PPR_CONTROL | 0x0000000700000027 | PPR plaintext mount control |

KEKCALL CHECK must return 0 in `td_retval[0]` (not 0x4B45). ShadowMountPlus checks `result == 0` to detect kstuff presence. The 0x4B45 value is an internal magic, not the return value.

REMOTE_SYSCALL requires STAC/CLAC for SMAP bypass because ShadowMountPlus passes user-space pointers for the args array.

## Rest Mode

Rest mode (S3 suspend/resume) is not compatible with HyperStuff. The S3 resume path re-initializes the hypervisor and resets kernel state, invalidating all patches applied by HyperStuff: the `.text` cave contents, inline JMP hooks, sysent modifications, and ShellCore patches. Resuming from rest mode after HyperStuff has run will crash the console.

This is a fundamental constraint of the post-Byepervisor approach. Byepervisor itself uses the S3 resume path as its exploit vector, so rest mode cannot be used normally after the hypervisor is defeated. The console must be fully rebooted to re-apply HyperStuff.
