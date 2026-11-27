# Kernel Research

Technical findings from developing HyperStuff on PS5 FW 11.40 (AMD Zen 2, Oberon APU). This document covers the low-level behavior of kernel `.text` modification after hypervisor defeat, including cache coherency, page attributes, and the specific hardware constraints that shaped HyperStuff's design.

This is intended for developers working on PS5 kernel patching or porting HyperStuff to new firmwares.

## Background

After Byepervisor-Reborn defeats the PS5 hypervisor via the S3 resume exploit, kernel `.text` becomes writable from userspace through `kwrite` (pipe-based `copyin`). The question is: how do you get the CPU to actually *execute* the written code?

On x86-64, instruction fetch and data write use separate caches (L1I and L1D). Writing to a `.text` address puts data in L1D, but the CPU may continue executing stale instructions from L1I. The CPU has Self-Modifying Code (SMC) detection to handle this, but it only works in certain conditions.

## AMD Zen 2 Self-Modifying Code Detection

### How SMC Works

AMD Zen 2 (PS5's Oberon APU) implements SMC detection by monitoring stores against the L1I cache. When a store address matches a cache line that is currently in L1I, the CPU:

1. Detects the cross-modify condition
2. Flushes the pipeline
3. Invalidates the affected L1I cache line
4. Re-fetches from the correct (now updated) data

This all happens automatically, with no software intervention.

### The Catch: SMC Only Triggers on L1I Hits

SMC detection requires that the target address already has a corresponding L1I cache line. If the address was never fetched as an instruction (or was fetched so long ago that the L1I line was evicted), SMC does NOT trigger.

This creates two categories of write targets:

- **HOT addresses**: Functions that are actively executing or were recently called. These have L1I cache lines. Writing to them triggers SMC automatically, and the new code executes on the next fetch.

- **COLD addresses**: Memory that has never been fetched as instructions (like the `.text` cave padding). No L1I cache line exists. Writing here does NOT trigger SMC. The written data sits in L1D (and eventually DRAM) but the CPU may never fetch it correctly without explicit cache management.

### Practical Implications

For HyperStuff, this means:
- Patching `sys_getppid`, `sceSblServiceMailbox`, `sceSblAuthMgrSmIsLoadable2` (all HOT) works with a simple `kwrite` - SMC handles the rest.
- Writing the kernel module to the `.text` cave (COLD) requires the full CLFLUSH pipeline described below.

## The CLFLUSH Pipeline

### Why CLFLUSH?

After `kwrite` puts code in L1D at a cold address, we need to get it somewhere the instruction fetch unit can find it. The pipeline is:

```
kwrite -> L1D (dirty)
CLFLUSH -> writeback L1D to DRAM, invalidate all levels
kread verify -> confirm DRAM has correct data
JMP from HOT -> SMC triggers on HOT address, pipeline flush
I-fetch cold addr -> cache miss, fetches from L2/DRAM (correct data)
```

### CLFLUSH Execution From Userspace

CLFLUSH is a non-privileged instruction, but it needs to target kernel virtual addresses. HyperStuff executes it by:

1. Saving the first 16 bytes of `sys_getppid`
2. Writing a CLFLUSH stub into `sys_getppid`:
   ```asm
   clflush [rdi]       ; 3 bytes: 0F AE 3F
   ret                 ; 1 byte:  C3
   ```
3. Calling `sys_getppid` with the target address as the first argument (via `td->td_frame->tf_rdi` manipulation through KEKCALL)
4. Repeating for each 64-byte cache line of the module
5. Restoring the original `sys_getppid` code

This works because writing to `sys_getppid` is a HOT write (SMC triggers), and `sys_getppid` is a simple function that can be safely repurposed.

### Why Not WBINVD?

WBINVD (Write Back and Invalidate All Caches) would be simpler - one instruction to flush everything. However, WBINVD is still intercepted by the VMCB even after Byepervisor-Reborn defeats the hypervisor.

Byepervisor clears the NPT (Nested Page Tables) enable bit to remove address translation interception, but it does NOT clear all instruction intercept bits. Specifically, `intercept_misc2` bit 9 (WBINVD) remains set. Executing WBINVD triggers a `#VMEXIT` to a handler that may no longer be valid, causing a triple fault or hang.

CLFLUSH has no corresponding VMCB intercept bit (there is no VMCB field for CLFLUSH interception), so it executes natively regardless of the VMCB state.

### Cache Line Granularity

CLFLUSH operates on 64-byte cache lines (the cache line size on Zen 2). For an 8.5 KB kernel module, this means approximately 136 CLFLUSH operations (136 x 64 = 8704 bytes). Each one requires patching `sys_getppid`, calling it, and restoring - but in practice the patch and restore only happen once, with the stub left in place for all iterations.

### Writeback Verification

After CLFLUSHing all cache lines, HyperStuff verifies the writeback by reading back the data via `kread` and comparing it to the original module binary. This catches any failure in the L1D -> DRAM writeback path.

The verification serves a second purpose: the `kread` fills L2 cache with the module data, creating a faster path for the subsequent instruction fetches.

**Finding**: On FW 11.40, writeback verification has never failed. The CLFLUSH -> DRAM writeback path is reliable on this hardware.

## DMAP and Cache Coherency

### DMAP Mismatch is Normal

During development, reads through the Direct Map (DMAP, the kernel's physical memory identity mapping) sometimes returned stale data that did not match `kread` results for the same virtual address. This initially appeared to be a cache coherency bug.

**Finding**: The mismatch is caused by stale TLB entries for DMAP pages, not by cache incoherence. The DMAP virtual address and the original virtual address map to the same physical page, but the TLB may cache a stale translation for one of them. CLFLUSH uses the virtual address and correctly flushes the cache line; the DMAP path just has a different TLB state.

This has no impact on correctness because instruction fetch uses the original virtual address (the cave address), not the DMAP address.

### IOMMU Sysent Redirect Panics

An alternative approach was tested: instead of patching function prologues with JMP instructions, redirect sysent table entries to point to the cave code. This would avoid modifying `.text` entirely for the KEKCALL entry point.

**Finding**: IOMMU-based sysent redirects to cave addresses cause consistent kernel panics within 150ms. The panic occurs regardless of whether the sysent modification is done via kwrite or DMAP write.

Interestingly, redirecting sysent entries to *existing* kernel functions works fine. Only redirecting to injected cave code panics. The most likely causes:

1. **Sysent integrity monitoring**: A periodic kernel check that validates sysent entries point to known kernel text addresses. Cave addresses would fail this check.
2. **Cross-core I-cache incoherence**: The sysent modification on one core does not trigger an I-cache invalidation on other cores. When another core follows the sysent pointer to the cave, it may fetch stale data (the original `0xCC` padding).

The JMP-from-HOT-function approach avoids both issues: the JMP patch triggers SMC on the core that writes it, and the cave code is already committed to DRAM via CLFLUSH before any JMP is installed.

## Page Attributes and KASLR

### How Page Attributes Vary

Kernel memory pages have attributes (Read, Write, Execute, NX) set by the page table entries. These attributes interact with KASLR (Kernel Address Space Layout Randomization) in ways that affect which code injection techniques work on a given boot.

Testing across multiple reboots on FW 11.40 revealed that page attributes are NOT fixed - they depend on the KASLR slide:

| Memory Region | Observed Attributes | Notes |
|---------------|-------------------|-------|
| .text cave | 2MB + RW **or** 4KB + RO | Varies by KASLR boot |
| Data cave | 2MB + RW + NX | Consistent across boots |
| Sysent | 2MB + RO + NX | Consistent across boots |

### Why .text Cave Attributes Vary

The `.text` cave is a region of `0xCC` (INT3) padding at the end of the kernel's `.text` segment. Whether this falls within a 2MB large page or gets its own 4KB page depends on the KASLR-randomized kernel base address.

- **2MB + RW**: The cave falls within a large page that is mapped read-write (because it shares a 2MB page with nearby writable data). `kwrite` works directly.
- **4KB + RO**: The cave gets its own small page that inherits `.text` permissions (read-only, executable). `kwrite` still works because the pipe-based `copyin` bypasses the page table permissions (it writes through the kernel's internal copy path, not through the MMU-enforced permissions).

In both cases, `kwrite` succeeds. The difference matters for direct DMAP writes, which DO respect page permissions.

### Sysent Table Permissions

The sysent table is consistently on a 2MB + RO + NX page. This means:
- Reads work (RO allows reads)
- `kwrite` (copyin) works (bypasses page permissions)
- Direct DMAP writes work (goes through physical address, bypasses virtual permissions)
- Code execution from sysent addresses is blocked (NX bit)

This is another reason the sysent redirect approach fails - even if the pointer were updated cleanly, jumping through sysent to cave code requires the intermediate page fetch to not trigger NX faults (which it does not in practice, since the JMP target is the cave, not the sysent page itself - but the integrity check catches it first).

## VMCB State After Byepervisor

Byepervisor-Reborn disables the hypervisor by clearing the NPT (Nested Page Table) enable bit in the VMCB (Virtual Machine Control Block). This removes the second layer of address translation that the HV used for `.text` protection.

However, Byepervisor does NOT clear all VMCB intercept bits. The following intercepts remain active:

| Intercept | VMCB Field | Bit | Status |
|-----------|-----------|-----|--------|
| WBINVD | intercept_misc2 | 9 | Still intercepted |
| NPT | Various | - | Cleared by Byepervisor |

### Implications

- **WBINVD is unusable**: Any WBINVD triggers a `#VMEXIT`. With the HV defeated, the `#VMEXIT` handler may be invalid, causing unpredictable behavior (triple fault, hang, or panic).
- **CLFLUSH is safe**: There is no VMCB intercept for CLFLUSH. It executes natively.
- **RDMSR/WRMSR**: Not tested in the context of HyperStuff, but the KEKCALL RDMSR command works, suggesting at least some MSR access is not intercepted.

### Fixing WBINVD (Future Work)

To make WBINVD usable, the VMCB `intercept_misc2` field would need to be patched to clear bit 9. The VMCB physical address can be found via `VMSAVE`/`VMLOAD` or by scanning for the VMCB signature in physical memory. This is not implemented in HyperStuff because CLFLUSH works and WBINVD is not needed.

## Trampoline Design

### Purpose

When HyperStuff hooks `sceSblServiceMailbox` or `sceSblAuthMgrSmIsLoadable2`, the hook handler needs to pass through unhandled operations to the original function. But the original function's first N bytes have been overwritten with a JMP.

The trampoline solves this:

1. The original first 6 bytes are saved to a data cave buffer
2. After the saved bytes, a `jmp [rip+0]` instruction is written (6 bytes: FF 25 00 00 00 00), followed by the absolute address of `original_function + 6`
3. The hook handler calls the trampoline address to invoke the original function

### Layout in Data Cave

```
trampoline_buffer:
  [original bytes 0-5]       ; 6 bytes: saved function prologue
  jmp [rip+0]                ; 6 bytes: FF 25 00 00 00 00
  .quad original_func + 6    ; 8 bytes: absolute resume address
```

Total: 20 bytes per trampoline.

### Why 6 Bytes?

The JMP patch (`0xE9` + 32-bit relative offset) is 5 bytes. But it may land in the middle of a multi-byte instruction. On both `sceSblServiceMailbox` and `sceSblAuthMgrSmIsLoadable2` (FW 11.40), the first instruction that ends at or past byte 5 ends at byte 6, so 6 bytes are saved.

This is firmware-specific. On other firmwares, the prologue may be different and the trampoline size may need adjustment.

## Kernel Module Position Independence

### The Problem

The kernel module is a flat binary linked at base address 0 but loaded at the `.text` cave address (kernel_base + OFF_TEXT_CAVE). Without special care, the compiled code will contain absolute addresses that reference base 0, not the actual load address.

### Solution: `-fpic`

Compiling with `-fpic` forces GCC to generate position-independent code that uses RIP-relative addressing for all data access. This means the code works regardless of where it is loaded.

### Exception: Entry Stubs

Assembly entry stubs (`entry.S`) define labels for global variables that the linker resolves as absolute addresses. Even with `-fpic`, code that references these labels via `extern` declarations gets absolute (base-0) addresses.

The solution is to pass all needed values through the configuration struct, which is populated at runtime by the loader with actual kernel addresses. The module accesses the config struct via RIP-relative addressing (since it is at a fixed offset from the module's own code), and from there gets the real addresses of everything it needs.

### The Wire Flag Panic

Before `-fpic` was added, the kernel module would cause page faults when accessing string literals or global variables. The fault address was always near 0x0 (the linked base address). This manifested as panics during wire_flag handling, where the handler tried to compare a string at an absolute address that didn't exist at runtime.

Adding `-fpic` to the build flags resolved all such panics immediately.

## SMAP Bypass for KEKCALL

Supervisor Mode Access Prevention (SMAP) prevents the kernel from accessing user-space memory unless explicitly disabled via STAC (Set AC Flag). The kernel re-enables SMAP protection via CLAC (Clear AC Flag) after user memory access.

HyperStuff's KEKCALL handler runs in ring 0 (kernel mode). When ShadowMountPlus calls KEKCALL_REMOTE_SYSCALL, it passes a user-space pointer to the syscall arguments array. The KEKCALL handler must access this user-space memory, which requires:

```asm
stac            ; disable SMAP protection
; ... access user memory ...
clac            ; re-enable SMAP protection
```

Without STAC/CLAC, accessing the user-space args pointer from ring 0 triggers a SMAP violation page fault (panic).

## Per-Context FSELF Checks

### The Race Condition

The original kstuff-lite design uses a global flag `s_self_is_decrypted` to track whether the current SELF being loaded is a fake-signed SELF. This flag is set during `verify_header` and checked during subsequent mailbox operations (`load_self_segment`, `decrypt_self_block`).

On PS5, multiple processes can load SELFs concurrently. If process A loads a legit SELF while process B loads a fake SELF:

1. Process B's `verify_header` sets `s_self_is_decrypted = true`
2. Process A's `load_self_segment` checks the flag, sees `true`, and incorrectly treats A's legit SELF as fake-signed
3. The mailbox returns fabricated data instead of forwarding to the real SPU
4. Process A crashes or behaves incorrectly

### The Fix

HyperStuff replaces the global flag with a per-context check. Instead of `if (s_self_is_decrypted)`, each mailbox handler checks whether the specific auth context (the `auth_id` from the mailbox header) corresponds to a fake SELF by looking up the context in the FSELF tracking table.

This eliminates the race condition: each process's SELF loads are tracked independently, and a fake SELF in one context does not affect legitimate loads in another.

## ShellCore Binary Patching

### Why phys_copyin?

ShellCore is a userspace process with read-only code pages. Normal `kernel_proc_copyin` respects page permissions and fails on RO pages. HyperStuff bypasses this by:

1. Walking the target process's page table to find the physical address
2. Writing directly through the DMAP (Direct Map, `dmap_base + phys_addr`)

The page table walk handles both 2MB large pages and 4KB standard pages, checking the PS (Page Size) bit in the PDE to determine which.

### Finding ShellCore

ShellCore's PID is not fixed. HyperStuff finds it by:

1. Reading `kern.proc.all` via `sysctl`
2. Searching for the process named `SceShellCore`
3. Reading the process's `p_vmspace` to get its page table root

This is done once during Stage 3 initialization. If ShellCore is not found (unlikely on a running PS5), the patches are skipped.

### Patch Format

Each ShellCore patch is defined as:

```c
struct shellcore_patch {
    uint64_t offset;     // virtual address offset in ShellCore
    const char *data;    // replacement bytes
    size_t size;         // number of bytes to replace
};
```

FW 11.40 has 47 patches covering: debug settings, update blocks, game/app launch permissions, USB storage access, and content verification bypasses.
