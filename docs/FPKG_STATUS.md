# FPKG Status

## Current State

FPKG (fake PKG) installation is **not implemented** in HyperStuff. The FPKG subsystem (`fpkg.c`) is a stub that returns without action.

FSELF loading (launching fake-signed games and apps) **does work**. This is the more common use case - installing an FSELF-signed game via the existing package installer and launching it from the home screen.

## Why FPKG Is Not Implemented

FPKG support requires intercepting the PFS (PlayStation File System) crypto layer to bypass package verification during installation. The crypto hooks are complex:

1. **Mailbox interception for PFS keys**: Four additional mailbox return addresses must be matched (`verify_super_block`, `verify_image`, `pfs_clear_key_1`, `pfs_clear_key_2`).

2. **CryptAsync redirection**: The `sceSblServiceCryptAsync` function must be hooked to intercept AES-XTS encryption/decryption operations on PFS sectors. This function is called with scatter-gather lists and operates asynchronously.

3. **PFS key management**: The `sceSblPfsSetKeys` function must be hooked to capture or inject PFS decryption keys.

4. **Kernel module crypto engine**: The kernel module already includes the PFS crypto engine (`pfs_crypto.c`, `km_sha256.c`, `isal_wrapper.c` with AES-NI + AVX support), but the userspace-to-kernel-module wiring for FPKG operations is not connected.

The mailbox return addresses for FPKG operations ARE present in the offset files (they are sourced from kstuff-lite). The kernel module crypto code IS compiled. The gap is in the userspace dispatcher logic that would route FPKG mailbox operations to the kernel module's crypto engine.

## What Works Without FPKG

- FSELF loading (the primary use case for running homebrew and backups)
- NPDRM debug RIF decryption
- All KEKCALL operations
- ShellCore patches (debug settings, update blocks, etc.)
- USB storage access and loader functionality

## How to Add FPKG Support

For a developer wanting to implement FPKG:

### 1. Wire FPKG Mailbox Operations

In `fself.c` (or a new FPKG-specific handler), add cases for the FPKG mailbox return addresses:

```c
case OFF_MAILBOX_LR_VERIFY_SUPER_BLOCK:
    // Handle PFS super block verification
    break;
case OFF_MAILBOX_LR_VERIFY_IMAGE:
    // Handle PFS image verification
    break;
case OFF_MAILBOX_LR_PFS_CLEAR_KEY_1:
case OFF_MAILBOX_LR_PFS_CLEAR_KEY_2:
    // Intercept PFS key setup
    break;
```

### 2. Hook CryptAsync

Add a JMP hook on `sceSblServiceCryptAsync` (offset `OFF_SCESBLSERVICECRYPTASYNC`). The hook handler must:

- Parse the scatter-gather operation descriptor
- Determine if this is a PFS operation (by checking the key slot or operation type)
- For PFS operations: forward to the kernel module's crypto engine via KEKCALL
- For other operations: pass through to the original function via trampoline

### 3. Hook PfsSetKeys

Add a JMP hook on `sceSblPfsSetKeys` (offset `OFF_SCESBLPFSSETKEYS`). This captures the PFS decryption keys that the system would normally send to the SPU.

### 4. Connect the Kernel Module

The kernel module's `pfs_crypto.c` already implements:
- AES-XTS encryption/decryption (via ISA-L / AES-NI)
- RSA signature verification
- HMAC-SHA256

Add a new KEKCALL command to invoke these from userspace, passing the scatter-gather list and key material.

### 5. Reference

kstuff-lite's FPKG implementation in `prosper0gdb/fpkg.py` and `kstuff.c` shows the complete flow. The key insight is that FPKG replaces SPU-accelerated crypto with CPU-side crypto, handling the same data formats but doing the work in software.

## Kstuff-NG

There is a separate project (kstuff-ng, by the same author as kstuff-lite) that may add FPKG support for newer firmwares. If kstuff-ng implements FPKG, its approach could be adapted for HyperStuff's direct-patch architecture.
