.intel_syntax noprefix
.text

/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ================================================================
 * KEKCALL entry  -  replaces sysent[SYS_getppid].sy_call
 * Called as: int handler(struct thread *td, void *uap)
 * ================================================================ */
.global kekcall_entry
.type kekcall_entry, @function
kekcall_entry:
    push    rbp
    mov     rbp, rsp
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8
    call    kekcall_handler_c
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    pop     rbp
    ret
.size kekcall_entry, .-kekcall_entry

/* ================================================================
 * isLoadable2 entry  -  replaces sceSblAuthMgrSmIsLoadable2 prologue
 * Called as: int handler(ctx, a1, a2, a3, auth_out)
 *
 * On entry (from JMP E9 patch at function prologue):
 *   [rsp]   = return address (the original caller)
 *   RDI     = ctx
 *   RSI     = a1
 *   RDX     = a2
 *   RCX     = a3
 *   R8      = auth_out
 *
 * Save all arg registers so passthrough can restore them and JMP
 * to the trampoline (same pattern as mailbox_entry).
 * ================================================================ */
.global isloadable2_entry
.type isloadable2_entry, @function
isloadable2_entry:
    push    rbp
    mov     rbp, rsp
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    /* Save all arg registers */
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    mov     r14, rcx
    mov     r15, r8

    call    isloadable2_handler_c

    test    eax, eax
    jnz     .Lil2_passthrough

    /* Handled: return 0 to the original caller */
    xor     eax, eax
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    pop     rbp
    ret

.Lil2_passthrough:
    /* Not handled: restore all args and jump to original */
    mov     rdi, rbx
    mov     rsi, r12
    mov     rdx, r13
    mov     rcx, r14
    mov     r8,  r15

    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    pop     rbp

    jmp     qword ptr [rip + g_isloadable2_resume]
.size isloadable2_entry, .-isloadable2_entry

/* ================================================================
 * Mailbox hook entry  -  patched into prologue of sceSblServiceMailbox.
 *
 * On entry:
 *   [rsp]   = return address (the mailbox caller's next instruction)
 *   RDI     = handle
 *   RSI     = ?
 *   RDX     = request
 *   RCX/R8/R9 = more args
 *
 * We read the return address to identify the caller, then dispatch
 * to the C handler. If the handler returns nonzero, we pass through
 * to the original code via the trampoline.
 * ================================================================ */
.global mailbox_entry
.type mailbox_entry, @function
mailbox_entry:
    push    rbp
    mov     rbp, rsp
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    /* Save all arg registers */
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    mov     r14, rcx
    mov     r15, r8
    push    r9

    /* Call C dispatcher:
       arg0 = caller return address (at [rbp+8])
       arg1 = original rdi (handle)
       arg2 = original rdx (request)
       arg3 = original rsi (caller's arg2, needed by trampoline)
       arg4 = caller's RBX (self_ctx for verifyHdr)
       arg5 = caller's R12 (ctx for decryptSelfBlock)
       arg6 (stack) = caller's RBP (for stack-frame ctx access) */
    sub     rsp, 16
    mov     rax, [rbp]
    mov     [rsp], rax

    mov     rdi, [rbp + 8]
    mov     rsi, rbx
    mov     rdx, r13
    mov     rcx, r12
    mov     r8,  [rbp - 8]
    mov     r9,  [rbp - 16]

    call    mailbox_handler_c
    add     rsp, 16

    pop     r9
    test    eax, eax
    jnz     .Lpassthrough

    /* Handled: return 0 to the mailbox caller */
    xor     eax, eax
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    pop     rbp
    ret

.Lpassthrough:
    /* Not handled: restore all args and jump to original mailbox */
    mov     rdi, rbx
    mov     rsi, r12
    mov     rdx, r13
    mov     rcx, r14
    mov     r8,  r15

    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    pop     rbp

    /* Jump to trampoline (saved prologue + jmp to original+N) */
    jmp     qword ptr [rip + g_mailbox_resume]
.size mailbox_entry, .-mailbox_entry

/* ================================================================
 * ASLR / wire_flag hook entry.
 *
 * JMPed to from the ASLR check point inside the exec path
 * (ktext + OFF_ASLR_RANDOMIZE).  NOT a function call  -  we're
 * mid-function, so we must save all volatile regs, call the
 * C handler, execute the destroyed ASLR-disable instructions,
 * and JMP to the continuation address past the randomize code.
 *
 * At entry:  RBX = imgp (image_params pointer, FW >= 8.00)
 *            RBP = caller's frame pointer
 * ================================================================ */
.global wire_flag_entry
.type wire_flag_entry, @function
wire_flag_entry:
    push    rax
    push    rcx
    push    rdx
    push    rsi
    push    rdi
    push    r8
    push    r9
    push    r10
    push    r11

    mov     rdi, rbx
    call    wire_flag_handler_c

    pop     r11
    pop     r10
    pop     r9
    pop     r8
    pop     rdi
    pop     rsi
    pop     rdx
    pop     rcx
    pop     rax

    /* Execute the destroyed ASLR-disable instructions:
       mov rax, [rbp - 0x60]
       mov qword [rax + 0x30], 0x400000 */
    mov     rax, [rbp - 0x60]
    mov     qword ptr [rax + 0x30], 0x400000

    /* Jump past the randomize code */
    jmp     qword ptr [rip + g_aslr_continuation]
.size wire_flag_entry, .-wire_flag_entry

