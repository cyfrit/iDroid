// SPDX-License-Identifier: GPL-3.0-or-later
//
// Fault-contained leaf direct-memory probes and JIT fault recovery epilogues
// for x86-64 Linux (SysV ABI) and Windows (Win64 ABI).

    .text
    .p2align 4

#if defined(_WIN32)
    .globl idroid_direct_probe_lo
idroid_direct_probe_lo:

    .globl idroid_probe_load8
idroid_probe_load8:
    movzbl (%rcx), %eax
    movb %al, (%rdx)
    movl $1, %eax
    ret

    .globl idroid_probe_load16
idroid_probe_load16:
    movzwl (%rcx), %eax
    movw %ax, (%rdx)
    movl $1, %eax
    ret

    .globl idroid_probe_load32
idroid_probe_load32:
    movl (%rcx), %eax
    movl %eax, (%rdx)
    movl $1, %eax
    ret

    .globl idroid_probe_load64
idroid_probe_load64:
    movq (%rcx), %rax
    movq %rax, (%rdx)
    movl $1, %eax
    ret

    .globl idroid_probe_load128_aligned
idroid_probe_load128_aligned:
    movdqa (%rcx), %xmm0
    movdqu %xmm0, (%rdx)
    movl $1, %eax
    ret

    .globl idroid_probe_store8
idroid_probe_store8:
    movb %dl, (%rcx)
    movl $1, %eax
    ret

    .globl idroid_probe_store16
idroid_probe_store16:
    movw %dx, (%rcx)
    movl $1, %eax
    ret

    .globl idroid_probe_store32
idroid_probe_store32:
    movl %edx, (%rcx)
    movl $1, %eax
    ret

    .globl idroid_probe_store64
idroid_probe_store64:
    movq %rdx, (%rcx)
    movl $1, %eax
    ret

    .globl idroid_probe_store128_aligned
idroid_probe_store128_aligned:
    movq %rdx, %xmm0
    movq %r8, %xmm1
    punpcklqdq %xmm1, %xmm0
    movdqa %xmm0, (%rcx)
    movl $1, %eax
    ret

    .globl idroid_probe_cas8
idroid_probe_cas8:
    movb (%rdx), %al
    lock cmpxchgb %r8b, (%rcx)
    movb %al, (%rdx)
    movl $1, %eax
    ret

    .globl idroid_probe_cas16
idroid_probe_cas16:
    movw (%rdx), %ax
    lock cmpxchgw %r8w, (%rcx)
    movw %ax, (%rdx)
    movl $1, %eax
    ret

    .globl idroid_probe_cas32
idroid_probe_cas32:
    movl (%rdx), %eax
    lock cmpxchgl %r8d, (%rcx)
    movl %eax, (%rdx)
    movl $1, %eax
    ret

    .globl idroid_probe_cas64
idroid_probe_cas64:
    movq (%rdx), %rax
    lock cmpxchgq %r8, (%rcx)
    movq %rax, (%rdx)
    movl $1, %eax
    ret

    .globl idroid_direct_probe_hi
idroid_direct_probe_hi:

    .globl idroid_direct_probe_recover
idroid_direct_probe_recover:
    xorl %eax, %eax
    ret

    .globl idroid_probe_cas128
idroid_probe_cas128:
    pushq %rbx
    movq %rcx, %r10
    movq %rdx, %r11
    movq (%r11), %rax
    movq 8(%r11), %rdx
    movq %r8, %rbx
    movq %r9, %rcx
    .globl idroid_direct_cas128_lo
idroid_direct_cas128_lo:
    lock cmpxchg16b (%r10)
    .globl idroid_direct_cas128_hi
idroid_direct_cas128_hi:
    movq %rax, (%r11)
    movq %rdx, 8(%r11)
    popq %rbx
    movl $1, %eax
    ret
    .globl idroid_direct_cas128_recover
idroid_direct_cas128_recover:
    popq %rbx
    xorl %eax, %eax
    ret

    .globl idroid_jit_fault_epilogue_rbx
idroid_jit_fault_epilogue_rbx:
    .globl idroid_jit_fault_epilogue
idroid_jit_fault_epilogue:
    addq $0x28, %rsp
    popq %rbx
    popq %r15
    popq %r14
    popq %r13
    popq %rbp
    popq %r12
    ret
#else
    .globl idroid_direct_probe_lo
idroid_direct_probe_lo:

    .globl idroid_probe_load8
idroid_probe_load8:
    movzbl (%rdi), %eax
    movb %al, (%rsi)
    movl $1, %eax
    ret

    .globl idroid_probe_load16
idroid_probe_load16:
    movzwl (%rdi), %eax
    movw %ax, (%rsi)
    movl $1, %eax
    ret

    .globl idroid_probe_load32
idroid_probe_load32:
    movl (%rdi), %eax
    movl %eax, (%rsi)
    movl $1, %eax
    ret

    .globl idroid_probe_load64
idroid_probe_load64:
    movq (%rdi), %rax
    movq %rax, (%rsi)
    movl $1, %eax
    ret

    .globl idroid_probe_load128_aligned
idroid_probe_load128_aligned:
    movdqa (%rdi), %xmm0
    movdqu %xmm0, (%rsi)
    movl $1, %eax
    ret

    .globl idroid_probe_store8
idroid_probe_store8:
    movb %sil, (%rdi)
    movl $1, %eax
    ret

    .globl idroid_probe_store16
idroid_probe_store16:
    movw %si, (%rdi)
    movl $1, %eax
    ret

    .globl idroid_probe_store32
idroid_probe_store32:
    movl %esi, (%rdi)
    movl $1, %eax
    ret

    .globl idroid_probe_store64
idroid_probe_store64:
    movq %rsi, (%rdi)
    movl $1, %eax
    ret

    .globl idroid_probe_store128_aligned
idroid_probe_store128_aligned:
    movq %rsi, %xmm0
    movq %rdx, %xmm1
    punpcklqdq %xmm1, %xmm0
    movdqa %xmm0, (%rdi)
    movl $1, %eax
    ret

    .globl idroid_probe_cas8
idroid_probe_cas8:
    movb (%rsi), %al
    lock cmpxchgb %dl, (%rdi)
    movb %al, (%rsi)
    movl $1, %eax
    ret

    .globl idroid_probe_cas16
idroid_probe_cas16:
    movw (%rsi), %ax
    lock cmpxchgw %dx, (%rdi)
    movw %ax, (%rsi)
    movl $1, %eax
    ret

    .globl idroid_probe_cas32
idroid_probe_cas32:
    movl (%rsi), %eax
    lock cmpxchgl %edx, (%rdi)
    movl %eax, (%rsi)
    movl $1, %eax
    ret

    .globl idroid_probe_cas64
idroid_probe_cas64:
    movq (%rsi), %rax
    lock cmpxchgq %rdx, (%rdi)
    movq %rax, (%rsi)
    movl $1, %eax
    ret

    .globl idroid_direct_probe_hi
idroid_direct_probe_hi:

    .globl idroid_direct_probe_recover
idroid_direct_probe_recover:
    xorl %eax, %eax
    ret

    .globl idroid_probe_cas128
idroid_probe_cas128:
    pushq %rbx
    movq %rdi, %r10
    movq %rsi, %r11
    movq (%r11), %rax
    movq %rdx, %rbx
    movq 8(%r11), %rdx
    .globl idroid_direct_cas128_lo
idroid_direct_cas128_lo:
    lock cmpxchg16b (%r10)
    .globl idroid_direct_cas128_hi
idroid_direct_cas128_hi:
    movq %rax, (%r11)
    movq %rdx, 8(%r11)
    popq %rbx
    movl $1, %eax
    ret
    .globl idroid_direct_cas128_recover
idroid_direct_cas128_recover:
    popq %rbx
    xorl %eax, %eax
    ret

    .globl idroid_jit_fault_epilogue_rbx
idroid_jit_fault_epilogue_rbx:
    .globl idroid_jit_fault_epilogue
idroid_jit_fault_epilogue:
    addq $0x08, %rsp
    popq %rbx
    popq %r15
    popq %r14
    popq %r13
    popq %rbp
    popq %r12
    ret

#endif

    .globl idroid_aot_enter
idroid_aot_enter:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8, %rsp
    movq %rsp, (%rdx)
    movq %rdx, %rbx
    movq %rdi, %r12
    movq %rsi, %rax
    movq 0xf8(%r12), %rsi
    movq 0x00(%r12), %rdx
    movq 0x08(%r12), %rcx
    movq 0x10(%r12), %r8
    movq 0x18(%r12), %r9
    leaq 128(%r12), %rdi
    callq *%rax
    movq %rdx, 0x00(%r12)
    movq %rcx, 0xf8(%r12)
    movq $0, (%rbx)
    addq $8, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret

    .globl idroid_aot_fault_recover
idroid_aot_fault_recover:
    movq %rax, %rsp
    xorl %eax, %eax
    addq $8, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret

    .globl idroid_gc_aot_fault_recover
idroid_gc_aot_fault_recover:
    movq %rax, %rsp
    xorl %eax, %eax
    addq $8, %rsp
    popq %rbx
    popq %r15
    popq %r14
    popq %r13
    popq %rbp
    popq %r12
    ret

#if !defined(_WIN32)
    .section .note.GNU-stack,"",@progbits
#endif
