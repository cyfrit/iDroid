// SPDX-License-Identifier: GPL-3.0-or-later
//
// Fault-contained 32-bit guest word store & atomic CAS on x86-64 (SysV & Win64).
// Mirrors kernel/entry.S lines 274-314.

    .text
    .p2align 4

    .globl idroid_guest_word_fault_lo
    .globl idroid_guest_word_fault_hi
    .globl idroid_guest_word_recover
    .globl idroid_guest_store32
    .globl idroid_guest_cas32

#if defined(_WIN32)
// Win64 ABI: arg0=rcx, arg1=rdx, arg2=r8
idroid_guest_word_fault_lo:
idroid_guest_store32:
    movl %edx, (%rcx)
    xorl %eax, %eax
    ret

// int idroid_guest_cas32(uint32_t* addr, uint32_t* expected, uint32_t desired)
// Returns 1 on swap, 0 on mismatch (*expected updated), -1 on fault.
idroid_guest_cas32:
    movl (%rdx), %eax
    lock cmpxchgl %r8d, (%rcx)
idroid_guest_word_fault_hi:
    jne 1f
    movl $1, %eax
    ret
1:
    movl %eax, (%rdx)
    xorl %eax, %eax
    ret
idroid_guest_word_recover:
    movl $-1, %eax
    ret
#else
// Linux SysV ABI: arg0=rdi, arg1=rsi, arg2=rdx
    .type idroid_guest_store32, @function
idroid_guest_word_fault_lo:
idroid_guest_store32:
    movl %esi, (%rdi)
    xorl %eax, %eax
    ret
    .size idroid_guest_store32, .-idroid_guest_store32

    .type idroid_guest_cas32, @function
idroid_guest_cas32:
    movl (%rsi), %eax
    lock cmpxchgl %edx, (%rdi)
idroid_guest_word_fault_hi:
    jne 1f
    movl $1, %eax
    ret
1:
    movl %eax, (%rsi)
    xorl %eax, %eax
    ret
idroid_guest_word_recover:
    movl $-1, %eax
    ret
    .size idroid_guest_cas32, .-idroid_guest_cas32

    .section .note.GNU-stack,"",@progbits
#endif
