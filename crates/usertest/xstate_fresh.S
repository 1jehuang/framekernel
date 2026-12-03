/* Freshly exec'd image: YMM15 upper half must be in the zero init state.
   Exit 0 when clean, 1 when another task's AVX state leaked in. A kernel that
   did not enable AVX faults here (SIGILL), which also fails the acceptance. */
    .globl _start
    .text
_start:
    vextractf128 $1, %ymm15, %xmm0
    vptest %xmm0, %xmm0
    setnz %dil
    movzbl %dil, %edi
    mov $60, %eax
    syscall
    .section .note.GNU-stack,"",@progbits
