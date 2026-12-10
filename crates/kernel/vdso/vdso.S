/*
 * rust-kernel x86_64 vDSO: CLOCK_REALTIME/MONOTONIC(-RAW/-COARSE)/BOOTTIME,
 * gettimeofday and time without a syscall. Regenerate vdso.so with ./build.sh.
 *
 * vvar page (one page below the vDSO text, kernel-written, user read-only):
 *   0  u32 seq          odd while the kernel updates the page
 *   8  u64 base_tsc
 *   16 u64 base_ns      CLOCK_MONOTONIC at base_tsc
 *   24 u32 mult         ns = base_ns + ((tsc - base_tsc) * mult) >> shift
 *   28 u32 shift
 *   32 u64 realtime_off CLOCK_REALTIME - CLOCK_MONOTONIC
 *   40 u64 mono_syscall nonzero: CLOCK_MONOTONIC* and BOOTTIME use the syscall (the task's
 *                       MONOTONIC lags after a snapshot thaw, timens style)
 * Must match kernel::clock::Vvar.
 */
	.text

/* rax = ns on the clock selected by r8 (0 mono, 1 real). Clobbers rcx rdx r9 r10 r11. */
	.p2align 4
read_ns:
	lea	vvar_page(%rip), %r9
1:	mov	(%r9), %r11d
	test	$1, %r11d
	jnz	2f
	lfence
	rdtsc
	shl	$32, %rdx
	or	%rdx, %rax
	sub	8(%r9), %rax
	jae	3f
	xor	%eax, %eax		/* before base_tsc: clamp to base_ns */
3:	mov	24(%r9), %r10d
	mul	%r10
	mov	28(%r9), %ecx
	shrd	%cl, %rdx, %rax
	test	$64, %cl
	cmovnz	%rdx, %rax
	add	16(%r9), %rax
	test	%r8d, %r8d
	jz	4f
	add	32(%r9), %rax
4:	cmp	(%r9), %r11d
	jne	1b
	ret
2:	pause
	jmp	1b

/* int clock_gettime(clockid_t, struct timespec *) */
	.globl	__vdso_clock_gettime
	.type	__vdso_clock_gettime, @function
	.p2align 4
__vdso_clock_gettime:
	xor	%r8d, %r8d
	cmpq	$0, vvar_page+40(%rip)	/* lagged MONOTONIC/BOOTTIME: syscall */
	jne	8f
	cmp	$7, %edi		/* CLOCK_BOOTTIME */
	je	5f
	cmp	$1, %edi		/* CLOCK_MONOTONIC */
	je	5f
	cmp	$4, %edi		/* CLOCK_MONOTONIC_RAW */
	je	5f
	cmp	$6, %edi		/* CLOCK_MONOTONIC_COARSE */
	je	5f
8:
	inc	%r8d
	test	%edi, %edi		/* CLOCK_REALTIME */
	je	5f
	cmp	$5, %edi		/* CLOCK_REALTIME_COARSE */
	je	5f
	mov	$228, %eax		/* everything else: the real syscall */
	syscall
	ret
5:	mov	%rsi, %rdi
	call	read_ns
	xor	%edx, %edx
	mov	$1000000000, %ecx
	div	%rcx
	mov	%rax, (%rdi)
	mov	%rdx, 8(%rdi)
	xor	%eax, %eax
	ret
	.size	__vdso_clock_gettime, .-__vdso_clock_gettime

/* int gettimeofday(struct timeval *, struct timezone *): tz ignored, as the syscall. */
	.globl	__vdso_gettimeofday
	.type	__vdso_gettimeofday, @function
	.p2align 4
__vdso_gettimeofday:
	test	%rdi, %rdi
	jz	6f
	mov	$1, %r8d
	call	read_ns
	xor	%edx, %edx
	mov	$1000000000, %ecx
	div	%rcx
	mov	%rax, (%rdi)
	mov	%rdx, %rax
	xor	%edx, %edx
	mov	$1000, %ecx
	div	%rcx
	mov	%rax, 8(%rdi)
6:	xor	%eax, %eax
	ret
	.size	__vdso_gettimeofday, .-__vdso_gettimeofday

/* time_t time(time_t *) */
	.globl	__vdso_time
	.type	__vdso_time, @function
	.p2align 4
__vdso_time:
	mov	$1, %r8d
	call	read_ns
	xor	%edx, %edx
	mov	$1000000000, %ecx
	div	%rcx
	test	%rdi, %rdi
	jz	7f
	mov	%rax, (%rdi)
7:	ret
	.size	__vdso_time, .-__vdso_time

	.weak	clock_gettime, gettimeofday, time
	.set	clock_gettime, __vdso_clock_gettime
	.set	gettimeofday, __vdso_gettimeofday
	.set	time, __vdso_time
	.section .note.GNU-stack,"",@progbits
