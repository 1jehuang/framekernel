/* Static non-PIE ET_EXEC built two ways:
   - nopie_lo: plain gcc -static -no-pie (glibc, linked at 0x400000).
   - nopie_hi: -nostdlib -mcmodel=large linked at 0x9000000000, inside the
     rust-kernel user range.
   Exit 42 only if the image runs at its fixed link address: the absolute
   address of `marker` stored in .data (no runtime relocations in ET_EXEC)
   must equal the runtime RIP-relative address, and .bss must be zero. */
static int marker;
static int *volatile abs_marker = &marker; /* absolute, fixed at link time */
static long bss_word;

static int check(void) {
    int *rip_rel;
    __asm__("lea marker(%%rip), %0" : "=r"(rip_rel));
    if (abs_marker != rip_rel) return 4;
    if (bss_word != 0) return 5;
    return 42;
}

#ifdef NOSTDLIB
__attribute__((noreturn)) void _start(void) {
    long code = check();
    __asm__ volatile("syscall" ::"a"(231L), "D"(code));
    __builtin_unreachable();
}
#else
int main(void) { return check(); }
#endif
