ENTRY(_start32)
SECTIONS {
  . = 0x100000;
  __kernel_start = .;
  .boot : ALIGN(8) { KEEP(*(.multiboot2)) *(.boot32) }
  .text : ALIGN(4096) { *(.text .text.*) }
  /* KPTI: mapped into every user page table; page-aligned and padded. */
  .kentry : ALIGN(4096) { __kentry_start = .; KEEP(*(.kentry)) . = ALIGN(4096); __kentry_end = .; }
  .rodata : ALIGN(4096) { *(.rodata .rodata.*) }
  .data.rel.ro : ALIGN(8) { *(.data.rel.ro .data.rel.ro.*) }
  .dynamic : { *(.dynamic) }
  .rela.dyn : ALIGN(8) { __rela_start = .; *(.rela.dyn .rela.*) __rela_end = .; }
  .kdata : ALIGN(4096) { __kdata_start = .; KEEP(*(.kdata)) . = ALIGN(4096); __kdata_end = .; }
  .data : ALIGN(4096) { *(.data .data.*) *(.got .got.*) }
  .bss : ALIGN(4096) { *(.bss .bss.*) *(COMMON) }
  . = ALIGN(4096);
  __kernel_end = .;
  /DISCARD/ : { *(.eh_frame*) *(.comment) *(.note*) *(.interp) *(.dynsym) *(.dynstr) *(.hash) *(.gnu.hash) }
}
/* GRUB loads the static-pie image at its link address, so the 32-bit entry
   (which runs before relocation) uses these link-time absolute aliases. */
ABS_BIOS_BOOT_STACK_TOP = ABSOLUTE(BIOS_BOOT_STACK_TOP);
ABS_BIOS_PDPT = ABSOLUTE(BIOS_PDPT);
ABS_BIOS_PDS = ABSOLUTE(BIOS_PDS);
ABS_BIOS_PML4 = ABSOLUTE(BIOS_PML4);
ABS_bios_gdt_ptr = ABSOLUTE(bios_gdt_ptr);
ABS_bios_gdt = ABSOLUTE(bios_gdt);
ABS_bios_long_mode = ABSOLUTE(bios_long_mode);
