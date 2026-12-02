ENTRY(_start32)
SECTIONS {
  . = 0x100000;
  __kernel_start = .;
  .boot : ALIGN(8) { KEEP(*(.multiboot2)) *(.boot32) }
  .text : ALIGN(4096) { *(.text .text.*) }
  .rodata : ALIGN(4096) { *(.rodata .rodata.*) }
  .data : ALIGN(4096) { *(.data .data.*) *(.got .got.*) }
  .bss : ALIGN(4096) { *(.bss .bss.*) *(COMMON) }
  . = ALIGN(4096);
  __kernel_end = .;
  /DISCARD/ : { *(.eh_frame*) *(.comment) *(.note*) }
}
