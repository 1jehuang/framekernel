/* Linked at 0 with vvar_page one page below the image (kernel maps them adjacent). */
SECTIONS
{
	vvar_page = . - 4096;
	. = SIZEOF_HEADERS;
	.hash		: { *(.hash) }			:text
	.gnu.hash	: { *(.gnu.hash) }
	.dynsym		: { *(.dynsym) }
	.dynstr		: { *(.dynstr) }
	.gnu.version	: { *(.gnu.version) }
	.gnu.version_d	: { *(.gnu.version_d) }
	.dynamic	: { *(.dynamic) }		:text	:dynamic
	.text		: { *(.text*) }			:text
	/DISCARD/	: { *(.data*) *(.bss*) *(.eh_frame*) *(.note*) *(.comment) }
}
PHDRS
{
	text	PT_LOAD FLAGS(5) FILEHDR PHDRS;
	dynamic	PT_DYNAMIC FLAGS(4);
}
VERSION
{
	LINUX_2.6 {
	global:
		clock_gettime; __vdso_clock_gettime;
		gettimeofday; __vdso_gettimeofday;
		time; __vdso_time;
	local: *;
	};
}
