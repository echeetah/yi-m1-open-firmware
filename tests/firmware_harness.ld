/* Emulator fixture, deliberately outside the vendor image's addresses. */
ENTRY(m1_reset)
PHDRS {
    code PT_LOAD FLAGS(5);
    ram PT_LOAD FLAGS(6);
}
SECTIONS {
    . = 0x10000000;
    .text : { *(.text.m1_reset) *(.text*) } :code
    .rodata : { *(.rodata*) } :code
    . = ALIGN(0x1000);
    .data : { *(.data*) } :ram
    .bss (NOLOAD) : { *(.bss*) *(COMMON) } :ram
    /DISCARD/ : { *(.comment) *(.note*) *(.ARM.attributes) }
}
