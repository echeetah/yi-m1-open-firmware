ENTRY(test_irq_clobber)
SECTIONS {
    . = 0x20000000;
    .text : { *(.text*) *(.rodata*) }
    /DISCARD/ : { *(.comment) *(.note*) *(.ARM.attributes) }
}
