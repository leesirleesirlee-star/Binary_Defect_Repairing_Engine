ENTRY(_start)
PHDRS {
  text PT_LOAD FLAGS(5);
}
SECTIONS {
  . = 0x401000;
  .text : { *(.text*) } :text
  . = . + 0x100;
  .rodata : { *(.rodata*) } :text
  /DISCARD/ : { *(.note*) *(.comment*) *(.eh_frame*) *(.pdr*) *(.gnu*) }
}
