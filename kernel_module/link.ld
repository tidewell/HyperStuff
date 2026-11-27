ENTRY(kekcall_entry)
EXTERN(isloadable2_entry)
EXTERN(mailbox_entry)
SECTIONS
{
  . = 0;

  .config : {
    *(.config .config.*)
  }
  . = ALIGN(256);

  .text : {
    entry.o(.text .text.*)
    *(.text .text.*)
  }
  .rodata : { *(.rodata .rodata.*) }
  .data   : {
    *(.data .data.*)
    /* Merge BSS into data so it's included in the flat binary (zeroed) */
    *(.bss .bss.*)
  }

  /DISCARD/ : {
    *(.eh_frame .eh_frame_hdr)
    *(.note .note.*)
    *(.comment)
    *(.dynamic)
    *(.dynsym)
    *(.dynstr)
    *(.gnu.hash)
    *(.got .got.plt)
    *(.plt .plt.sec)
    *(.rela.*)
  }
}
