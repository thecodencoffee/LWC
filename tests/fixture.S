/* A complete original AMD64 PE32+ test image, emitted by the Linux assembler.
 * Section RVAs differ from file offsets; no Windows SDK or PE linker needed. */
.section .text
image:
    .short 0x5a4d
    .org 0x3c
    .long 0x80
    .org 0x80
    .long 0x4550
    .short 0x8664, 4
    .long 0,0,0
    .short 0xf0, 0x22
    .short 0x20b
    .byte 0,0
    .long 0x200,0x600,0
    .long 0x1000,0x1000
    .quad 0x140000000
    .long 0x1000,0x200
    .short 6,0,0,0,6,0
    .long 0,0x5000,0x400,0
    .short 3,0x160
    .quad 0x100000,0x1000,0x100000,0x1000
    .long 0,16
    .long 0,0
    .long 0x3000,40
    .long 0,0
    .long 0,0
    .long 0,0
    .long 0x4000,12
    .zero 80
    /* IMAGE_SECTION_HEADER */
    .ascii ".text\0\0\0"
    .long 0x200,0x1000,0x200,0x400,0,0
    .short 0,0
    .long 0x60000020
    .ascii ".data\0\0\0"
    .long 0x200,0x2000,0x200,0x600,0,0
    .short 0,0
    .long 0xc0000040
    .ascii ".idata\0\0"
    .long 0x200,0x3000,0x200,0x800,0,0
    .short 0,0
    .long 0xc0000040
    .ascii ".reloc\0\0"
    .long 0x200,0x4000,0x200,0xa00,0,0
    .short 0,0
    .long 0x42000040
    .org 0x400
    .set data_delta, 0x2000-0x600-(0x1000-0x400)
    .set import_delta, 0x3000-0x800-(0x1000-0x400)
entry:
    sub $40,%rsp
    mov $-11,%ecx
    call *iat+import_delta(%rip)
    mov %rax,%rcx
    mov message_pointer+data_delta(%rip),%rdx
    mov $12,%r8d
    lea written+data_delta(%rip),%r9
    movq $0,32(%rsp)
    call *iat+8+import_delta(%rip)
    test %eax,%eax
    jz failed
    cmpl $12,written+data_delta(%rip)
    jne failed
    mov $42,%ecx
    call *iat+16+import_delta(%rip)
failed:
    mov $1,%ecx
    call *iat+16+import_delta(%rip)
    ud2
    .org 0x600
data:
message: .ascii "Hello, LWC!\n"
written: .long 0
message_pointer: .quad 0x140002000
    .org 0x800
imports:
    .long 0x3000+lookup-imports,0,0,0x3000+dll-imports,0x3000+iat-imports
    .zero 20
lookup:
    .quad 0x3000+nget-imports,0x3000+nwrite-imports,0x3000+nexit-imports,0
iat:
    .quad 0x3000+nget-imports,0x3000+nwrite-imports,0x3000+nexit-imports,0
dll: .asciz "KERNEL32.dll"
nget: .short 0
    .asciz "GetStdHandle"
nwrite: .short 0
    .asciz "WriteFile"
nexit: .short 0
    .asciz "ExitProcess"
    .org 0xa00
    .long 0x2000,12
    .short 0xa000 + message_pointer-data, 0
    .org 0xc00
