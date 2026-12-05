/* 中文模块说明：紧凑SD映像的ARM还原入口，表结构与FujiMod PackedStage保持一致。 */
.syntax unified
.arm
.section .text,"ax",%progbits
.global gfx_packed_entry
.global gfx_packed_header
.global gfx_packed_records

/* 方法说明：ROM读取路线先把还原程序搬入工作区，再执行复制和清零；Fast路线由上游提前完成同一张表。 */
gfx_packed_entry:
    adr r10, gfx_packed_header
    adr r0, gfx_packed_entry
    ldr r1, [r10]
    mov r12, r1
    ldr r2, [r10, #4]
1:
    ldmia r0!, {r3-r9, r11}
    stmia r1!, {r3-r9, r11}
    subs r2, r2, #32
    bne 1b
    add r12, r12, #(gfx_packed_relocated-gfx_packed_entry)
    bx r12

/* 方法说明：按高地址到低地址执行互不重叠的32字节对齐复制，再恢复所有零页及原复位向量。 */
gfx_packed_relocated:
    adr r10, gfx_packed_header
    adr r11, gfx_packed_records
    ldr r12, [r10, #24]
2:
    cmp r12, #0
    beq 4f
    ldmia r11!, {r0-r2}
3:
    ldmia r1!, {r3-r9, lr}
    stmia r0!, {r3-r9, lr}
    subs r2, r2, #32
    bne 3b
    subs r12, r12, #1
    b 2b
4:
    ldr r12, [r10, #28]
    mov r3, #0
    mov r4, #0
    mov r5, #0
    mov r6, #0
    mov r7, #0
    mov r8, #0
    mov r9, #0
    mov lr, #0
5:
    cmp r12, #0
    beq 7f
    ldmia r11!, {r0, r2}
6:
    stmia r0!, {r3-r9, lr}
    subs r2, r2, #32
    bne 6b
    subs r12, r12, #1
    b 5b
7:
    ldr r12, [r10, #12]
    ldr r11, [r10, #16]
    ldr r9, [r10, #20]
    ldr r0, [r10, #8]
    ldr r2, [r10, #4]
8:
    str r3, [r0], #4
    subs r2, r2, #4
    bne 8b
    str r9, [r11]
    dsb sy
    isb sy
    mov r0, #0
    bx r12
.balign 32
gfx_packed_header:
    .space 32
gfx_packed_records:
