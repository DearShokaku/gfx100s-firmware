@ 中文模块说明：RA成像参数ARM功能桥。
@ 方法说明：在固定地址执行当前RA参数映射，入口地址见assembly.json。
ldrb r3, [r5, #0x5a]
cmp r3, #13
bne stock_matrix
ldrb r3, [r5, #0x59]
cmp r3, #1
bne stock_matrix
ldrb r3, [r5, #0x4b]
cmp r3, #0
bne stock_matrix
ldrb r3, [r5, #0x142]
cmp r3, #0
bne stock_matrix

movw r0, #36268
movt r0, #498
sub r1, fp, #0x64
mov r2, #9
mov r3, #0
matrix_loop:
ldrh r12, [r0], #2
str r12, [r1], #4
str r3, [r1], #4
subs r2, r2, #1
bne matrix_loop
b #0x0219a9d0
stock_matrix:
sub r6, r6, #1
b #0x0219a904
