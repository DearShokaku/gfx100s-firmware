@ 中文模块说明：RA成像参数ARM功能桥。
@ 方法说明：在固定地址执行当前RA参数映射，入口地址见assembly.json。
ldrb r3, [r0, #0x5a]
cmp r3, #13
bne stock_curve
ldrb r3, [r0, #0x59]
cmp r3, #1
bne stock_curve
ldrb r3, [r0, #0x4b]
cmp r3, #0
bne stock_curve
ldrb r3, [r0, #0x142]
cmp r3, #0
bne stock_curve

ldrb r3, [r1, #2]
cmp r3, #0
bne stock_curve
ldrb r3, [r1]
cmp r3, #4
bhi stock_curve
ldrb r3, [r1, #1]
cmp r3, #5
bhi stock_curve
ldrb r3, [r0, #0x53]
cmp r3, #16
bhi stock_curve
ldrb r3, [r0, #0x54]
cmp r3, #16
bhi stock_curve
mov r3, #253
strb r3, [r0, #0x89]
push {r4-r11, lr}
mov r4, r2
movw r12, #33920
movt r12, #498
ldrb r3, [r1]
mov r2, #6
mul r3, r2, r3
ldrb r2, [r1, #1]
add r3, r3, r2
ldrb r2, [r0, #0x79]
cmp r2, #0
addne r3, r3, #30
ldrb r3, [r12, r3]
mov r2, #17
mul r3, r2, r3
movw r12, #33980
movt r12, #498
add r12, r12, r3
ldrb r11, [r12]
ldrb r1, [r0, #0x54]
ldrb r2, [r0, #0x53]
movw r3, #36248
movt r3, #498
ldrb r9, [r3, r1]
ldrb r10, [r3, r2]
subs r1, r1, #1
movmi r1, #0
lsr r1, r1, #2
add r1, r12, r1, lsl #1
ldrb r5, [r1, #1]
ldrb r6, [r1, #2]
subs r2, r2, #1
movmi r2, #0
lsr r2, r2, #2
add r2, r12, r2, lsl #1
ldrb r7, [r2, #9]
ldrb r8, [r2, #10]
mov r3, #80
mul r5, r3, r5
mul r6, r3, r6
mul r7, r3, r7
mul r8, r3, r8
movw r0, #34168
movt r0, #498
add r5, r0, r5
add r6, r0, r6
add r7, r0, r7
add r8, r0, r8
movw r12, #65535
mov lr, #0
curve_loop:
cmp lr, r11
movlo r0, r5
movlo r1, r6
movlo r2, r9
movhs r0, r7
movhs r1, r8
movhs r2, r10
add r0, r0, lr, lsl #1
add r1, r1, lr, lsl #1
ldrh r0, [r0]
ldrh r1, [r1]
sub r1, r1, r0
mul r1, r2, r1
adds r2, r1, #64
addmi r2, r1, #191
add r0, r0, r2, asr #7
cmp r0, r12
movgt r0, r12
strh r0, [r4], #2
add lr, lr, #1
cmp lr, #40
blo curve_loop
pop {r4-r11, pc}
stock_curve:
push {r4, r5, r6, r7, r8, fp, lr}
b #0x021935a8
