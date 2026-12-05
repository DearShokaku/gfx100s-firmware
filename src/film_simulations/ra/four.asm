@ 中文模块说明：RA成像参数ARM功能桥。
@ 方法说明：在固定地址执行当前RA参数映射，入口地址见assembly.json。
ldrb r3, [r5, #0x5a]
cmp r3, #13
bne stock_four
ldrb r3, [r5, #0x59]
cmp r3, #1
bne stock_four
ldrb r3, [r5, #0x4b]
cmp r3, #0
bne stock_four
ldrb r3, [r5, #0x142]
cmp r3, #0
bne stock_four

movw r2, #36288
movt r2, #498
mov r3, #0
ldrh r1, [r2]
str r1, [r0]
str r3, [r0, #4]
ldrh r1, [r2, #4]
str r1, [r0, #8]
str r3, [r0, #12]
ldrh r1, [r2, #6]
str r1, [r0, #16]
str r3, [r0, #20]
ldrh r1, [r2, #2]
str r1, [r0, #24]
str r3, [r0, #28]
bx lr
stock_four:
b #0x02194770
