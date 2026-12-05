@ 中文模块说明：RA成像参数ARM功能桥。
@ 方法说明：在固定地址执行当前RA参数映射，入口地址见assembly.json。
ldrb r3, [r0, #0x5a]
cmp r3, #13
bne stock_lut
ldrb r3, [r0, #0x59]
cmp r3, #1
bne stock_lut
ldrb r3, [r0, #0x4b]
cmp r3, #0
bne stock_lut
ldrb r3, [r0, #0x142]
cmp r3, #0
bne stock_lut

mov r0, #3
bx lr
stock_lut:
push {fp, lr}
b #0x02198ffc
