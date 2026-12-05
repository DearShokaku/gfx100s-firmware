@ 中文模块说明：RA成像参数ARM功能桥。
@ 方法说明：在固定地址执行当前RA参数映射，入口地址见assembly.json。
ldrb r3, [r0, #0x5a]
cmp r3, #13
bne stock_chrome
ldrb r3, [r0, #0x59]
cmp r3, #1
bne stock_chrome
ldrb r3, [r0, #0x4b]
cmp r3, #0
bne stock_chrome
ldrb r3, [r0, #0x142]
cmp r3, #0
bne stock_chrome

ldrb r3, [r0, #0x55]
cmp r3, #2
bhi stock_chrome
ldrb r12, [r0, #0x56]
cmp r12, #2
bhi stock_chrome
push {r4, r5, r6, lr}
mov r4, r1
add r5, r3, r3, lsl #1
add r5, r5, r12
bl #0x0219a1dc
movw r0, #36572
movt r0, #498
mov r2, #25
mla r0, r5, r2, r0
movw r2, #36320
movt r2, #498
add r1, r4, #2
mov r3, #25
mov r6, #6
chrome_loop:
ldrb r5, [r0], #1
mla r12, r5, r6, r2
ldrh r5, [r12]
strh r5, [r1], #2
ldrh r5, [r12, #2]
strh r5, [r1], #2
ldrh r5, [r12, #4]
strh r5, [r1], #2
subs r3, r3, #1
bne chrome_loop
pop {r4, r5, r6, pc}
stock_chrome:
b #0x0219a1dc
