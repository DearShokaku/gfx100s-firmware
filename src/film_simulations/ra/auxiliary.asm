@ 中文模块说明：RA成像参数ARM功能桥。
@ 方法说明：在固定地址执行当前RA参数映射，入口地址见assembly.json。
ldrb r3, [r0, #0x5a]
cmp r3, #13
bne stock_aux
ldrb r3, [r0, #0x59]
cmp r3, #1
bne stock_aux
ldrb r3, [r0, #0x4b]
cmp r3, #0
bne stock_aux
ldrb r3, [r0, #0x142]
cmp r3, #0
bne stock_aux

ldrb r3, [r0, #0x79]
cmp r3, #3
bhi stock_aux
ldrb r3, [r0, #0x78]
cmp r3, #2
bhi stock_aux
push {r4, lr}
mov r4, r1
bl stock_aux
movw r2, #36296
movt r2, #498
mov r3, #1
strb r3, [r4, #4]
add r1, r4, #0x5c
mov r3, #12
aux_loop:
ldrh r0, [r2], #2
strh r0, [r1], #2
subs r3, r3, #1
bne aux_loop
pop {r4, pc}
stock_aux:
push {r4, r5, r6, fp, lr}
b #0x02194d5c
