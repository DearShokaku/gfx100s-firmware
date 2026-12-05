@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
sub r3, r4, #0x2000
cmp r3, #13
bne #8792704
movw r4, #8208
movt r4, #65280
ldr pc, [pc, #-4]
.word 0x03BF5D50
