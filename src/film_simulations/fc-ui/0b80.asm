@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
cmp r3, #0
bne previous
cmp r5, #0
cmpeq r4, #4
beq #8887360
previous:
b #8949836
