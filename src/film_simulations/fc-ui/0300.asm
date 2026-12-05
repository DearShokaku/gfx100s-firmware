@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
sub r3, r5, #0x2000
cmp r3, #13
movweq r5, #8208
movteq r5, #65280
b #8783040
