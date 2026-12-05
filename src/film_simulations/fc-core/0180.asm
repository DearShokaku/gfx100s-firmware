@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
cmp r1, #22
            moveq r3, #14
            beq #0x021a5720
            sub r1, r1, #1
            b #0x021a563c
