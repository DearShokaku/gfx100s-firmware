@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
cmp r1, #0xc00
            moveq r3, #18
            strbeq r3, [r0, #0x3a9]
            bxeq lr
            b #8795648
