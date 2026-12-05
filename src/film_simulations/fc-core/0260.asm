@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
ldr r1, [r5, #0x21d]
            cmp r1, #21
            moveq r3, #23
            strbeq r3, [r4, #5]
            beq #0x02327988
            b #32673752
