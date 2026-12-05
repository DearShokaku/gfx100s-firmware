@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
ldrb r3, [r0, #0x5a]
            cmp r3, #14
            bne previous
            ldrb r3, [r0, #0x59]
            cmp r3, #1
            bne previous
            ldrb r3, [r0, #0x4b]
            cmp r3, #0
            bne previous
            ldrb r3, [r0, #0x142]
            cmp r3, #0
            bne previous
        
            mov r0, #4
            bx lr
        previous:
            b #32670276
