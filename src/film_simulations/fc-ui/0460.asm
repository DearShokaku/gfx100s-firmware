@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
cmp r5, #20
            bne previous
            movw r3, #23876
movt r3, #420
            mov r2, #0
            strb r2, [r3, #0x20]
            mov r2, #4
            strb r2, [r3, #9]
            b #0x0213F154
        previous:
            b #8817728
