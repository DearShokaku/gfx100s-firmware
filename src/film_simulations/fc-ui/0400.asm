@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
ldrsb r2, [r4, #9]
            cmp r2, #4
            bne previous
            movw r3, #49752
movt r3, #953
            mov r2, #22
            ldr pc, [pc, #-4]
            .word 0x043621B4
        previous:
            b #8817664
