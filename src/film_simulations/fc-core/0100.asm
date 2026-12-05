@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
cmp r1, #4
            bne previous
            cmp r0, #0
            beq previous
            movw r3, #4096
movt r3, #135
            str r3, [r0]
            mov r0, #1
            bx lr
        previous:
            str fp, [sp, #-4]!
            add fp, sp, #0
            b #0x011d5dd8
