@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
sub r3, r0, #0x2000
            sub r3, r3, #7
            cmp r3, #6
            bhi previous
            mov ip, r2
            movw r2, #12320
movt r2, #134
            ldr r2, [r2]
            add r2, r2, #56
            add r2, r2, r3, lsl #3
            cmp r1, #0
            ldrbne r2, [r2, #2]
            strbne r2, [r1]
            cmp r3, #5
            movlo r2, #36
            movhs r2, #48
            cmp ip, #0
            strhne r2, [ip]
            mov r0, #1
            bx lr
        previous:
            b #8791648
