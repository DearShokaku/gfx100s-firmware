@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
sub r3, r0, #0x2000
            cmp r3, #7
            bne previous
            str r0, [r7, #4]
            push {r0, r1, r2, r3, ip, lr}
            movw r0, #17300
movt r0, #136
            strh r4, [r0, #0x14]
            strh r5, [r0, #0x16]
            movw ip, #24928
movt ip, #959
            blx ip
            pop {r0, r1, r2, r3, ip, lr}
            mov r3, #255
            strb r3, [r7, #0x3d]
            strb r3, [r7, #0x3e]
            strb r3, [r7, #0x3f]
            strh r4, [r7, #0x14]
            ldr pc, [pc, #-4]
            .word 0x03D9EFB4
        previous:
            b #8821760
