@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
push {r0, r1, r2, r3, ip, lr}
            mrs ip, cpsr
            push {r4, ip}
            cmp r2, #0
            bne bracket
            cmp sb, #0
            cmpeq r8, #4
            beq forte
            b previous
        bracket:
            cmp r2, #1
            bne previous
            mov r3, #0
            ldr r1, [fp, #-0x2c]
            movw r0, #0x451
            movw ip, #53616
movt ip, #1022
            blx ip
            cmp r0, #4
            bne previous
        forte:
            pop {r4, ip}
            msr cpsr_f, ip
            pop {r0, r1, r2, r3, ip, lr}
            mov r3, #0x4f
            str r3, [sp, #8]
            str r3, [sp, #4]
            str r3, [sp]
            mov r3, #0x26
            mov r2, r3
            mov r1, #0x14
            movw r0, #26192
movt r0, #136
            movw ip, #6784
movt ip, #963
            blx ip
            strh r7, [r0, #0x14]
            ldr r2, [fp, #-0x28]
            strh r2, [r0, #0x16]
            movw ip, #24928
movt ip, #959
            blx ip
            ldr pc, [pc, #-4]
            .word 0x03EBFF10
        previous:
            pop {r4, ip}
            msr cpsr_f, ip
            pop {r0, r1, r2, r3, ip, lr}
            b #8793088
