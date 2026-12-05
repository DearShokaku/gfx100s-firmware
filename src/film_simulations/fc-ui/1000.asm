@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
push {r0, r1, r2, r3, ip, lr}
                mrs ip, cpsr
                push {r4, ip}
                cmp r2, #0
                beq normal
                cmp r2, #1
                bne previous
                mov r3, #0
                ldr r1, [fp, #-0x28]
movw r0, #0x451
movw ip, #53616
movt ip, #1022
blx ip
                b choose
            normal:
                cmp r7, #0
                bne previous
                mov r0, r6
            choose:
                cmp r0, #4
                beq forte
                cmp r0, #2
                beq reala
            previous:
                pop {r4, ip}
msr cpsr_f, ip
pop {r0, r1, r2, r3, ip, lr}
                orrs r3, r6, r7
moveq r3, #1
                ldr pc, [pc, #-4]
                .word 65817012
            forte:
                pop {r4, ip}
msr cpsr_f, ip
pop {r0, r1, r2, r3, ip, lr}
                movw ip, #27452
movt ip, #136
                b draw
            reala:
                pop {r4, ip}
msr cpsr_f, ip
pop {r0, r1, r2, r3, ip, lr}
                movw ip, #27368
movt ip, #136
            draw:
                mov r2, #0x4f
str r2, [sp, #8]
str r2, [sp, #4]
str r2, [sp]
mov r3, #0x26
mov r1, #0x42
mov r0, ip
movw ip, #6784
movt ip, #963
blx ip
strh sb, [r0, #0x14]
strh sl, [r0, #0x16]
mov r2, #0x16
strh r2, [r0, #0x18]
mov r1, #0xf
strh r1, [r0, #0x1a]
strh r2, [r0, #0x1c]
strh r2, [r0, #0x1e]
movw ip, #24928
movt ip, #959
blx ip
ldr pc, [pc, #-4]
.word 0x3ec4e68
