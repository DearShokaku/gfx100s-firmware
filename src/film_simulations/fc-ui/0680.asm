@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
push {r4, lr}
            mov r0, #0
            movw ip, #21604
movt ip, #963
            blx ip
            cmp r0, #0
            bne finished
            mov r0, #17
            movw ip, #21604
movt ip, #963
            blx ip
            cmp r0, #0
            bne finished
            mov r0, #18
            movw ip, #21604
movt ip, #963
            blx ip
        finished:
            pop {r4, pc}
