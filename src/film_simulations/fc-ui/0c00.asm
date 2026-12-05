@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
movw r0, #26780
movt r0, #136
            strh r6, [r0, #0x14]
            strh r7, [r0, #0x16]
            movw ip, #24928
movt ip, #959
            blx ip
            pop {r4, r5, r6, r7, r8, sb, fp, pc}
