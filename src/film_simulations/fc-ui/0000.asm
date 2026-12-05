@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
sub r3, r0, #0x2000
            sub r3, r3, #7
            cmp r3, #4
            movls r0, #36
            bxls lr
            b #8791936
