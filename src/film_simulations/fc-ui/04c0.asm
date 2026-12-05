@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
ldrsb ip, [r3, #9]
            cmp ip, #4
            bne previous
            mov r3, #20
            str r3, [fp, #-0x28]
            b #0x0216B7AC
        previous:
            b #8817792
