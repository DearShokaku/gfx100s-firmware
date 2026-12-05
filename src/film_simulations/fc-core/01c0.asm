@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
cmp r0, #4
            beq accepted
            cmp r0, #1
            b #0x02199108
        accepted:
            b #0x02199110
