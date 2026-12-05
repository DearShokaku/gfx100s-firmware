@ 中文模块说明：FC固定地址ARM功能桥。
@ 方法说明：本片段对应已验证版本的实际机器码，入口地址见assembly.json。
movw ip, #14348
movt ip, #419
                ldr ip, [ip]
                add ip, ip, #0x400
                ldrsb ip, [ip, #0x49]
                cmp ip, #18
                bne previous
                movw r0, #26444
movt r0, #136
                movw lr, #29028
movt lr, #970
                ldr pc, [pc, #-4]
                .word 0x03C31A80
            previous:
                b #8796096
