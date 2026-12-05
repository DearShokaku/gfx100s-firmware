/* 中文模块说明：GFX100S肩屏RA控件补充分支；其余胶片继续执行原厂指令和原厂绘制流程。 */
.syntax unified
.arm
.text
.align 2

/* 方法说明：原厂属性读取后，仅普通肩屏上下文的MODE2追加RA控件；重放被替换的ORRS/MOVEQ。 */
.global gfx_ra_shoulder_film_mode
.type gfx_ra_shoulder_film_mode,%function
gfx_ra_shoulder_film_mode:
    cmp r2, #0
    bne 1f
    cmp r5, #0
    cmpeq r4, #2
    beq gfx_ra_shoulder_draw
1:
    orrs r3, r4, r5
    moveq r3, #1
    ldr pc, =0x03FB2E54
.size gfx_ra_shoulder_film_mode, .-gfx_ra_shoulder_film_mode

/* 方法说明：原厂替代上下文已读出胶片值时只接MODE2，其余保留CMP及原分支去向。 */
.global gfx_ra_shoulder_film_context
.type gfx_ra_shoulder_film_context,%function
gfx_ra_shoulder_film_context:
    cmp r0, #2
    beq gfx_ra_shoulder_draw
    cmp r0, #0
    ldreq pc, =0x03FB3280
    ldr pc, =0x03FB2E74
.size gfx_ra_shoulder_film_context, .-gfx_ra_shoulder_film_context

/* 方法说明：沿用原厂坐标及0x16控件类型，将RA交原厂控件列表，再按本函数原栈返回。 */
.type gfx_ra_shoulder_draw,%function
gfx_ra_shoulder_draw:
    ldr r0, =gfx_ra_shoulder_widget
    strh r6, [r0, #0x14]
    strh r7, [r0, #0x16]
    ldr ip, =0x03BF6160
    blx ip
    pop {r4, r5, r6, r7, r8, r9, fp, pc}
.size gfx_ra_shoulder_draw, .-gfx_ra_shoulder_draw
/* 方法说明：默认肩屏布局保留拍摄/自定义门控，仅在原STD决策点增加普通MODE2。 */
.global gfx_ra_shoulder_default_mode
.type gfx_ra_shoulder_default_mode,%function
gfx_ra_shoulder_default_mode:
    cmp r3, #0
    bne 2f
    cmp r5, #0
    cmpeq r4, #2
    beq gfx_ra_shoulder_default_draw
2:
    orrs r2, r4, r5
    moveq r2, #1
    ldr pc, =0x03FB38D0
.size gfx_ra_shoulder_default_mode, .-gfx_ra_shoulder_default_mode

/* 方法说明：默认布局的替代胶片上下文中，仅将原厂已读取的MODE2接到新增控件。 */
.global gfx_ra_shoulder_default_context
.type gfx_ra_shoulder_default_context,%function
gfx_ra_shoulder_default_context:
    cmp r0, #2
    beq gfx_ra_shoulder_default_draw
    cmp r0, #0
    ldreq pc, =0x03FB3908
    ldr pc, =0x03FB412C
.size gfx_ra_shoulder_default_context, .-gfx_ra_shoulder_default_context

/* 方法说明：使用默认布局帧中的原坐标，并回原厂公共栈收尾，不套用另一入口的栈布局。 */
.type gfx_ra_shoulder_default_draw,%function
gfx_ra_shoulder_default_draw:
    ldr r0, =gfx_ra_shoulder_widget
    ldr ip, [fp, #-0x30]
    strh ip, [r0, #0x14]
    ldr ip, [fp, #-0x34]
    strh ip, [r0, #0x16]
    ldr ip, =0x03BF6160
    blx ip
    ldr pc, =0x03FB3928
.size gfx_ra_shoulder_default_draw, .-gfx_ra_shoulder_default_draw
.ltorg
