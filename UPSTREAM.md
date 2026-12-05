# 上游与版本

| 内容 | 来源 | 固定版本／许可 |
| --- | --- | --- |
| XP4 FFINIT模板与Fast读取程序 | https://github.com/justjake/fujimod | `ceeedba2bed2489fcaef7bc3927ed3ede88869a0`，GPL-2.0-only |
| 本项目首版RA／FC | GFX100S研究工作区 | `9a2aa75a`，RA＋FC v3 |
| 独立眼搜索优化 | GFX100S研究工作区 | `3229488e`，眼搜索优化v1 |
| 模拟器阶段验收 | https://github.com/moeKiwiSAMA/gfx100s-emulator | v0.3.1及研究适配，MIT；首版构建使用Python工具 |

`third_party/fujimod/`保存实际使用的固定版生成载荷、布局JSON、相关Rust实现与GPL许可。Python版DDR重定位和Fast安装参照该版本的`crates/recovery/src/xp4.rs`及`xp4/sd_card_fast_read.rs`移植。

原厂DAT来自富士官方固件下载，由使用者提供。RA标题底板来源为GFX100S II 1.22资源；FC标识参考富士官方样式；FC现有表来自研究阶段对公开样张及Capture One配置的参数拟合。资源细项见 [assets/README.md](assets/README.md)。
