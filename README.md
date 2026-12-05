# gfx100s-fireware

为 **FUJIFILM GFX100S、原厂固件2.13** 提供可选的SD／RAM功能扩展、配对启动文件和独立构建工具。

首版 `0.1.0-preview` 保留两套已验收版本：

| 配置 | 功能 | 对应研究版本 |
| --- | --- | --- |
| **`ra-fc`** | REALA ACE、FORTE CHROME、原厂人脸／人眼与镜头对焦、Fast快速加载、紧凑映像 | RA＋FC v3，`9a2aa75a` |
| `ra-fc-eye` | 上述功能＋36窗缺眼补搜、快速局部重采样、区域排序、原厂AF日志 | 眼搜索优化v1，`3229488e` |

下载：**[RA＋FC](https://github.com/xlxsui/gfx100s-fireware/raw/refs/tags/v0.1.0-preview/firmware/gfx100s-2.13-ra-fc-0.1.0-preview.zip)** · **[RA＋FC＋眼搜索优化](https://github.com/xlxsui/gfx100s-fireware/raw/refs/tags/v0.1.0-preview/firmware/gfx100s-2.13-ra-fc-eye-0.1.0-preview.zip)**。两份ZIP随Git版本标签保存，解压后双文件在根目录。

还可构建 `stock` 和 `ra`。功能组合位于 [configs/profiles.json](configs/profiles.json)。

## 直接使用SD包

仓库中的配对压缩包位于 `firmware/`；本地整理版还保留 `sd/ra-fc/` 与 `sd/ra-fc-eye/`。每套包含：

```text
FFINIT.BIN
FFBOOT.BIN
manifest.json
```

1. 相机关机，等待读写灯熄灭，取卡接入读卡器。
2. 使用FAT32测试卡，把同一套的 `FFINIT.BIN`、`FFBOOT.BIN` 放在卡根目录。
3. 使用已实测成功的原测试卡槽位。**按住后拨轮向内＋AF-ON，再开机，出现画面后松开。** 快速加载版已有真机约十几秒进入取景的反馈。
4. 进入“图像画质设置→胶片模拟”，选择 REALA ACE 或 FORTE CHROME。
5. 结束实验时关机；普通开机沿用机内安装的原厂固件路径。

FFINIT负责加载和交接，FFBOOT包含选定功能的应用映像。完整启动路径见[构建说明](docs/构建说明.md)。眼搜索版会在卡上写入诊断日志；发布包清单会标明启用的模块。

## 从原厂DAT构建

准备Python **3.10或更新版本**，把自己的GFX100S 2.13原厂 `GXUP0004.DAT` 放入 `inputs/`，运行：

```powershell
python scripts/build.py --dat inputs/GXUP0004.DAT --profile ra-fc
python scripts/build.py --dat inputs/GXUP0004.DAT --profile ra-fc-eye
```

默认构建使用Python标准库，包含四线程解包／页扫描与双线程最终文件输出。原厂段从DAT提取，机型地址来自固定配方，RA／FC／眼搜索按配置应用冻结差分；随后重新生成FFINIT、Fast绑定和紧凑复制表。

```mermaid
flowchart LR
    dat["用户提供GFX100S 2.13 DAT"] --> stock["提取原厂段与DDR设置"]
    stock --> modules["按配置应用RA／FC／眼搜索模块"]
    modules --> packed["紧凑打包与ARM还原表"]
    packed --> loader["生成FFINIT与Fast绑定"]
    loader --> sd["FFINIT.BIN＋FFBOOT.BIN"]
    classDef source fill:#dbeafe,stroke:#2563eb,color:#172554
    classDef process fill:#fef3c7,stroke:#d97706,color:#78350f
    classDef output fill:#dcfce7,stroke:#16a34a,color:#14532d
    class dat,stock source
    class modules,packed,loader process
    class sd output
```

## 源代码与模块修改

- `src/gfx_sd/`：DAT提取、功能差分、DDR重定位、Fast安装与紧凑打包。
- `src/film_simulations/`：RA／FC的60份固定地址ARM源片段及RA肩屏入口。
- `src/eye_search/`：独立眼搜索C核心、36窗补搜及对应版本诊断源码。
- `src/loader/packed_stage.S`：紧凑映像ARM还原代码。
- `assets/modules/`：冻结差分、代码片段地址与资源数据。
- `configs/eye-ranker.json`：当前整数排序模型参数。

重汇编RA／FC源片段：

```powershell
python -m pip install -r requirements-dev.txt
python scripts/build.py --dat inputs/GXUP0004.DAT --profile ra-fc --assemble
```

独立C／汇编组件通过 `scripts/compile.py --component eye|packed --clang <clang路径>` 编译，输出到 `.build/components/`。详细命令和修改流程见[构建说明](docs/构建说明.md)。

## 测试与当前状态

两套冻结版均已有原厂ARM、完整SD模拟器及对应功能验收。新目录重建结果与原发行双文件逐字节比较；源码重汇编、C核心和还原汇编另行比较。

RA／FC覆盖主菜单、Q、四语言说明、肩屏、标准取景、EVF、回放、自定义、包围及机内RAW转换。详细信息布局的FILM值、更多成像组合与视频入口列在[功能与测试状态](docs/功能与测试状态.md)。成像表的来源与拟合阶段也在该文档登记。

肩屏实际输出：

![FC肩屏](docs/images/fc-shoulder.png)

反馈时请提供：配置名、`manifest.json`版本、机身固件版本、启动方式、操作步骤和问题表现。涉及照片或日志时，先选取与问题直接相关的样本。

## 来源与许可

本项目新增构建代码按GPL-2.0-only提供。上游Fast与加载模板来自FujiMod固定版本，沿用其GPL-2.0-only声明。固件字节、图形和拟合参数分别登记来源，见 [UPSTREAM.md](UPSTREAM.md)、[资源来源](assets/README.md)和 [LICENSE](LICENSE)。

发行记录见 [CHANGELOG.md](CHANGELOG.md)。
