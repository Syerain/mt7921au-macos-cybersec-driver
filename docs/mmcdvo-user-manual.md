# mmcdvo 用户手册

mmcdvo 是 `mmcd` 0.4.0 的 Textual 终端前端。本手册覆盖安装、启动、界面结构、快捷键、各工作区字段、A0 发帧安全、异步与错误处理、测试验证以及未验证项。

## 1. 定位与版本

| 项目 | 内容 |
| --- | --- |
| 前端版本 | mmcdvo 0.1.0（随 mmcd 0.4.0 分发，独立包 `src/mmcdvo/`） |
| 集成方式 | 子进程 `[sys.executable, "-m", "mmcd", ...]`，解析 stdout 单个 JSON 文档 |
| 边界 | 不导入 `mmcd` 内部模块，不直接访问 USB、BPF、网卡或无线设备 |
| 目标基线 | macOS 14.5 / Apple Silicon arm64 / Python 3.15 / MT7921AU 0e8d:7961（已在 MacBook Air M1 真机完成被动验证） |
| 本地验证环境 | Windows 10 x86_64 / Python 3.13.13 / Textual 8.2.8 / Rich 15.0.0 |
| 依赖声明 | 可选依赖 `[tui] = ["textual>=8.2,<9"]`；不加入基础依赖 |

前端只负责表单、命令构造（argv 列表）、异步执行、JSON 分类与结果渲染。`mmcd` 原有的 dry-run 闸、退出码语义、A0 确认闸均保持不变。

## 2. 安装

### 2.1 正式安装

在已安装 `mmcd` 的同一 Python 环境中安装可选依赖：

```text
python -m pip install 'mmcd[tui]'
```

从源码目录安装时使用：

```text
python -m pip install -e '.[tui]'
```

安装完成后可使用 console script `mmcdvo`，也可以使用 `python -m mmcdvo`。

不安装 `[tui]` 时，`mmcdvo --help` 与 `mmcdvo --version` 仍然可用（不会导入 Textual）；直接启动 TUI 会在 stderr 给出安装提示并以退出码 2 结束。

### 2.2 本地隔离验证的安装方式

不安装到项目环境时，可把 Textual 及依赖安装到隔离目录，例如 `/tmp/mmcdvo-deps`：

```text
python -m pip install --target /tmp/mmcdvo-deps textual
```

实际安装版本：

| 包 | 版本 |
| --- | --- |
| textual | 8.2.8 |
| rich | 15.0.0 |
| markdown-it-py | 4.3.0 |
| mdit-py-plugins | 0.7.0 |
| pygments | 2.21.0 |
| platformdirs | 4.15.1 |
| typing-extensions | 4.16.0 |
| linkify-it-py | 2.2.1 |
| mdurl | 0.1.2 |

`pyproject.toml` 中写入的下界与上界为 `textual>=8.2,<9`，覆盖并限定实际测试的 8.2.8 主版本。

### 2.3 运行时前提

前端以 `[sys.executable, "-m", "mmcd", ...]` 启动子进程，因此运行 mmcdvo 的同一解释器必须能导入 `mmcd`：

- 正式安装后，`mmcd` 与 `[tui]` 在同一环境即可；
- 源码目录中可设置 `PYTHONPATH=src`，或按上节安装；
- 若 `mmcd` 不可导入，子进程会返回退出码 1 并在 stderr 提示 `No module named mmcd`，TUI 会把它显示为“非合法 JSON”的失败详情与 stderr 尾部。

## 3. 启动与命令行选项

```text
mmcdvo                启动 Textual 界面
python -m mmcdvo      等价启动方式
mmcdvo --help         输出帮助后正常退出，不启动 TUI
mmcdvo --version      输出 mmcdvo 0.1.0 后正常退出，不启动 TUI
mmcdvo --timeout 60   为单个作业设置超时秒数；超时后终止子进程并显示可读错误
```

`--timeout` 默认为不限制，适合时长较长的 live 扫描或跳频；需要上限时显式给出正数。`--help` 会列出快捷键、A0 默认 dry-run 说明以及 `--timeout`。

## 4. 界面结构

界面最小适配 80x24，目标终端为 macOS Terminal（中文界面）。窗口从上到下分为：

1. Header：标题与 mmcd 版本提示。
2. TabbedContent：五个工作区，分别为“体检”“扫描”“跳频”“A0 平台”“自检/日志”。每个工作区内容可纵向滚动（方向键、PageUp/PageDown、滚轮）。
3. 作业栏：固定在底部，包含运行状态与耗时、取消按钮、当前或最近一次命令预览。
4. Footer：快捷键提示。

作业栏是全局的：任何工作区启动的作业都显示同一份运行状态，一次只允许一个前台作业。

| 区域 | 关键控件 id | 说明 |
| --- | --- | --- |
| 体检 | `doctor-run`、`doctor-summary`、`doctor-checks`、`doctor-raw-box`、`doctor-raw`、`doctor-out` | 只读体检、检查项表、原始 JSON |
| 扫描 | `scan-source`、`scan-pcap`、`scan-channel`、`scan-band`、`scan-width`、`scan-center`、`scan-duration`、`scan-min-downlink`、`scan-fcs-err`、`scan-out`、`scan-run`、`scan-summary`、`scan-table`、`scan-raw-box`、`scan-raw` | pcap 回放或 live；meta、AP、clients、relay_only |
| 跳频 | `hop-target-mode`、`hop-mac`、`hop-source`、`hop-pcap`、`hop-channels`、`hop-band`、`hop-dwell`、`hop-rounds`、`hop-out`、`hop-run`、`hop-summary`、`hop-table`、`hop-log`、`hop-raw-box`、`hop-raw` | MAC、Windows 指纹或全频带设备；pcap 映射或 live |
| A0 | `a0-command`、`a0-confirm-transmit`、`a0-warning`、`a0-plan`、`a0-iface`、`a0-witness-iface`、`a0-count`、`a0-usb`、`a0-create-probe`、`a0-spoof-mac`、`a0-witness-src-mac`、`a0-witness-count`、`a0-skip-control`、`a0-test-ip`、`a0-skip-arp-cache-probe`、`a0-direct-link`、`a0-results`、`a0-extra`、`a0-out`、`a0-run`、`a0-summary`、`a0-table`、`a0-raw-box`、`a0-raw` | 全部 9 个 A0 子命令；默认 dry-run；确认开关默认关闭 |
| 自检/日志 | `selftest-run`、`selftest-summary`、`selftest-tests`、`selftest-raw`、`selftest-out`、`job-log`、`error-output` | 离线自检、作业日志、错误输出 |
| 作业栏 | `job-status`、`job-cancel`、`job-command` | 运行状态与耗时、取消、命令预览 |

每个工作区底部都有“原始 JSON 输出（点击展开或收起）”折叠区（`Collapsible`），默认收起；展开后显示原始 stdout，stderr 非空时附在其后。

## 5. 工作区说明

### 5.1 体检

点击“运行体检”或按 F5 可运行 `python -m mmcd doctor --json`（`--out` 可选）。

- 摘要区显示：判定、`hardware_verified`、目标基线（设备、机型、macOS 下限、架构、Python 下限、USB ID）、当前主机、检查统计、失败项 ID、失败项明细（期望、实际、说明）、报告 `notes`。
- 检查项表：列为“状态 / 检查项 / 期望 / 实际”，状态映射为 `pass`=通过、`fail`=失败、`warn`=警告、`skip`=跳过。
- 退出码 1 且报告 `ok=false` 时，判定为“未就绪（退出码 1，非执行失败）”，使用警告色；状态栏同样显示“未就绪”。只有 stdout 不是合法 JSON、stderr 有错误、子进程启动失败或超时等情况才判定为执行失败（错误色）。
- 退出码 0 且 `ok=true` 时判定为“体检就绪（退出码 0）”。
- 兜底：退出码 1 但 stdout 为空或不是 JSON 时，仍然按执行失败处理，并展示退出码与 stdout/stderr 尾部。

### 5.2 扫描

字段与 `mmcd scan` 选项对应：

| 界面字段 | 命令参数 | 适用模式 | 默认值 |
| --- | --- | --- | --- |
| 数据源 | 无（决定是否带 `--pcap`） | 两种 | live 实时采集 |
| pcap 文件 | `--pcap` | pcap | 空；不自动预填或加载样例 |
| 信道 | `--channel` | 两种 | 157 |
| 频段 | `--band` | 两种 | 5GHz |
| 带宽 MHz | `--width` | 两种 | 20 |
| center | `--center` | 仅 live | 留空 |
| 时长 秒 | `--duration` | 仅 live | 30 |
| 最小下行帧 | `--min-downlink` | 两种 | 1 |
| FCS 错误 | `--fcs-err` | 仅 live | 关闭 |
| 输出 JSON | `--out` | 两种 | 留空（不写 `--out`） |

- 默认数据源为 live，界面打开时 pcap 文件为空，不探测、不预填 `artifacts/selftest/` 下的合成样例；按 F5 直接运行会执行 live 采集。
- pcap 模式：必须显式把数据源切到 pcap 并填写路径；命令包含 `--pcap`、`--channel`、`--band`、`--width`、`--min-downlink`，不包含 `--center`、`--duration`、`--fcs-err`。`--channel` 需与抓包信道一致（示例 cap157 对应信道 157）。
- live 模式：命令包含 `--duration`、可选 `--center`、可选 `--fcs-err` 以及公共字段，不包含 `--pcap`；pcap 输入框在该模式下被禁用并忽略。
- 结果：摘要显示 meta（信道、频段、带宽、时长、总帧数、开始时间、FCS 错误帧、采集说明）与对象统计；结果表列为“类别 / 标识 / 摘要”，分别列出 AP、客户端（clients）、仅中继（relay_only）；原始 JSON 在折叠区。
- live 模式需要目标机、MT7921AU 与相应权限；前端不会自动提权。
- `artifacts/selftest/cap157.pcap` 是合成样例；回放出现 13 个尾号 `a9:20` 至 `a9:2c` 的客户端是夹具预期，不是真实设备，也不代表判别逻辑错误。真实采集请使用 live 或真实抓包；真实样例 `real_scan157.json` 的客户端 MAC 不呈连续序列。

### 5.3 跳频

| 界面字段 | 命令参数 | 说明 |
| --- | --- | --- |
| 目标方式 | `--mac`、`--fingerprint windows` 或 `--all` | MAC 地址、Windows 指纹或全频带设备；指纹与全频带模式忽略目标 MAC 输入框 |
| 目标 MAC | `--mac` | MAC 模式必填，格式 `xx:xx:xx:xx:xx:xx` |
| 数据源 | 无（决定是否带 `--pcap`） | 默认 live 跳频；pcap 映射回放需显式切换 |
| pcap 映射 | `--pcap` | 仅 pcap 模式填写；空，不自动预填样例；格式 `ch:path,ch:path`，例如 `153:artifacts/selftest/cap153.pcap,157:artifacts/selftest/cap157.pcap` |
| 信道列表 | `--channels` | 仅 live；逗号或空格分隔的整数；全频带模式留空表示扫描所选频段全部控制信道 |
| 频段 | `--band` | live 为 5GHz、2.4GHz 或 all；全频带模式默认 all；pcap 全频带模式下可选频段筛选映射中的信道 |
| 驻留 秒 | `--dwell` | 仅 live；正数 |
| 轮数 | `--rounds` | 仅 live；正整数；全频带模式默认 1，其余默认 5 |
| 输出 JSON | `--out` | 留空不写 `--out` |

- pcap 模式：MAC/指纹模式只传 `--mac` 或 `--fingerprint windows` 与 `--pcap`；全频带模式传 `--all`，频段不是默认 all 时加 `--band`，再传 `--pcap`；不传 `--channels`、`--dwell`、`--rounds`。
- live 模式：MAC/指纹模式传 `--channels`、`--band`、`--dwell`、`--rounds`；全频带模式传 `--all`、可选 `--channels`、`--band`、`--dwell`、`--rounds`；不传 `--pcap`。
- 结果：MAC/指纹模式下摘要显示目标、轮次、驻留、信道、conclusion、present 与 relay_only 信道；per_channel 表列为“信道 / 判定 / 命中 / 平均与最大 RSSI / 角色 RA/TA/A3 / 首末(s) / 指纹分”。
- 全频带结果：摘要显示“全频带设备扫描”、频段、信道统计、present/absent/error、AP/客户端/relay 数量、present 与 error 信道、AP 列表；per_channel 表列切换为“频段 / 信道 / 判定 / 帧 / AP / 客户端 / relay”；`hop_log` 显示频段、每信道帧数与调谐错误。
- 目标方式切换：选择“全频带设备”时自动设为 `band=all`、信道列表留空、轮数 1；切回 MAC/指纹时，若仍是全频带默认值则恢复 `5GHz`、默认信道列表与轮数 5。频段选择 `all` 仅在全频带模式有效；其他模式会自动回到 `5GHz`。
- 默认数据源为 live，目标 MAC 与 pcap 映射均为空；即使 `artifacts/selftest/` 存在，也不会自动检测、预填或把数据源切到 pcap。需要离线回放时必须显式选择 pcap 并填写映射；样例 pcap 为合成数据，不是真实采集。
- pcap 映射中 Windows 路径的反斜杠按字面保留；路径含逗号的情况不支持，请改用 `--results` 场景下的引号规则。

### 5.4 A0 平台

子命令选择框包含全部 9 个可解析 JSON 的子命令：`tuntaposx-check`、`utun-check`、`uplink-check`、`bpf-write-probe`、`bpf-srcmac-check`、`bpf-loopback-check`、`hoststack-check`、`matrix`、`self-test`。`help` 子命令输出的是 argparse 文本而非 JSON，因此未纳入界面；需要时可在终端运行 `python -m mmcd a0 --help`。

字段适用关系（未列出的字段会被忽略，不会进入 argv）：

| 子命令 | 适用字段 |
| --- | --- |
| tuntaposx-check | 仅 `--out` 与附加参数 |
| utun-check | `--create-probe`、`--out`、附加参数 |
| uplink-check | `--usb`、`--out`、附加参数 |
| bpf-write-probe | 位置参数 iface（必填）、`--witness-iface`、`--count`、`--witness-count`、`--i-know-this-transmits`（仅确认后）、`--out`、附加参数 |
| bpf-srcmac-check | 位置参数 iface（必填）、`--witness-iface`、`--count`、`--spoof-mac`、`--witness-src-mac`、`--skip-control`、`--i-know-this-transmits`（仅确认后）、`--out`、附加参数 |
| bpf-loopback-check | 位置参数 iface（必填）、`--witness-iface`、`--count`、`--i-know-this-transmits`（仅确认后）、`--out`、附加参数 |
| hoststack-check | 位置参数 iface（可留空）、`--witness-iface`、`--count`、`--test-ip`、`--skip-arp-cache-probe`、`--direct-link`、`--i-know-this-transmits`（仅确认后）、`--out`、附加参数 |
| matrix | `--usb`、`--results`、`--out`、附加参数 |
| self-test | 仅附加参数；输出 JSON 字段被忽略（该子命令不接受 `--out`） |

字段说明：

- `iface`：`bpf-write-probe`、`bpf-srcmac-check`、`bpf-loopback-check` 必填；`hoststack-check` 可留空。不能包含空白，不能以 `-` 开头。
- `--count`：留空使用 CLI 默认值（8 或 2）；填写时必须为正整数。
- `--witness-count`：非负整数，仅 `bpf-write-probe`。
- `--spoof-mac`、`--witness-src-mac`：MAC 格式校验，仅 `bpf-srcmac-check`。
- `--test-ip`：合法 IPv4 地址，仅 `hoststack-check`；留空由 CLI 自动挑选。
- `--results`：仅 `matrix`。支持逗号或空格分隔；可用单引号或双引号包裹含空格的路径；反斜杠按字面保留，不当作转义符。每个路径作为独立 argv 元素传入，例如 `a.json,b.json` 生成 `--results a.json b.json`。
- 附加参数：使用 `shlex` 拆分（不经过 shell），用于覆盖其余标志。输入 `--i-know-this-transmits` 或其缩写会被拒绝，详见第 7 节。
- 输出 JSON：填写后原样作为 `--out` 的值传递（保留空格）；默认留空，不传 `--out`，由 TUI 解析 stdout。

结果展示：

- 摘要：子命令、标题、verdict、confidence、transmitted、transmits_by_design、needs_root、模式（演练或真发帧）、错误（若有）、生成时间、说明、下一步。`matrix` 额外展示 fields 中的决策摘要、主推荐、待补测项与结果加载错误。`self-test` 展示通过/总数与失败项。
- 字段表：`fields` 被展平为“字段 / 值”两列；`matrix` 的 `checks.A0-x` 显示为“verdict / source · 标题”；嵌套长值在表中可能被截断，完整内容见原始 JSON。`self-test` 的 `tests` 列表显示为 `tests.N` 行。
- 原始 JSON 折叠区：完整 stdout（超过显示上限时截断并提示，见第 8 节）。
- `a0-plan` 位于警告下方、表单上方，随字段输入与子命令切换实时刷新；任何校验失败都会在预览中显示“参数待完善”，且不会启动子进程。

### 5.5 自检/日志

- “运行离线自检”或 F5 运行 `python -m mmcd selftest`（`--out` 可选）。该命令不访问硬件、不发送帧。
- 摘要显示判定、通过数/总数、`hardware_verified`、失败项及错误信息；表格列为“状态 / 测试项 / 错误”。
- 自检退出码 1 且报告 `ok=false` 时判定为“自检存在失败项（退出码 1，非执行失败）”，使用警告色；与执行失败区分。
- “作业日志”记录所有工作区的启动作业、完成判定、退出码、耗时、取消请求以及 stderr 尾部（最多 10 行）。
- “错误输出”展示最近一次作业的错误详情：判定、退出码、耗时、解析错误、A0 error 与 traceback 尾部、stdout 尾部与 stderr 尾部；成功或仅未就绪时显示“（无错误输出）”或 stderr 内容。

## 6. 快捷键与键盘操作

| 按键 | 作用 |
| --- | --- |
| `1` | 切换到“体检” |
| `2` | 切换到“扫描” |
| `3` | 切换到“跳频” |
| `4` | 切换到“A0 平台” |
| `5` | 切换到“自检/日志” |
| `F5` | 运行当前工作区（等价于点击该工作区的运行按钮） |
| `Ctrl+X` | 取消正在运行的前台作业 |
| `Q` | 退出应用；若仍有子进程运行，先取消并等待终止 |
| `Tab` / `Shift+Tab` | 在控件间移动焦点 |
| `Enter` / `Space` | 激活按钮、下拉框、开关；在输入框中输入 |
| 方向键、PageUp/PageDown | 在工作区滚动、在表格与下拉框中选择 |

说明：数字键在输入框获得焦点时用于输入数字，不会切换工作区；此时先按 `Tab` 或 `Esc` 移出输入框，或直接点击标签。`q` 在输入框中同样作为普通字符输入。折叠区可通过点击标题或聚焦后按 `Enter` 展开与收起。

## 7. A0 发帧安全

4 个会发送测试帧的 A0 子命令是：`bpf-write-probe`、`bpf-srcmac-check`、`bpf-loopback-check`、`hoststack-check`。

安全设计：

1. 默认绝不发帧：确认开关 `a0-confirm-transmit` 默认关闭；上述 4 个命令在开关关闭时不追加 `--i-know-this-transmits`，命令仍是原有 CLI 的 dry-run 计划（输出计划与 planned_frames，不发送帧）。
2. 唯一追加路径：只有用户显式打开“确认发送测试帧”开关，并且所选子命令属于 4 个发帧命令时，`build_a0_plan` 才追加一次 `--i-know-this-transmits`。对只读、离线或 `matrix` 子命令，即使开关被程序化置为开启，也不会追加。
3. 附加参数不可绕过：附加参数输入框中的 `--i-know-this-transmits` 及其 argparse 缩写前缀（如 `--i-know`、`--i`、`--i-know-this-transmits=1`）在未确认或非发帧命令下直接触发参数校验错误，不启动子进程；确认开启时该参数由确认开关统一追加，附加参数中的重复项会被剔除并只保留一次。
4. 自动复位：确认发帧作业启动后，开关立即复位为关闭，`a0-plan` 回到 dry-run 预览；连续第二次启动必须重新打开开关。
5. 醒目提示：A0 页顶部始终显示带边框的安全提示，说明 4 个发帧命令、默认 dry-run、root 与独立观察者要求；确认开启后，`a0-plan` 变为红色边框与红色加粗文字，写明“真发帧已确认”与所需条件；作业栏在运行与完成时标注“真发帧”，作业日志记录“安全标记”。
6. 不绕过现有闸：前端只负责在确认后把 `--i-know-this-transmits` 作为 argv 元素传给 `mmcd a0`；原有 CLI 的 dry-run 行为、root 检测、非 macOS 降级与失败退出码全部保留。
7. 风险提示：真发帧需要 root 权限（例如以 `sudo -E mmcdvo` 启动，前端不会自动提权），需要同二层域的独立观察者或抓包方确认，并可能影响宿主协议栈与网络环境。请先阅读 `mmcd a0 --help`，在得到授权的实验环境中按推荐顺序执行。

推荐的界面执行顺序：先跑 `uplink-check`、`utun-check`、`tuntaposx-check` 等只读项，再把各检查的 `--out` 文件路径填入 `matrix` 的“结果路径列表”，最后在同一次会话中按需逐项确认发帧。

自动化测试覆盖（见 `tests/test_mmcdvo_backend.py` 与 `tests/test_mmcdvo_app.py`）：

- 4 个发帧子命令在默认与 `confirm_transmit=False` 时 argv 不含该参数；
- `confirm_transmit=True` 时仅 4 个发帧子命令各含一次该参数；
- 9 个子命令与确认开关的完整组合矩阵中，参数出现条件严格等于“发帧子命令且已确认”；
- 非发帧子命令即使 `confirm_transmit=True` 也不含该参数；
- 附加参数中的完整参数、`--i-know`、`--i`、`--i-k`、`--i-know-this-transmits=1` 全部被拒绝；
- 已确认时附加参数重复该参数，argv 中仅出现一次；
- TUI 默认确认开关关闭且对非发帧子命令禁用；打开后命令含该参数；启动后开关自动复位，第二次启动不含该参数；附加参数走私被拒绝且不调用 runner。

## 8. 异步执行与错误处理

- 一次一个前台作业：`_job_task` 运行期间再次点击运行或按 F5 会被拒绝，作业栏命令预览显示“未启动（已有作业运行中）”，作业日志记录“拒绝启动”，不会调用 runner。
- 异步与耗时：子进程在 asyncio 事件循环中执行，不使用阻塞等待；运行期间每 0.2 秒刷新“已用时”；取消按钮可用。
- 取消：点击“取消作业”或按 `Ctrl+X` 会取消作业任务；runner 终止子进程（先 terminate，宽限期后 kill），收集已有输出并返回 `cancelled` 结果。界面显示“作业已取消”，摘要包含退出码、stdout 与 stderr 尾部；取消后可以立即启动新作业。
- 退出清理：退出应用（`Q`、`Ctrl+C` 或关闭终端）时，`on_unmount` 取消仍在运行的作业并等待子进程终止；测试使用真实子进程验证退出后 `returncode` 已设置且 `active_process` 为空。
- 超时：`mmcdvo --timeout SECONDS` 或 `MmcdvoApp(job_timeout=...)` 开启；超时后终止子进程并显示“作业超时并被终止”，摘要与错误输出包含退出码、stdout 与 stderr 尾部。默认不限制超时。
- 完整捕获：runner 使用独立管道与读取任务，stdout/stderr 全部读取；等待取消或超时子进程退出后仍会排空管道，保留部分输出；解码使用 UTF-8 与 `errors="replace"`。
- 大 JSON：解析通过 `asyncio.to_thread` 在工作线程完成，不阻塞界面；原始输出面板最多显示前 120,000 字符并附截断提示，完整 stdout 保留在 `JobResult.stdout`，大报告建议填写 `--out` 落盘。
- 非 JSON stdout：摘要与错误输出展示退出码、解析错误、stdout 尾部、stderr 尾部；尾部默认取最近 20 行且最多 4,000 字符，超长时标注“仅显示尾部”。
- 非零退出码：退出码 0 且 JSON 合法才按成功处理；退出码非零且 JSON 合法时仍按对应命令的错误语义处理（如 A0 `verdict=error` 显示“A0 执行异常”）；非零且非 JSON 时按“命令退出码 N，且 stdout 不是合法 JSON”处理。
- 特殊非失败语义：doctor 退出码 1 且 `ok=false` 为“未就绪（退出码 1，非执行失败）”；selftest 或 A0 `self-test` 退出码 1 且 `ok=false` 为“自检存在失败项（退出码 1，非执行失败）”。两者均使用警告色，错误输出区不显示错误。
- runner 异常：注入的 runner 抛出异常时转为 `launch_error`，显示“子进程启动失败”及异常文本，不崩溃。
- 参数校验：字段错误在启动前被 `CommandError` 拦截，摘要显示“参数校验失败”与原因，不调用 runner，作业栏显示“参数错误 · 未启动作业”。

## 9. 命令构造与实现

| 模块 | 职责 |
| --- | --- |
| `src/mmcdvo/commands.py` | 命令目录、字段校验、纯函数 argv 构造、`--results` 拆分、A0 发帧安全、样例 pcap 探测 |
| `src/mmcdvo/runner.py` | `JobResult`、`SubprocessRunner`、取消、超时、终止、完整输出捕获 |
| `src/mmcdvo/results.py` | JSON 解析、结果分类、摘要与表格行构建、尾部与截断、错误输出 |
| `src/mmcdvo/app.py` | Textual 界面、内联 CSS、事件处理、作业状态、日志与错误区 |
| `src/mmcdvo/cli.py` | `--help`、`--version`、`--timeout`、延迟导入 Textual、缺失依赖提示 |
| `src/mmcdvo/__main__.py` | `python -m mmcdvo` 入口 |
| `src/mmcdvo/__init__.py` | 前端版本 `0.1.0` |

实现约束：

- 每个前端动作生成明确的 argv 列表，首元素为 `sys.executable`，随后是 `-m mmcd` 与 `mmcd` 参数；不进行 shell 字符串拼接，不使用 `shell=True`。
- runner 通过 `asyncio.create_subprocess_exec` 启动子进程，默认复制当前 `os.environ`（保留 `PYTHONPATH` 等环境变量），`cwd=None` 继承当前工作目录；测试验证环境变量、cwd 继承与无 shell 元字符解释。
- 默认不写 `--out`；用户填写后原样作为独立 argv 元素传递。
- 不硬编码仓库绝对路径；默认不探测或预填样例，pcap 文件与映射为空；样例路径只在用户显式选择 pcap 并填写时使用，且为合成数据。
- `--results` 与附加参数的拆分是纯函数，可脱离 Textual 单独测试。

## 10. 测试与验证

### 10.1 无 Textual 环境

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -t . -q
```

结果：675 项测试，OK，跳过 31 项（即 `tests/test_mmcdvo_app.py` 的 TUI 测试）。其中原有 515 项、新增核心回归 28 项、新增后端测试 101 项全部通过。耗时约 3.0 秒。

### 10.2 有 Textual 环境

```powershell
$env:PYTHONPATH = "/tmp/mmcdvo-deps:src"
python -m unittest discover -s tests -t . -q
```

结果：目标机 Homebrew Python 3.15.3 + Textual 8.2.8 下 675 项测试全部通过，耗时约 70 秒；目标机 nix Python 3.14.10 下约 90 秒。本地无 Textual 时 675 项通过、31 项跳过。测试使用 `unittest.IsolatedAsyncioTestCase` 与 Textual `App.run_test()` / Pilot；不启动真实设备、不要求 root、不发送测试帧、不运行 scan live 或 hop live。后端测试用真实子进程验证离线只读命令与失败路径；TUI 测试用注入 runner 覆盖界面流程，并用真实长睡眠子进程验证取消、超时与退出终止。

TUI 测试覆盖要点：

- 80x24 启动、全部关键控件 id、五个标签页切换、键盘 1 至 5 与 F5；
- 点击体检按钮运行 doctor，断言 argv、未就绪摘要、`hardware_verified=false`、失败项、检查项表格、原始 JSON 内容、折叠区、作业日志与错误区；区分未就绪与退出码 1 非 JSON 的执行失败；
- 扫描 pcap 与 live 字段映射、`--fcs-err`、`--out` 原样传递、校验失败不启动；跳频 pcap 与指纹 live 字段映射、per_channel 表、hop_log、校验失败；
- 全频带跳频：目标方式切换后的默认值、pcap/live 字段映射、`--all` 与 `--band` 筛选、动态表头、present/error 摘要、AP 列表、hop_log 频段与帧数、校验失败；
- 默认数据源与样例隔离：扫描/跳频默认 live；即使 cwd 存在 `artifacts/selftest/`，也不预填 pcap 或目标 MAC；按 F5 的默认扫描必须是 live 而非样例回放；
- A0 默认 dry-run、确认开关追加参数且仅一次、自动复位、非发帧命令强制开启也不追加、附加参数走私拒绝、只读与 matrix 与 self-test 展示、缺 iface 与非法 MAC 校验、常见字段组合的 argv；
- 自检成功与失败项的警告语义、作业日志与错误输出；
- 非 JSON 错误、A0 error 与 traceback、runner 异常、忙碌拒绝、取消、取消后重新启动、真实子进程超时、退出应用终止子进程、大 JSON 解析与原始输出截断。

### 10.3 回归范围

- 核心 515 项、新增核心回归 28 项、TUI 后端 101 项、TUI Pilot 31 项；本地无 Textual 时跳过 31 项。
- 目标机 macOS 14.5 / Apple Silicon / Python 3.15.3 下 675 项全部通过；详细真机验证记录属于私有验收材料，不随公开仓库发布。
- 原始 JSON 与表格内容均由测试断言覆盖；截图不作为测试判据。

## 11. 界面截图

| 文件 | 内容 |
| --- | --- |
| `docs/screenshots/mmcdvo-overview.svg` | 120x36，体检摘要；`mmcd doctor --json` 输出（未就绪示例） |
| `docs/screenshots/mmcdvo-doctor-checks.svg` | 120x36，体检检查项表与失败明细、原始 JSON 折叠区、作业栏 |
| `docs/screenshots/mmcdvo-a0-safety.svg` | 120x36，A0 页顶部；bpf-write-probe 已打开确认开关，红色“真发帧已确认”预览与安全提示 |
| `docs/screenshots/mmcdvo-a0-result.svg` | 120x36，A0 演练结果；`mmcd a0 bpf-write-probe en5 --witness-iface en6 --count 8` 的 dry-run 输出，含摘要、字段表、原始 JSON 折叠区与作业栏 |

截图通过 Textual `App.export_screenshot()` 在 120x36 的测试会话中导出，输入来自真实离线命令。生成时发现 Rich 15.0.0 的 SVG 导出对宽字符将 `textLength` 按 `len(text)` 而非 `cell_len(text)` 计算，中文宽度会被压缩；因此生成脚本对导出 SVG 的 `textLength` 按 `cell_len` 做了修正。该修正仅影响截图产物，不修改 Rich、Textual 或应用运行逻辑。生成脚本为临时脚本，未纳入仓库；`tests/test_mmcdvo_app.py` 中的断言直接读取控件文本，不依赖 SVG。

## 12. 未验证项与已知限制

已验证：

- 目标机 macOS 14.5 / Apple Silicon M1 上的 Pilot 测试、真实命令无头联调与 PTY 启停；
- 目标机 Python 3.15.3 下 `mmcd doctor` 11/11、`mmcd selftest` 28/28、全量 675 项测试通过；
- 被动 `scan`、`hop`、全频带 `hop --all`、FCS 坏帧落盘与 USB 复位重试路径；
- `python -m mmcdvo`、`--help`、`--version`。

未验证项：

- macOS Terminal 图形界面的人工视觉检查、字体与颜色表现、窗口缩放行为；
- A0-3 至 A0-6 主动发帧、L0 主动发送、A3 中继、A1/A2 真实链路；
- 与 wifit3 的并排对比和交互一致性；
- 终端尺寸小于 80x24 或大于 120x36 的布局细节；更大尺寸未逐一截图验证；
- Rich 15.0.0 的 SVG 导出宽字符问题仅记录并绕过于截图生成，未向 Rich 上游提交修复。

已知限制：

- 不自动提权；需要 root 的 A0 发帧命令需以 `sudo -E mmcdvo` 启动并显式确认。
- `help` A0 子命令未纳入界面，因为它输出非 JSON 文本。
- 原始输出面板只显示前 120,000 字符；完整报告请填写输出路径或直接运行 CLI。
- 表格中的长文本会按列宽截断；完整字段见原始 JSON。
- 附加参数使用 `shlex` 的 POSIX 规则；在 Windows 上路径反斜杠可能被转义，路径类值建议使用 `--out` 字段、`--results` 字段或在终端中直接调用 CLI。目标平台 macOS 不受此限制。
- 表单不做 pcap 文件存在性检查，由子进程返回可读错误；也不做信道与带宽组合的合法性检查，由 CLI 校验并返回错误。
- 作业日志在内存中保留最近 400 行，应用退出后不持久化。
- 若在同一解释器中无法导入 `mmcd`，所有作业都会以“非合法 JSON”失败并显示 `No module named mmcd` 的 stderr 尾部；请先安装或设置 `PYTHONPATH`。

## 13. 相关文件

- 源码：`src/mmcdvo/commands.py`、`src/mmcdvo/runner.py`、`src/mmcdvo/results.py`、`src/mmcdvo/app.py`、`src/mmcdvo/cli.py`、`src/mmcdvo/__main__.py`、`src/mmcdvo/__init__.py`
- 测试：`tests/test_mmcdvo_backend.py`、`tests/test_mmcdvo_app.py`
- 依赖与入口：`pyproject.toml` 的 `[project.optional-dependencies].tui` 与 `mmcdvo` console script
- 截图：`docs/screenshots/mmcdvo-overview.svg`、`docs/screenshots/mmcdvo-doctor-checks.svg`、`docs/screenshots/mmcdvo-a0-safety.svg`、`docs/screenshots/mmcdvo-a0-result.svg`
