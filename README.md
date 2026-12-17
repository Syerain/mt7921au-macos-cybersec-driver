# mmcd: MT7921AU macOS 安全研究工具栈

`mmcd` 是面向 MacBook Air M1（MacBookAir10,1）与 MT7921AU（USB `0e8d:7961`，MT7961）的用户态 802.11 安全研究工具栈。它不是内核驱动，不需要 kext 或 DriverKit；Wi-Fi 访问通过只读参考驱动 `mt76-usb-macos` 与 libusb 完成。

当前版本 0.4.0。目标运行基线为 macOS 14.5、Apple Silicon arm64、Python 3.15、pyusb 1.2 以上与 libusb。已在 MacBook Air M1、macOS 14.5 与 Python 3.15.3 上完成被动真机验证：`mmcd doctor` 11/11，675 项测试通过，2.4GHz 与 5GHz 被动扫描、跳频、全频带设备扫描、FCS 坏帧落盘与 USB 复位重试正常。

> 本项目用于获得授权的安全研究与教学实验。发射路径保留显式确认闸、限速与熔断；不要对未授权的网络或设备使用。

## 功能

- 被动侦察：单信道关联客户端扫描 `scan`、目标 MAC/Windows 指纹跳频 `hop`、全频带设备扫描 `hop --all`、pcap 离线回放；
- FCS 错帧：`scan --fcs-err` 捕获坏帧并保存为 `*.bad` radiotap pcap，坏帧不进入客户端聚合；
- L0 控制原语：802.11 帧构造、connac2 TXD 注入、ACK 策略、限速与确认闸；
- A3 空中中继：帧层变换与有状态连接层；
- A0 平台承载层探测：BPF、utun、kext、有线上行与决策矩阵；
- Textual TUI 前端 `mmcdvo`：独立包 `src/mmcdvo/`，通过子进程调用 `mmcd` 并解析 JSON；
- 目标机故障防护：USB 复位/重新枚举失败时拦截失效句柄、重开重试一次；连续失败给出重插提示，避免 libusb 空指针崩溃。

## 目录

```text
src/mmcd/              核心包、CLI、协议、无线、侦察、A0 检查
src/mmcdvo/            Textual TUI 前端（独立包）
tests/                 离线单元测试与 TUI Pilot 测试
scripts/               可选：固定哈希的 MT7921 固件镜像脚本
artifacts/selftest/    合成样例 pcap 与样例输出，仅用于离线回归
docs/                  TUI 用户手册与界面截图
ref/                   只读参考驱动（不随仓库分发，需自行获取）
```

本仓库不包含真实空口采集、真机验收记录与任何私有文档；`artifacts/selftest/` 中的 cap153/cap157 为合成夹具，不是真实抓包。`cap157` 回放出现的 13 个连续尾号客户端是夹具预期，不代表真实设备。

## 快速开始（目标机）

```bash
# 1. 获取只读参考驱动，并使用其自带的 setup.sh 准备依赖与固件
git clone https://github.com/Network-Weather/mt76-usb-macos.git ref/mt76-usb-macos-main
cd ref/mt76-usb-macos-main
bash setup.sh
cd ../..

# 说明：MT7921AU 只使用 MT7961 的两份固件。setup.sh 会顺带尝试获取 MT7925 固件；
# 若 MT7925 下载失败（例如 GitLab 403），确认 MT7921 两份固件校验通过即可忽略该失败。
# 固件应位于 ref/mt76-usb-macos-main/firmware/；不要获取或安装 MT7925 固件。

# 2. mmcd 运行环境
brew install libusb
python3.15 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[radio,tui]"

# 3. 只读体检与离线自检，不发送任何帧
mmcd doctor
mmcd selftest
mmcd a0 self-test

# 4. 被动扫描示例
mmcd scan --channel 6 --band 2.4GHz --duration 30 --out scan6.json
mmcd scan --channel 149 --band 5GHz --width 80 --center 155 --duration 15 --out scan149_80m.json
```

`mmcd` 默认从 `ref/mt76-usb-macos-main` 加载只读驱动，从 `ref/mt76-usb-macos-main/firmware` 或项目 `firmware/` 解析固件。移动了驱动或自定义固件目录时，设置 `MMCD_DRIVER_PATH` / `MMCD_FW_DIR`。

### 可选：不完全使用 mt76 setup 的离线镜像

如果无法访问 mt76 的 setup 或希望只准备 MT7921 两份 blob，可使用随仓库提供的镜像脚本；它只下载并校验 MT7961 的 patch 与 RAM 两份文件，不获取蓝牙或 MT7925 固件：

```bash
python scripts/fetch_firmware.py --dest firmware
export MMCD_FW_DIR="$PWD/firmware"
```

## 常用命令

| 命令 | 说明 |
| --- | --- |
| `mmcd doctor [--json] [--out FILE]` | 目标机只读体检 |
| `mmcd selftest` | 离线协议、TXD、A0 与目标策略自检 |
| `mmcd scan --channel 6 --band 2.4GHz --duration 30 --out scan6.json` | 单信道实时扫描 |
| `mmcd scan --pcap artifacts/selftest/cap157.pcap --channel 157` | pcap 离线回放（合成样例） |
| `mmcd scan --channel 6 --band 2.4GHz --duration 10 --fcs-err --out fcs.json` | 捕获 FCS 错帧，同时保存 `fcs.bad` |
| `mmcd scan --pcap fcs.bad --channel 6 --band 2.4GHz` | 回放 `.bad` 坏帧文件 |
| `mmcd hop --mac <mac> --channels 1,6,11 --band 2.4GHz --dwell 2 --rounds 2` | 目标 MAC 跳频定位 |
| `mmcd hop --fingerprint windows --channels 36,149 --band 5GHz` | Windows 指纹跳频 |
| `mmcd hop --all --band 2.4GHz --dwell 2` | 2.4GHz 全频带设备扫描 |
| `mmcd hop --all --band 5GHz --dwell 2` | 5GHz 全频带设备扫描 |
| `mmcd hop --all --dwell 2` | 2.4GHz 与 5GHz 双频段设备扫描 |
| `mmcd a0 <subcommand>` | A0 平台检查，`mmcd a0 --help` 查看 |

`scan` 与 `hop` 的 `--band` 仅接受 2.4GHz 与 5GHz；`--width` 仅 20、40、80 MHz，其中 2.4GHz 仅支持 20 MHz；非法组合在打开设备前返回退出码 2。

### FCS 坏帧 `*.bad`

`scan --fcs-err` 将 FCS 错帧保存为标准 radiotap pcap，默认路径为 `<out>.bad`（无 `--out` 时为 `scan_ch<channel>.bad`），也可用 `--bad-out FILE` 指定。文件带 BADFCS 标记，仅含错帧，可用 Wireshark 或 `mmcd scan --pcap x.bad` 打开；坏帧只计数，不进入 `clients`、证据、能力集或 `relay_only`。退出后自动恢复 RFCR 位。

### 全频带设备扫描 `hop --all`

第三种跳频模式，不要求目标 MAC 或 Windows 指纹。默认同时扫描 2.4GHz 与 5GHz；`--band 2.4GHz` 或 `--band 5GHz` 限制频段。默认信道为所选频段的全部 20MHz 控制信道：2.4GHz 1 至 14，5GHz 36 至 64、100 至 144、149 至 177，共 42 个；可用 `--channels` 指定子集。默认 `--dwell 2 --rounds 1`。

输出包含 `per_channel`、`devices`（AP、已关联客户端、relay_only）、`present_channels`、`summary` 与 `conclusion`。`present` 表示该驻留窗捕获到 AP、已关联客户端或 relay_only；`absent` 仅表示该窗口未捕获。5GHz 含 DFS 与 169/173/177，单信道调谐被拒绝时记录 `tune_rejected` 并继续。AP 的 `channel` 为实际观测信道，`reported_channel` 保留 beacon 声明信道；宽信道重叠时同一 AP 可在多个信道出现。`clients` 仅含有下行动作关联证据的客户端。

`--all` 也支持 `--pcap "ch:path,..."` 离线回放；别名 `--all-devices`、`--devices`。示例：`mmcd hop --all --band 2.4GHz --dwell 2 --out hop_all_24.json`。

## TUI 前端 mmcdvo

```bash
mmcdvo                 # 或 python -m mmcdvo
mmcdvo --help
mmcdvo --version
mmcdvo --timeout 60
```

五个工作区：体检、扫描、跳频、A0 平台、自检/日志。扫描与跳频默认数据源为 live，不会自动加载或预填 `artifacts/selftest/` 样例；pcap 回放需显式选择数据源并填写路径。跳频页支持 MAC、Windows 指纹与全频带设备三种目标方式；全频带模式自动使用双频段、空信道列表与 1 轮，可再选 2.4GHz、5GHz 或双频段。

A0 的四个发帧子命令默认 dry-run；只有显式打开“确认发送测试帧”开关才追加 `--i-know-this-transmits`，启动后自动复位；附加参数中的该标志及其缩写会被拒绝。前端不会自动提权，真发帧需以 `sudo -E mmcdvo` 启动并准备独立观察者。

完整使用说明见 [docs/mmcdvo-user-manual.md](docs/mmcdvo-user-manual.md)。

## 离线测试

```bash
# 无 Textual 环境
PYTHONPATH=src python -m unittest discover -s tests -t . -q

# 有 Textual 环境（或先 pip install '.[tui]'）
python -m unittest discover -s tests -t . -q
```

- 本地无 Textual：675 项通过，31 项 TUI 测试跳过；未放置 `ref/` 时另有 1 项参考驱动清单测试跳过。
- 目标机 Python 3.15.3 + Textual 8.2.8：675 项全部通过（约 70 秒）。
- 目标机 Python 3.14.10：675 项全部通过（约 90 秒）；该环境 `mmcd doctor` 会按 3.15 基线将 `runtime.python` 判为未就绪。
- 未放置 `ref/` 时，参考驱动清单测试会自动跳过；离线测试不需要真实设备、root、发射或网络。

## 目标平台与限制

- 目标设备：MT7921AU / MT7961（`0e8d:7961`）；不针对 MT7925 或其他 MediaTek 型号。MT7925 固件不需要、不安装。
- 主动项未完成真机验证：A0-3 至 A0-6、L0 主动发送、A3 中继、A1/A2 真实链路。目标机被动验证不包含这些项目。
- 首次从 USB2 起步时，参考驱动的 `dev.reset()` 可能使设备重新枚举到 USB3；libusb 1.0.30 可能等待约 10 秒后超时。`mmcd` 会拦截复位失败、关闭旧句柄并重开重试一次；第二次失败给出 `safe_replug` 提示并以退出码 2 结束，不再产生 SIGSEGV。参考仓库自带的 `firmware_boot.py` 未加同样防护，建议先用 `mmcd` 完成一次探测。
- 被动采集存在上行捕获率限制；`absent`/`not seen` 只代表驻留窗内未观察到，不证明设备不存在。
- 全频带扫描默认 `--dwell 2` 时 2.4GHz 约 30 秒、5GHz 约 60 秒、双频段约 90 秒；`--dwell 1` 可能漏掉客户端。
- 已知限制：`mmcd doctor` 在 Python 3.14 下会提示运行时未达 3.15 基线；macOS Terminal 图形界面未做人工视觉检查；Windows 仅用于离线开发与测试。

## 依赖与许可

- 参考驱动 `mt76-usb-macos` 不随本仓库分发，请从 <https://github.com/Network-Weather/mt76-usb-macos> 获取并遵守其许可证（BSD-3-Clause-Clear）。
- MediaTek 固件由 mt76 的 `setup.sh` 或 linux-firmware 获取，受 MediaTek 许可约束，不随本仓库分发。
- 本仓库自身尚未附带 LICENSE 文件；正式发布前请确认许可证与第三方声明。
