> ⚠️ 本项目仅允许在你拥有合法授权或所有权的环境中用于安全测试与研究，禁止用于未授权攻击或非法侵入；使用者自行承担因违规使用产生的全部法律责任。

# MMCD

针对 mbaM1 `MacBookAir10,1` 与 `MT7921AU` 的用户态802.11安全研究工具. 基于上游参考驱动 [mt76-usb-macos](https://github.com/Network-Weather/mt76-usb-macos) 与 [libusb](https://pypi.org/project/libusb/) 二次开发. 提供了空口工程相关的拓展以及一个 tui 前端.

## 针对平台

| field | value|
| --- | --- |
| macOS | 14.5 |
| cpu | applesilicon M1|
| python | `3.15` |
| pyusb | `1.2` |

## 功能

- 跳频扫描各信道的客户端情况
- 跳频追踪指定设备的所在信道
- 被动捕获指定信道上的80211帧
- pcap离线回放
- 设备类型识别
- 捕获的FCS坏帧可选保存.
- 帧构造与注入
- 基于 `textual` 的 `mmcdvo` tui 前端
- USB复位/枚举失败时自动重试

## 目录

```text
src/mmcd/              核心包、CLI
src/mmcdvo/            TUI 前端
tests/                 测试
scripts/               可选：固定哈希的 MT7921 固件镜像脚本
artifacts/selftest/    合成样例 pcap 与样例输出
ref/                   只读参考驱动（不随仓库分发，需自行获取）
```

## 部署

```bash
# 取得参考驱动，并使用其自带的 setup.sh 准备依赖与固件
git clone https://github.com/Network-Weather/mt76-usb-macos.git ref/mt76-usb-macos-main
cd ref/mt76-usb-macos-main
bash setup.sh
cd ../..

# MT7921AU 只使用 MT7961 的两份固件, setup.sh 会顺带尝试获取 MT7925 固件；
# 若 MT7925 下载失败（如403），确认 MT7921 两份固件校验通过即可.
# 固件应位于 ref/mt76-usb-macos-main/firmware/，如脚本下载失败，可以自行取得并放置.

# 运行环境
brew install libusb
python3.15 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[radio,tui]"

# 自检
mmcd doctor
mmcd selftest
mmcd a0 self-test

# 被动扫描示例
mmcd scan --channel 6 --band 2.4GHz --duration 30 --out scan6.json
mmcd scan --channel 149 --band 5GHz --width 80 --center 155 --duration 15 --out scan149_80m.json
```

`mmcd` 默认从 `ref/mt76-usb-macos-main` 加载只读驱动，从 `ref/mt76-usb-macos-main/firmware` 或项目 `firmware/` 解析固件.
如果移动了驱动位置或希望自定义固件目录，可以设置环境变量 `MMCD_DRIVER_PATH` 和 `MMCD_FW_DIR`。

### 可选的镜像获取

如果无法访问 mt76 的 setup 或希望只准备 MT7921 两份 blob，可使用随仓库提供的镜像脚本；它只下载并校验 MT7961 的 patch 与 RAM 两份文件

```bash
python scripts/fetch_firmware.py --dest firmware
export MMCD_FW_DIR="$PWD/firmware"
```

## 常用命令

| 命令 | 说明 |
| --- | --- |
| `mmcd doctor [--json] [--out FILE]` | 自检 |
| `mmcd selftest` | 功能检查 |
| `mmcd scan --channel 6 --band 2.4GHz --duration 30 --out scan6.json` | 指定信道扫描 |
| `mmcd scan --pcap artifacts/selftest/cap157.pcap --channel 157` | pcap 离线回放（实例中使用合成样例） |
| `mmcd scan --channel 6 --band 2.4GHz --duration 10 --fcs-err --out fcs.json` | 捕获 FCS 错帧，同时保存 `fcs.bad` |
| `mmcd scan --pcap fcs.bad --channel 6 --band 2.4GHz` | 回放 `.bad` 坏帧文件 |
| `mmcd hop --mac <mac> --channels 1,6,11 --band 2.4GHz --dwell 2 --rounds 2` | 目标 MAC 跳频定位 |
| `mmcd hop --fingerprint windows --channels 36,149 --band 5GHz` | Windows 指纹跳频 |
| `mmcd hop --all --band 2.4GHz --dwell 2` | 2.4GHz 全频带设备扫描 |
| `mmcd hop --all --band 5GHz --dwell 2` | 5GHz 全频带设备扫描 |
| `mmcd hop --all --dwell 2` | 2.4GHz 与 5GHz 双频段设备扫描 |
| `mmcd a0 <subcommand>` | A0 平台检查，`mmcd a0 --help` 查看 |

`scan` 与 `hop` 的 `--band` 仅接受 2.4GHz 与 5GHz；`--width` 仅 20、40、80 MHz，其中 2.4GHz 仅支持 20 MHz；非法组合在打开设备前返回退出码 2。

## mmcdvo

`mmcdvo` 是基于 `textual` 的 tui 前端. 以json传递的形式提供了便捷的图形操作.

```bash
mmcdvo                 # 或 python -m mmcdvo
mmcdvo --help
mmcdvo --version
mmcdvo --timeout 60
```

使用说明见 [docs/mmcdvo-user-manual.md](docs/mmcdvo-user-manual.md)。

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

## 已知限制

- 上游为`mt76`当本项目不保证对`MT7921AU`以外的网卡芯片的支持.
- 主动的帧构造与注入尚未经过充分测试验证.
- 首次从 USB2 开始时，上游驱动的 `dev.reset()` 可能使设备重新枚举到 USB3；libusb 1.0.30 可能在等待约 10 秒后超时。`mmcd` 会拦截复位失败、关闭旧句柄并重试一次；二次失败会给出 `safe_replug` 提示并 `return 2`，不再产生 SIGSEGV.
- 被动采集存在上行捕获率限制；`absent` 或 `not seen` 的文本提示只代表在调谐驻留的时间窗口内未观测到，而不能证明设备不存在.

## 依赖与许可

- 参考驱动 `mt76-usb-macos` 不随本仓库分发，请从 <https://github.com/Network-Weather/mt76-usb-macos> 获取并遵守其许可证.
- MediaTek 固件由 `mt76-usb-macos` 的 `setup.sh` 或 linux-firmware 获取，受 MediaTek 许可约束，不随本仓库分发。
