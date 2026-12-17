#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tx_frame.py — MT7921AU（connac2 / USB）TX 基座：64 字节 TXD + 原始帧注入封装

本文件是 mmcd 的 **TX 能力层**（P0），把基线驱动 `ref/mt76-usb-macos-main`
`_build_txwi + inject` 的"恒 CCK1 速率 + 恒 NO_ACK + 恒 0 NAV + 端点逐个试探"
改写成可配置、可离线单测的构造器。**驱动本体零改动**：发送只调用既有公共方法
`dev.bulk_out(ep, wire)`（`ref/mt76-usb-macos-main/mt7921u.py:658`）。

许可证与来源
------------
* 位定义/字段语义的唯一来源是 mt76 内核的共同上游（基线 BSD 仓库同样按"引用
  内核符号转录"的方式使用）：`mt76_connac2_mac.h`（TXD 位域）与
  `mt76_connac_mac.c`（`mt76_connac2_mac_write_txwi` / `mt76_connac2_mac_tx_rate_val`）。
* `ref/wifit3-master`（GPL-2.0）只作为**只读现象参考**（哪些字段组合在实机上
  发得出去，见 `wifit3/mt7921au 实现分析` §二）；本文件不复制、
  不翻译其代码结构，全部逻辑按内核符号 + 802.11 规范独立实现。
* 六项差异的实机意义（为什么基线 5G 0/300）见分析文档 §二/§四，本文件头
  "六项差异"一节逐条对应实现位置。

六项差异（= 本层核心规格）
--------------------------
1. **速率按频段**：2.4GHz → CCK 1M（hw 0x000）；5GHz → OFDM 6M（hw 0x10b，
   TXD6 rate 字段值 0x4b）。见 ``tx_rate_hw_value`` / ``tx_rate_field``。
2. **FIX_RATE 触发**：非 data ∨ 组播 ∨ 5GHz（5GHz 单播 data 也必须固定速率，
   否则 HW 回落 CCK1 —— CCK 在 5GHz 非法，帧静默丢）。见 ``fix_rate_required``。
   内核原条件还含 ``IEEE80211_TX_CTL_USE_MINRATE``，用户态读不到该 flag；监控
   vif 无速率表即等价于 USE_MINRATE，故 5GHz 项是该语义的显式替代。
3. **端点纪律**：mgmt/ctrl → EP 0x09（HCCA，LMAC ALTX0 队列）；data → EP 0x04
   （AC_BE）。见 ``tx_endpoint`` / ``tx_queue``。
4. **序列号盖戳**：递增 SN 写入帧字节 22-23（seq_ctrl 的 bit[4:15]），TXD3 置
   ``SN_VALID`` 并填同值，芯片原样发送不重编 seq。见 ``stamp_sequence``。
   不盖戳则每帧 seq=0，AP 把多帧交互当重传去重（assoc/fake-auth/ChopChop 必须）。
5. **ACK 策略**：addr1 组播 → TXD3 ``NO_ACK``（无人会回 ACK）；单播 → 不置
   NO_ACK（请求 ACK），两种情况 ``REM_TX_COUNT``(bit[15:11]) 均 = 15（HW 重传上限）。
   见 ``build_txwi`` 中 TXD3 段。
6. **NAV/duration**：帧内 duration(字节 2-3) 自填：组播 = 0；单播 = 0x013A
   （SIFS + 1Mbps ACK 的经典值，wifit3 实测口径；mac80211 不为 INJECTED 帧算
   NAV，所以基线恒 0）。控制帧（duration 语义特殊：ACK=0、CTS/RTS 预留介质）
   不在 auto 规则内，保持调用方给的字节。见 ``nav_duration`` / ``stamp_duration``。

wire 格式（USB bulk-OUT，与 `mt7921_usb_sdio_tx_prepare_skb` 一致）
------------------------------------------------------------------
::

    [SDIO/USB hdr 4B: TX_BYTES(bit15:0)=64+len(MPDU), PKT_TYPE=0]
    [connac2 TXD 64B = txwi[0..8] 有效 + 其余补零]
    [802.11 MPDU（裸帧，无 FCS；FCS 由硬件追加）]
    [pad = round_up(len,4) + 4 - len]

TXD 字段 → mt76 内核符号来源总表（逐条对应内核 ``mt76_connac2_mac.h``）
--------------------------------------------------------------------
===========  ==================================  ===============================
TXWI word    字段（内核符号）                    本实现取值/来源
===========  ==================================  ===============================
txwi[0]      MT_TXD0_TX_BYTES (15:0)             skb->len + MT_SDIO_TXD_SIZE = 64+len
             MT_TXD0_PKT_FMT (24:23)             MT_TX_TYPE_SF=1（USB 非 MMIO 路径）
             MT_TXD0_Q_IDX (31:25)               mgmt: MT_LMAC_ALTX0=0x10；data: 1
txwi[1]      MT_TXD1_LONG_FORMAT (31)            1（connac2 必置）
             MT_TXD1_WLAN_IDX (9:0)              WCID_GLOBAL=0（可参数化到 19）
             MT_TXD1_OWN_MAC (29:24)             omac_idx = 0（单 vif / HW_BSSID_0）
             MT_TXD1_HDR_FORMAT (17:16)          MT_HDR_FORMAT_802_11=2
             MT_TXD1_HDR_INFO (15:11)            ieee80211_hdrlen(fc)/2
             MT_TXD1_TID (22:20)                 mgmt=7（PSD）；data=0（AC_BE）
txwi[2]      MT_TXD2_FIX_RATE (31)               六项差异 #2
             MT_TXD2_FRAME_TYPE (5:4) / SUB_TYPE  从帧 fc 解析
             MT_TXD2_MULTICAST (10)              addr1 组播位
             MT_TXD2_HTC_VLD (13)                FIX_RATE 时置（内核同分支）
             MT_TXD2_FRAG (15:14)                按 morefrags/frag_number（整帧=NONE）
txwi[3]      MT_TXD3_SN_VALID (31)               六项差异 #4（len>=24 时置）
             MT_TXD3_SEQ (27:16)                 IEEE80211_SEQ_TO_SN(seq_ctrl)
             MT_TXD3_BA_DISABLE (28)             FIX_RATE 时置（内核同分支）
             MT_TXD3_REM_TX_COUNT (15:11)        15（内核字面量 15）
             MT_TXD3_NO_ACK (0)                  六项差异 #5（组播置）
txwi[4]      （PN low，本层不加密）              0
txwi[5]      MT_TXD5_PID (7:0)                   pid（注入用 0=MT_PACKET_ID_NO_ACK）
             MT_TXD5_TX_STATUS_HOST (10)         pid>=MT_PACKET_ID_FIRST(3) 时置
txwi[6]      MT_TXD6_TX_RATE (29:16)              六项差异 #1（rate val 见下）
             MT_TXD6_FIXED_BW (2)                FIX_RATE 时置
txwi[7]      MT_TXD7_SPE_IDX (15:11)             0（MT7921AU 2x2 → 内核 spe_idx=0，
                                                 即 WF0 单路径合法值；本层不写=0 等价）
txwi[8]      MT_TXD8_L_TYPE/L_SUB_TYPE (5:4/3:0)  USB 路径用 TXD8（MMIO 才用 TXD7）
txwi[9..15]  —                                    0（SDIO/USB 尾 32B 扩展区）
===========  ==================================  ===============================

速率字段（TXD6 的 rate val）来自内核 ``mt76_connac2_mac_tx_rate_val()``：监控 vif
`conf` 为 NULL / basic_rates=0 → rateidx=0；非 2GHz 再 +4 → ``mt76_rates[4]``。
``mt76_rates[0]`` = CCK 1M hw_value 0x000；``mt76_rates[4]`` = OFDM 6M hw_value
0x10b（MT 私有 legacy 速率索引表，低字节 0x0b 即 OFDM 6M 的 hw index；旁证：
``mt792x.h`` MT792x_CFEND_RATE_DEFAULT=0x49 = FIELD_PREP(TX_RATE_MODE,OFDM=1) |
FIELD_PREP(TX_RATE_IDX,9) = OFDM 24M，同一张表）。最终写入 TXD6 前按
``FIELD_PREP(MT_TX_RATE_IDX, hw&0xFF) | FIELD_PREP(MT_TX_RATE_MODE, hw>>8)``
重组：2.4G → 0x000，5G → 0x04b。

合规闸与限速（L0 规格 §6 的"精神"实现）
---------------------------------------
* ``send(..., confirm=False)`` 默认拒绝发送（``TransmitNotAcknowledged``）——
  对应 CLI 的 ``--acknowledge-experimental-transmit``。
* 缺省限速/熔断：同卡两次发送最小间隔 10 ms，单卡累计 200 帧、60 s 硬熔断，
  连续 3 次发送异常即熔断（``TxCircuitOpen``）。参数经 ``set_tx_limits`` 注入，
  ``enforce=False`` 只统计不限速（L0 "默认不限制"原则在闭环验收时启用）。
* 全部状态在模块级（见下），**不加任何属性到 dev 上**；``reset_tx_stats()`` 复位。

统计（按 dev 分组，供双射频中继排障）
-------------------------------------
``tx_stats() -> {"global": {...}, "per_dev": {dev_key: {...}}, "limits": {...}}``。
dev_key 优先级：``dev.tx_stats_key``（推荐 l0 给两张卡注入 "radio-a"/"radio-b"）
→ USB 序列号 → vid:pid:bus:addr → ``obj:<id>``（同进程稳定）。
注：P0 无 TXS 回读通道，``retries`` 恒 0、``acked`` 只在调用方传 ``ack_probe``
回调时才会增长（P1 的 0xD4 ACK 计量闭环接入此处，不改签名）。

离线/实机用法
--------------
::

    import tx_frame as tx

    # 纯函数（无硬件、纯标准库）：
    wire, ep = tx.build_wire(frame, tx.BAND_5GHZ, sn=7)   # 64B TXD + 自动 NAV
    txd = tx.build_txwi(frame, tx.BAND_5GHZ)               # 只出 64B TXD

    # 实机（dev 来自 mmcd.radio.device.open_probe() 的上下文管理器）：
    sent, acked, err = tx.send(dev, frame, tx.BAND_5GHZ,
                               confirm=True, ack_probe=None)
    print(tx.tx_stats()["per_dev"])

本层不验证/未覆盖（实机或后续层解决）
------------------------------------
* ``wcid``：缺省 0（基线 2.4GHz 298/300 实发成功口径，内核注释"Beacon 和 mgmt
  帧应占用 wcid 0"）；分析文档 §二 指出监控 vif 用保留 WCID
  ``MT792x_WTBL_RESERVED``=19。两者都参数化（``wcid_idx=``），实机 A/B 待做。
* 5GHz NAV：0x013A 是 1Mbps ACK 口径；5GHz 实际 ACK 走 6Mbps，duration 偏大
  ~250µs，通常无害，但严格时序应以实机 airtime 标定。
* 5GHz TX 功率/每信道标定（分析文档 §四 疑点）：本层不碰 RF 功率。
* 芯片存活检测、TXS/TX 完成事件、ACK 接收计量：P0 不做（``alive``/RX 路径属
  上层；ack_probe 是预留注入口）。
* 加密帧（带 PN/受保护帧）：本层只发明文控制/管理/明文数据。

依赖：仅 Python 标准库（struct/threading/time）。不 import pyusb、不 import 驱动。
"""

from __future__ import annotations

import struct
import threading
import time

__version__ = "0.1.0"

__all__ = [
    # 频段
    "BAND_2GHZ", "BAND_5GHZ", "SUPPORTED_BANDS", "normalize_band",
    # 长度/端点常量
    "MT_SDIO_TXD_SIZE", "TXWI_LEN", "EP_OUT_HCCA", "EP_OUT_AC_BE",
    # NAV
    "NAV_DURATION_UNICAST", "NAV_DURATION_GROUP",
    # WCID
    "WCID_GLOBAL", "WTBL_RESERVED",
    # 帧工具
    "frame_type_subtype", "ieee80211_hdrlen", "is_group_frame",
    "frame_seq_number", "frame_duration", "stamp_sequence", "stamp_duration",
    # 速率/端点/FIX_RATE
    "tx_rate_hw_value", "tx_rate_field", "fix_rate_required",
    "tx_endpoint", "tx_queue",
    # 纯构造器
    "build_txwi", "build_wire",
    # 发送 + 统计 + 闸门
    "send", "tx_stats", "set_tx_limits", "reset_tx_stats", "dev_key",
    "DEFAULT_TX_LIMITS",
    "TxFrameError", "TransmitNotAcknowledged", "TxBudgetExceeded", "TxCircuitOpen",
]


# ---------------------------------------------------------------------------
# 0. 位域工具：等价内核 GENMASK / __ffs / FIELD_PREP
# ---------------------------------------------------------------------------

def _genmask(high: int, low: int) -> int:
    """内核 GENMASK(high, low)。"""
    return ((1 << (high + 1)) - 1) ^ ((1 << low) - 1)


def _ffs(mask: int) -> int:
    """内核 __ffs：掩码最低置位下标（GENMASK 形式下即 shift）。"""
    return (mask & -mask).bit_length() - 1


def _field_prep(mask: int, value: int) -> int:
    """内核 FIELD_PREP(mask, value)（调用方保证 value 放得进掩码，这里做截断保护）。"""
    return (value << _ffs(mask)) & mask


# ---------------------------------------------------------------------------
# 1. 常量：全部转录自 mt76 内核符号（mt76_connac2_mac.h / mt76_connac.h /
#    mt792x.h / mt76_usb.h），数值与基线 BSD 仓库 mt7921u.py 转录一致。
# ---------------------------------------------------------------------------

# ---- 长度（mt76_connac.h）----
MT_TXD_SIZE = 8 * 4                      # MT_TXD_SIZE
MT_SDIO_TXD_SIZE = MT_TXD_SIZE + 8 * 4   # MT_SDIO_TXD_SIZE = 64（USB bulk-OUT 的 TXD 长度）
MT_SDIO_HDR_SIZE = 4                     # MT_SDIO_HDR_SIZE
MT_USB_TAIL_SIZE = 4                     # MT_USB_TAIL_SIZE（wire 尾部固定 4B 尾巴）
TXWI_LEN = MT_SDIO_TXD_SIZE              # 对外别名：TXD 长度的公开名

# ---- USB 端点（mt76_usb.h / 基线 mt7921u.py:392-395）----
EP_OUT_AC_BE = 0x04     # MT_EP_OUT_AC_BE：802.11 data（AC_BE 队列）
EP_OUT_HCCA = 0x09      # MT_EP_OUT_HCCA：mgmt/PSD（LMAC ALTX0 队列，经 HCCA 管道）

# ---- enums（mt76_connac2_mac.h）----
MT_TX_TYPE_CT = 0
MT_TX_TYPE_SF = 1
MT_HDR_FORMAT_802_11 = 2
MT_LMAC_ALTX0 = 0x10        # enum：mgmt/PSD 的 LMAC 队列号
MT76_CONNAC_MAX_WMM_SETS = 4
MT_TXQ_PSD = 4              # enum mt76_txq_id：qid >= PSD 走 LMAC ALTX0
MT_PACKET_ID_NO_ACK = 0
MT_PACKET_ID_FIRST = 3      # mt76.h：pid >= FIRST 才请求 host TX status

# ---- MT_PHY_TYPE（mt76.h；mt76_rates 的 hw_value 高字节）----
MT_PHY_TYPE_CCK = 0
MT_PHY_TYPE_OFDM = 1

# ---- mt76_rates[0] / mt76_rates[4] 的 hw_value（见模块头"速率字段"说明）----
RATE_HW_CCK_1M = 0x000      # mt76_rates[0]：CCK 1M（2.4GHz 最低基本速率）
RATE_HW_OFDM_6M = 0x10B     # mt76_rates[4]：OFDM 6M（5GHz 最低基本速率）

# ---- MT_TXD0 ----
MT_TXD0_TX_BYTES = _genmask(15, 0)
MT_TXD0_PKT_FMT = _genmask(24, 23)
MT_TXD0_Q_IDX = _genmask(31, 25)

# ---- MT_TXD1 ----
MT_TXD1_LONG_FORMAT = 1 << 31
MT_TXD1_OWN_MAC = _genmask(29, 24)
MT_TXD1_TID = _genmask(22, 20)
MT_TXD1_HDR_FORMAT = _genmask(17, 16)
MT_TXD1_HDR_INFO = _genmask(15, 11)
MT_TXD1_WLAN_IDX = _genmask(9, 0)

# ---- MT_TXD2 ----
MT_TXD2_FIX_RATE = 1 << 31
MT_TXD2_FRAG = _genmask(15, 14)
MT_TXD2_HTC_VLD = 1 << 13
MT_TXD2_MULTICAST = 1 << 10
MT_TXD2_FRAME_TYPE = _genmask(5, 4)
MT_TXD2_SUB_TYPE = _genmask(3, 0)

# ---- MT_TXD3 ----
MT_TXD3_SN_VALID = 1 << 31
MT_TXD3_BA_DISABLE = 1 << 28
MT_TXD3_SEQ = _genmask(27, 16)
MT_TXD3_REM_TX_COUNT = _genmask(15, 11)
MT_TXD3_NO_ACK = 1 << 0

# ---- MT_TXD5 ----
MT_TXD5_TX_STATUS_HOST = 1 << 10
MT_TXD5_PID = _genmask(7, 0)

# ---- MT_TXD6 ----
MT_TXD6_TX_RATE = _genmask(29, 16)
MT_TXD6_FIXED_BW = 1 << 2

# ---- MT_TXD8（USB 路径的 frame type/subtype 副本）----
MT_TXD8_L_TYPE = _genmask(5, 4)
MT_TXD8_L_SUB_TYPE = _genmask(3, 0)

# ---- MT_TX_RATE（TXD6.TX_RATE 字段内部编码，mt76_connac2_mac.h）----
MT_TX_RATE_NSS = _genmask(12, 10)
MT_TX_RATE_MODE = _genmask(9, 6)
MT_TX_RATE_IDX = _genmask(5, 0)

# ---- WCID（mt76_connac2_mac.h / mt792x.h）----
WCID_GLOBAL = 0             # 基线 GLOBAL_WCID=0；内核注释"Beacon 和 mgmt 帧应占用 wcid 0"
MT792x_WTBL_SIZE = 20       # mt792x.h
WTBL_RESERVED = MT792x_WTBL_SIZE - 1   # MT792x_WTBL_RESERVED = 19（监控 vif 保留 WCID）

# ---- duration/NAV（802.11 与 wifit3 实机口径，见模块头六项差异 #6）----
NAV_DURATION_UNICAST = 0x013A   # SIFS(16µs)+1Mbps ACK(14B@1M) 的经典合计 ≈314µs
NAV_DURATION_GROUP = 0

# ---- 频段 ----
BAND_2GHZ = "2.4GHz"
BAND_5GHZ = "5GHz"
SUPPORTED_BANDS = (BAND_2GHZ, BAND_5GHZ)
_BAND_ALIASES = {
    "2.4ghz": BAND_2GHZ, "2.4g": BAND_2GHZ, "2.4": BAND_2GHZ,
    "2g": BAND_2GHZ, "2ghz": BAND_2GHZ,
    "5ghz": BAND_5GHZ, "5g": BAND_5GHZ, "5": BAND_5GHZ,
}

# ---- 802.11 帧控制（include/linux/ieee80211.h）----
IEEE80211_FCTL_FTYPE = 0x000C
IEEE80211_FCTL_STYPE = 0x00F0
IEEE80211_FCTL_TODS = 0x0100
IEEE80211_FCTL_FROMDS = 0x0200
IEEE80211_FCTL_MOREFRAGS = 0x0400
IEEE80211_FCTL_ORDER = 0x8000
IEEE80211_FTYPE_MGMT = 0
IEEE80211_FTYPE_CTL = 1
IEEE80211_FTYPE_DATA = 2
IEEE80211_FTYPE_EXT = 3
IEEE80211_STYPE_ACK = 0x0D
IEEE80211_STYPE_CTS = 0x0C
IEEE80211_STYPE_QOS_DATA = 0x0080   # 与 STYPE_MASK 重叠的那一位
IEEE80211_AC_BE = 2                 # enum ieee80211_ac_numbers

# 最短帧长：10B 才能读全 frame control + addr1；24B 才有 seq_ctrl（控制帧没有）
_MIN_FRAME_LEN = 10
_MIN_SEQ_FRAME_LEN = 24


# ---------------------------------------------------------------------------
# 2. 异常类型
# ---------------------------------------------------------------------------

class TxFrameError(ValueError):
    """帧/参数不合法（纯离线可复现）。"""


class TransmitNotAcknowledged(RuntimeError):
    """未提供显式确认（send 的 confirm=True）——合规闸拒绝发送。"""


class TxBudgetExceeded(RuntimeError):
    """限速/熔断：累计帧数、持续时长或最小间隔策略拒绝本次发送。"""


class TxCircuitOpen(RuntimeError):
    """发送连续异常触发熔断，本次发送被拒绝（reset_tx_stats 后可恢复）。"""


# ---------------------------------------------------------------------------
# 3. 频段 / 帧解析工具（全部纯函数，离线可测）
# ---------------------------------------------------------------------------

def normalize_band(band) -> str:
    """把调用方的频段写法归一化为 "2.4GHz" / "5GHz"（device.tune 的同款取值）。

    MT7921AU 只有 2.4/5GHz 两个频段；6GHz 会明确报错（不要猜着发）。
    """
    if not isinstance(band, str):
        raise TxFrameError(f"band 必须是字符串（'2.4GHz'/'5GHz'），得到 {band!r}")
    key = band.strip().lower()
    if key not in _BAND_ALIASES:
        if key.startswith("6"):
            raise TxFrameError(
                f"MT7921AU 不支持 6GHz（band={band!r}）；支持 {SUPPORTED_BANDS}"
            )
        raise TxFrameError(f"未知频段 {band!r}；支持 {SUPPORTED_BANDS}（或别名 2g/5g）")
    return _BAND_ALIASES[key]


def _as_bytes(frame) -> bytes:
    """接受 bytes/bytearray/memoryview，返回不可变副本；其它类型报错。"""
    if isinstance(frame, bytes):
        return frame
    if isinstance(frame, (bytearray, memoryview)):
        return bytes(frame)
    raise TxFrameError(f"帧必须是 bytes-like，得到 {type(frame).__name__}")


def frame_type_subtype(frame) -> tuple[int, int]:
    """从帧控制字解析 (type, subtype)。纯函数。"""
    raw = _as_bytes(frame)
    if len(raw) < 2:
        raise TxFrameError("帧至少 2 字节才能读 frame control")
    fc = raw[0] | (raw[1] << 8)
    return (fc & IEEE80211_FCTL_FTYPE) >> 2, (fc & IEEE80211_FCTL_STYPE) >> 4


def ieee80211_hdrlen(fc: int) -> int:
    """等价内核 ieee80211_hdrlen()：MAC 头字节数（802.11 §8.2）。

    * 控制帧：ACK/CTS 为 10B，其余 16B；
    * 数据帧：24B + 4 地址帧 +6B + QoS +2B（QoS 且 Order 位 +4B HT Control）；
    * 管理帧/扩展帧：24B（本层不支持 DMG 等扩展头）。
    """
    ftype = (fc & IEEE80211_FCTL_FTYPE) >> 2
    fstype = (fc & IEEE80211_FCTL_STYPE) >> 4
    if ftype == IEEE80211_FTYPE_CTL:
        return 10 if fstype in (IEEE80211_STYPE_ACK, IEEE80211_STYPE_CTS) else 16
    hdrlen = 24
    if ftype == IEEE80211_FTYPE_DATA:
        if (fc & (IEEE80211_FCTL_TODS | IEEE80211_FCTL_FROMDS)) == (
            IEEE80211_FCTL_TODS | IEEE80211_FCTL_FROMDS
        ):
            hdrlen += 6
        if fc & IEEE80211_STYPE_QOS_DATA:
            hdrlen += 2
            if fc & IEEE80211_FCTL_ORDER:
                hdrlen += 4
    return hdrlen


def _frame_control(frame: bytes) -> int:
    return frame[0] | (frame[1] << 8)


def _require_valid_frame(frame: bytes):
    """校验并返回 (fc, ftype, fstype, hdrlen)。非法帧抛 TxFrameError。"""
    if len(frame) < _MIN_FRAME_LEN:
        raise TxFrameError(
            f"注入帧至少 {_MIN_FRAME_LEN} 字节（frame control + addr1），得到 {len(frame)}"
        )
    fc = _frame_control(frame)
    ftype = (fc & IEEE80211_FCTL_FTYPE) >> 2
    fstype = (fc & IEEE80211_FCTL_STYPE) >> 4
    hdrlen = ieee80211_hdrlen(fc)
    if len(frame) < hdrlen:
        raise TxFrameError(
            f"帧长 {len(frame)} 小于 type={ftype}/subtype={fstype} 的 MAC 头长度 {hdrlen}"
        )
    if MT_SDIO_TXD_SIZE + len(frame) > 0xFFFF:
        raise TxFrameError(f"帧过长（{len(frame)}B），TXD0 TX_BYTES 只有 16 位")
    return fc, ftype, fstype, hdrlen


def is_group_frame(frame) -> bool:
    """addr1（第 1 地址，帧字节 4-9）组播/广播位——六项差异 #5 的判据。"""
    raw = _as_bytes(frame)
    if len(raw) < _MIN_FRAME_LEN:
        raise TxFrameError(f"帧至少 {_MIN_FRAME_LEN} 字节才能读 addr1")
    return bool(raw[4] & 0x01)


def frame_seq_number(frame):
    """读 seq_ctrl（字节 22-23，LE）的 SN（bit[4:15]）；帧 < 24B 返回 None。"""
    raw = _as_bytes(frame)
    if len(raw) < _MIN_SEQ_FRAME_LEN:
        return None
    seq_ctrl = struct.unpack_from("<H", raw, 22)[0]
    return (seq_ctrl >> 4) & 0xFFF


def frame_duration(frame):
    """读 duration/ID（字节 2-3，LE）；帧 < 4B 返回 None。"""
    raw = _as_bytes(frame)
    if len(raw) < 4:
        return None
    return struct.unpack_from("<H", raw, 2)[0]


def stamp_sequence(frame: bytearray, sn: int) -> None:
    """把序号 SN（0..4095）盖戳进 seq_ctrl（字节 22-23），保留原 frag number。

    六项差异 #4：帧里的 seq 与 TXD3 的 SN_VALID/SEQ 同源；芯片原样发送不重编。
    注意：SN 位于 seq_ctrl 的 bit[4:15]，所以每个序列号步进 = 0x10。
    控制帧（<24B）没有 seq_ctrl，请勿调用。
    """
    if not isinstance(frame, (bytearray, memoryview)) or isinstance(frame, bytes):
        raise TypeError("stamp_sequence 需要可写的 bytearray/memoryview（不就地改不可变 bytes）")
    if not 0 <= sn <= 0xFFF:
        raise TxFrameError(f"SN 必须在 0..4095，得到 {sn}")
    if len(frame) < _MIN_SEQ_FRAME_LEN:
        raise TxFrameError(f"帧 < {_MIN_SEQ_FRAME_LEN}B 没有 seq_ctrl，不能盖戳 seq")
    frag = frame[22] & 0x0F
    seq_ctrl = ((sn & 0xFFF) << 4) | frag
    struct.pack_into("<H", frame, 22, seq_ctrl)


def stamp_duration(frame: bytearray, duration_us: int) -> None:
    """写 duration/ID（字节 2-3，LE，单位 µs）。六项差异 #6 的落笔处。"""
    if not isinstance(frame, (bytearray, memoryview)) or isinstance(frame, bytes):
        raise TypeError("stamp_duration 需要可写的 bytearray/memoryview")
    if not 0 <= duration_us <= 0xFFFF:
        raise TxFrameError(f"duration 必须在 0..65535 µs，得到 {duration_us}")
    if len(frame) < 4:
        raise TxFrameError("帧 < 4B 没有 duration 字段")
    struct.pack_into("<H", frame, 2, duration_us)


def nav_duration(frame) -> int:
    """六项差异 #6：单播 → 0x013A（SIFS+1M ACK）；组播/广播 → 0。"""
    return NAV_DURATION_GROUP if is_group_frame(frame) else NAV_DURATION_UNICAST


# ---------------------------------------------------------------------------
# 4. 速率 / FIX_RATE / 端点（六项差异 #1/#2/#3）
# ---------------------------------------------------------------------------

def tx_rate_hw_value(band) -> int:
    """该频段固定速率的 mt76_rates hw_value：2.4GHz=0x000(CCK1)，5GHz=0x10b(OFDM6)。

    对应内核 mt76_connac2_mac_tx_rate_val()：监控 vif 无速率表 → 最低基本速率，
    5GHz 取 mt76_rates[4]（rateidx 0 + band offset 4）。
    """
    return RATE_HW_OFDM_6M if normalize_band(band) == BAND_5GHZ else RATE_HW_CCK_1M


def tx_rate_field(band) -> int:
    """把 hw_value 拆成 TXD6.TX_RATE 字段值（MT_TX_RATE_IDX/MODE 两段）。

    内核：mode = hw_value >> 8，idx = hw_value & 0xFF，再由 FIELD_PREP 重组。
    结果：2.4GHz → 0x000；5GHz → 0x04b（= idx 0x0b | mode 1<<6）。
    """
    hw = tx_rate_hw_value(band)
    return _field_prep(MT_TX_RATE_IDX, hw & 0x3F) | _field_prep(MT_TX_RATE_MODE, hw >> 8)


def fix_rate_required(frame, band) -> bool:
    """六项差异 #2：非 data ∨ 组播 ∨ 5GHz。

    内核 mt76_connac2_mac_write_txwi 的 FIX_RATE 条件是
    ``!ieee80211_is_data(fc) || multicast || info->flags & USE_MINRATE``；
    用户态读不到 USE_MINRATE，而监控 vif 无速率表等价于 USE_MINRATE，因此
    5GHz 项是该语义的显式替代（否则 5GHz 单播 data 回落 CCK1 → 静默丢帧）。
    """
    ftype, _ = frame_type_subtype(frame)
    return (
        ftype != IEEE80211_FTYPE_DATA
        or is_group_frame(frame)
        or normalize_band(band) == BAND_5GHZ
    )


def tx_endpoint(frame) -> int:
    """六项差异 #3：data → EP 0x04（AC_BE）；mgmt/ctrl/扩展 → EP 0x09（HCCA/PSD）。"""
    ftype, _ = frame_type_subtype(frame)
    return EP_OUT_AC_BE if ftype == IEEE80211_FTYPE_DATA else EP_OUT_HCCA


def tx_queue(frame) -> tuple[int, int]:
    """返回 (MT_TXD0_Q_IDX, MT_TXD1_TID)。

    * mgmt/ctrl：q_idx = MT_LMAC_ALTX0(0x10)，TID=7（mac80211 PSD 队列口径）；
    * data：q_idx = wmm_idx(0)*4 + mt76_connac_lmac_mapping(AC_BE=2)
      = 3-2 = 1，TID=0（注入数据一律 AC_BE，与 wifit3 抓包口径一致）。
    """
    ftype, _ = frame_type_subtype(frame)
    if ftype == IEEE80211_FTYPE_DATA:
        q_idx = 0 * MT76_CONNAC_MAX_WMM_SETS + (3 - IEEE80211_AC_BE)
        return q_idx, 0
    return MT_LMAC_ALTX0, 7


# ---------------------------------------------------------------------------
# 5. 纯构造器：64B TXD / 完整 wire
# ---------------------------------------------------------------------------

def _frag_bits(fc: int, seq_ctrl: int) -> int:
    """MT_TXD2_FRAG：按 morefrags × frag_number 组合（整帧恒 NONE=0）。"""
    more = bool(fc & IEEE80211_FCTL_MOREFRAGS)
    first = (seq_ctrl & 0x0F) == 0
    if more and first:
        return _field_prep(MT_TXD2_FRAG, 1)   # MT_TX_FRAG_FIRST
    if more and not first:
        return _field_prep(MT_TXD2_FRAG, 2)   # MT_TX_FRAG_MID
    if (not more) and (not first):
        return _field_prep(MT_TXD2_FRAG, 3)   # MT_TX_FRAG_LAST
    return 0                                  # MT_TX_FRAG_NONE


def build_txwi(frame, band, *, wcid_idx: int = WCID_GLOBAL, pid: int = 0) -> bytes:
    """构造 64 字节 connac2 TXD（纯函数；语义 = mt76_connac2_mac_write_txwi）。

    ``frame`` 应是**已盖好 seq 与 duration 的 MPDU**：TXD3 的 SEQ 直接从帧字节
    22-23 取（与内核 ``IEEE80211_TX_CTL_INJECTED`` 分支同源），因此 TXD3 与帧
    永远一致。调用方若想控制 seq，先用 ``stamp_sequence`` 盖戳（或走 ``build_wire``
    的 ``sn=`` / ``send`` 的 ``seq=``）。

    参数
    ----
    frame       : 802.11 MPDU 字节（无 FCS）
    band        : "2.4GHz" / "5GHz"（含 2g/5g 等别名）
    wcid_idx    : TXD1.WLAN_IDX（缺省 WCID_GLOBAL=0；见模块头未验证项）
    pid         : TXD5.PID；pid>=MT_PACKET_ID_FIRST(3) 会额外请求 host TX status

    返回：``bytes``，长度恒 = MT_SDIO_TXD_SIZE(64)。
    """
    band = normalize_band(band)
    raw = _as_bytes(frame)
    fc, ftype, fstype, hdrlen = _require_valid_frame(raw)
    if not 0 <= wcid_idx <= 0x3FF:   # MT_TXD1_WLAN_IDX = GENMASK(9, 0)
        raise TxFrameError(f"wcid_idx 必须在 0..1023，得到 {wcid_idx}")
    if not 0 <= pid <= 0xFF:
        raise TxFrameError(f"pid 必须在 0..255，得到 {pid}")

    multicast = is_group_frame(raw)
    fix = fix_rate_required(raw, band)
    q_idx, tid = tx_queue(raw)
    seq_ctrl = struct.unpack_from("<H", raw, 22)[0] if len(raw) >= _MIN_SEQ_FRAME_LEN else None
    rem_tx_count = 15   # 内核 mt76_connac2_mac_write_txwi: txwi[3] REM_TX_COUNT=15

    txwi = [0] * (MT_SDIO_TXD_SIZE // 4)   # 16 个 u32 word

    # TXD0：TX_BYTES / PKT_FMT / Q_IDX
    txwi[0] = (
        _field_prep(MT_TXD0_TX_BYTES, MT_SDIO_TXD_SIZE + len(raw))
        | _field_prep(MT_TXD0_PKT_FMT, MT_TX_TYPE_SF)       # USB 非 MMIO → SF
        | _field_prep(MT_TXD0_Q_IDX, q_idx)
    )

    # TXD1：LONG_FORMAT / WLAN_IDX(wcid->idx) / OWN_MAC(omac_idx=0) /
    #       HDR_FORMAT(802.11) / HDR_INFO(hdrlen/2) / TID
    txwi[1] = (
        MT_TXD1_LONG_FORMAT
        | _field_prep(MT_TXD1_WLAN_IDX, wcid_idx)
        | _field_prep(MT_TXD1_OWN_MAC, 0)
        | _field_prep(MT_TXD1_HDR_FORMAT, MT_HDR_FORMAT_802_11)
        | _field_prep(MT_TXD1_HDR_INFO, hdrlen // 2)
        | _field_prep(MT_TXD1_TID, tid)
    )

    # TXD2：FIX_RATE / FRAME_TYPE / SUB_TYPE / MULTICAST / HTC_VLD / FRAG
    val2 = (
        _field_prep(MT_TXD2_FRAME_TYPE, ftype)
        | _field_prep(MT_TXD2_SUB_TYPE, fstype)
        | (_field_prep(MT_TXD2_MULTICAST, 1) if multicast else 0)
        | _frag_bits(fc, seq_ctrl or 0)
    )
    if fix:
        val2 |= MT_TXD2_FIX_RATE
    txwi[2] = val2

    # TXD3：SN_VALID / SEQ / BA_DISABLE / REM_TX_COUNT / NO_ACK
    val3 = _field_prep(MT_TXD3_REM_TX_COUNT, rem_tx_count)
    if multicast:
        val3 |= MT_TXD3_NO_ACK                       # 六项差异 #5：组播不请求 ACK
    if seq_ctrl is not None:
        val3 |= MT_TXD3_SN_VALID | _field_prep(MT_TXD3_SEQ, seq_ctrl >> 4)
    if fix:
        val3 |= MT_TXD3_BA_DISABLE                   # 内核：FIX_RATE 分支同置
    txwi[3] = val3

    # TXD4：PN low（本层不加密）= 0；TXD5：PID / TX_STATUS_HOST
    txwi[5] = _field_prep(MT_TXD5_PID, pid)
    if pid >= MT_PACKET_ID_FIRST:
        txwi[5] |= MT_TXD5_TX_STATUS_HOST

    # TXD6：FIX_RATE 时才写 FIXED_BW + 频段速率（六项差异 #1）
    if fix:
        val6 = MT_TXD6_FIXED_BW | _field_prep(MT_TXD6_TX_RATE, tx_rate_field(band))
        txwi[2] |= MT_TXD2_HTC_VLD                   # 内核：HW 不为 mgmt/ctrl 加 HTC
        txwi[6] = val6

    # TXD8：L_TYPE / L_SUB_TYPE（USB 路径用 TXD8；MMIO 才用 TXD7）
    txwi[8] = (
        _field_prep(MT_TXD8_L_TYPE, ftype)
        | _field_prep(MT_TXD8_L_SUB_TYPE, fstype)
    )

    return b"".join(struct.pack("<I", word & 0xFFFFFFFF) for word in txwi)


def _assemble_wire(txd: bytes, frame: bytes) -> bytes:
    """[4B hdr][64B TXD][MPDU][pad]；等价 mt792x_skb_add_usb_sdio_hdr + USB 尾部 pad。"""
    skb_len = MT_SDIO_TXD_SIZE + len(frame)          # 内核 skb->len（含 TXD）
    hdr = struct.pack("<I", _field_prep(MT_TXD0_TX_BYTES, skb_len))   # PKT_TYPE=0
    out = hdr + txd + frame
    pad = ((len(out) + 3) & ~3) + MT_USB_TAIL_SIZE - len(out)
    return out + b"\x00" * pad


def build_wire(frame, band, *, sn=None, nav="auto", wcid_idx: int = WCID_GLOBAL,
               pid: int = 0) -> tuple[bytes, int]:
    """构造一条注入用的 USB bulk-OUT 字节串并选端点（纯函数，不碰设备）。

    参数
    ----
    frame : 802.11 MPDU（可含调用方已盖的 seq；本函数在副本上改，不改入参）
    band  : "2.4GHz" / "5GHz"
    sn    : 若给 0..4095 → 先把 SN 盖进帧字节 22-23，再按其构造 TXD3
            （<24B 的控制帧不能给 sn，会报错）
    nav   : "auto"（缺省，六项差异 #6：mgmt/data 单播 0x013A / 组播 0；
            控制帧 duration 语义特殊，保持入参不动）
            | int（显式 duration µs）
            | None（保持入参字节里的 duration 不动）
    wcid_idx / pid : 同 ``build_txwi``

    返回 ``(wire, endpoint)``；endpoint 见 ``tx_endpoint``。
    """
    band = normalize_band(band)
    raw = _as_bytes(frame)
    _require_valid_frame(raw)

    buf = bytearray(raw)
    if sn is not None:
        if len(buf) < _MIN_SEQ_FRAME_LEN:
            raise TxFrameError("控制帧（<24B）没有 seq_ctrl，不能指定 sn")
        stamp_sequence(buf, sn)

    if nav is None:
        pass
    elif isinstance(nav, str):
        if nav != "auto":
            raise TxFrameError(f"nav 只接受 'auto' / int / None，得到 {nav!r}")
        ftype, _ = frame_type_subtype(bytes(buf))
        if ftype != IEEE80211_FTYPE_CTL:
            # 控制帧 duration 语义特殊（ACK 应为 0、CTS/RTS 是介质预留），本层不猜
            stamp_duration(buf, nav_duration(buf))
    else:
        stamp_duration(buf, int(nav))

    stamped = bytes(buf)
    txd = build_txwi(stamped, band, wcid_idx=wcid_idx, pid=pid)
    return _assemble_wire(txd, stamped), tx_endpoint(stamped)


# ---------------------------------------------------------------------------
# 6. 发送闸门 / 限速 / 熔断 / 统计（模块级状态；按 dev 分组，双射频互不混淆）
# ---------------------------------------------------------------------------

DEFAULT_TX_LIMITS = {
    "min_interval_s": 0.010,        # 同卡两次发送最小间隔（wifit3 deauth 10ms/对口径）
    "max_frames": 200,              # 单卡累计帧数硬熔断；None = 不限
    "max_duration_s": 60.0,         # 单卡累计时长硬熔断；None = 不限
    "max_consecutive_errors": 3,    # 连续发送异常熔断阈值；None = 不熔断
    "enforce": True,                # False = 只统计不限速（离线/闭环验收用）
}

_LOCK = threading.RLock()
_LIMITS = dict(DEFAULT_TX_LIMITS)
_GLOBAL = {"sent": 0, "acked": 0, "failed": 0, "retries": 0, "last_err": None}
_STATE: dict[str, dict] = {}


def dev_key(dev) -> str:
    """给「具体设备句柄」一个同进程内稳定的统计 key（双射频排障用）。

    优先级：``dev.tx_stats_key``（推荐 l0 注入 "radio-a"/"radio-b"）
    → USB 序列号 → vid:pid:bus:addr → ``obj:<id>``。
    ``id(dev)`` 在同一进程、同一对象存活期内稳定；对象释放后可能与新对象复用，
    长时间运行请优先注入 ``tx_stats_key``。
    """
    key = _safe_attr(dev, "tx_stats_key")
    if isinstance(key, str) and key.strip():
        return f"key:{key.strip()}"
    usb_dev = _safe_attr(dev, "dev")
    candidates = [dev]
    if usb_dev is not None and usb_dev is not dev:
        candidates.append(usb_dev)
    for obj in candidates:
        for attr in ("serial_number", "serial"):
            sn = _safe_attr(obj, attr)
            if isinstance(sn, str) and sn.strip():
                return f"usb:{sn.strip()}"
    for obj in candidates:
        vid = _safe_attr(obj, "idVendor")
        pid = _safe_attr(obj, "idProduct")
        bus = _safe_attr(obj, "bus")
        addr = _safe_attr(obj, "address")
        if all(isinstance(v, int) for v in (vid, pid, bus, addr)):
            return f"usb:{vid:04x}:{pid:04x}:{bus}:{addr}"
    return f"obj:{id(dev):x}"


def _safe_attr(obj, name):
    """getattr 但吞掉 usb 后端可能抛的异常（例如无序列号时的 USBError）。"""
    try:
        return getattr(obj, name, None)
    except Exception:   # noqa: BLE001 —— 属性读取失败按"没有该属性"处理
        return None


def _new_state(key: str) -> dict:
    return {
        "dev_key": key,
        "sent": 0,
        "acked": 0,
        "failed": 0,
        "retries": 0,       # P0 无 TXS 回读通道：恒 0（保留 L0 契约键）
        "last_err": None,
        "per_band": {BAND_2GHZ: 0, BAND_5GHZ: 0},
        "consecutive_errors": 0,
        "circuit_open": False,
        "next_sn": 0,
        "first_send_mono": None,
        "last_send_mono": None,
    }


def _state_for(key: str) -> dict:
    state = _STATE.get(key)
    if state is None:
        state = _new_state(key)
        _STATE[key] = state
    return state


def set_tx_limits(*, min_interval_s=0.010, max_frames=200, max_duration_s=60.0,
                  max_consecutive_errors=3, enforce=True) -> None:
    """重设限速/熔断参数（整组替换）。

    ``max_frames=None`` / ``max_duration_s=None`` / ``max_consecutive_errors=None``
    关闭对应熔断；``enforce=False`` 只统计不限速不熔断（L0 "默认不限制"原则的
    显式开关）。``min_interval_s`` 必须 >= 0。
    """
    if min_interval_s is None or min_interval_s < 0:
        raise ValueError("min_interval_s 必须 >= 0")
    for name, value in (("max_frames", max_frames), ("max_duration_s", max_duration_s),
                        ("max_consecutive_errors", max_consecutive_errors)):
        if value is not None and value < 0:
            raise ValueError(f"{name} 必须 >= 0 或 None")
    with _LOCK:
        _LIMITS.update({
            "min_interval_s": float(min_interval_s),
            "max_frames": None if max_frames is None else int(max_frames),
            "max_duration_s": None if max_duration_s is None else float(max_duration_s),
            "max_consecutive_errors": (
                None if max_consecutive_errors is None else int(max_consecutive_errors)
            ),
            "enforce": bool(enforce),
        })


def reset_tx_stats(dev=None) -> None:
    """清空统计/熔断/限速/seq 状态。

    ``dev=None``：清全部（含 global 累计）——离线测试与新一轮作业起点；
    ``dev=句柄`` ：只清该卡的 per-dev 状态（global 是累计口径，不回退）。
    """
    with _LOCK:
        if dev is None:
            _STATE.clear()
            _GLOBAL.update({"sent": 0, "acked": 0, "failed": 0, "retries": 0,
                            "last_err": None})
        else:
            _STATE.pop(dev_key(dev), None)


def _check_limits(state: dict, now: float) -> None:
    """发送前策略检查（熔断/预算）。违反抛异常；不修改统计。"""
    if not _LIMITS["enforce"]:
        return
    max_err = _LIMITS["max_consecutive_errors"]
    if max_err is not None and state["consecutive_errors"] >= max_err:
        state["circuit_open"] = True
        raise TxCircuitOpen(
            f"发送熔断：连续 {state['consecutive_errors']} 次异常（阈值 {max_err}），"
            f"dev={state['dev_key']}；reset_tx_stats() 后可恢复"
        )
    max_frames = _LIMITS["max_frames"]
    attempts = state["sent"] + state["failed"]
    if max_frames is not None and attempts >= max_frames:
        raise TxBudgetExceeded(
            f"单卡累计帧数熔断：已尝试 {attempts} 帧（上限 {max_frames}），dev={state['dev_key']}"
        )
    max_dur = _LIMITS["max_duration_s"]
    if (
        max_dur is not None
        and state["first_send_mono"] is not None
        and now - state["first_send_mono"] >= max_dur
    ):
        raise TxBudgetExceeded(
            f"单卡累计时长熔断：已持续 {now - state['first_send_mono']:.3f}s（上限 {max_dur}s），"
            f"dev={state['dev_key']}"
        )


def _schedule(state: dict, now: float) -> float:
    """限速排程：返回本次需等待的秒数，并把 planned send 时间写回 state。"""
    interval = _LIMITS["min_interval_s"] if _LIMITS["enforce"] else 0.0
    wait = 0.0
    last = state["last_send_mono"]
    if interval and last is not None:
        wait = last + interval - now
        if wait < 0:
            wait = 0.0
    if state["first_send_mono"] is None:
        state["first_send_mono"] = now
    state["last_send_mono"] = now + wait
    return wait


def _alloc_sn(state: dict, seq, frame_len: int) -> int | None:
    """分配本次 SN：len>=24 才有 seq；显式 seq 原样用并让下一个自增接续。"""
    if frame_len < _MIN_SEQ_FRAME_LEN:
        if seq is not None:
            raise TxFrameError("控制帧（<24B）没有 seq_ctrl，不能指定 seq")
        return None
    if seq is None:
        sn = state["next_sn"]
    else:
        if not isinstance(seq, int) or not 0 <= seq <= 0xFFF:
            raise TxFrameError(f"seq（802.11 SN）必须是 0..4095 的整数，得到 {seq!r}")
        sn = seq
    state["next_sn"] = (sn + 1) & 0xFFF
    return sn


def _record_success(state: dict, band: str) -> None:
    state["sent"] += 1
    state["per_band"][band] = state["per_band"].get(band, 0) + 1
    state["consecutive_errors"] = 0
    state["circuit_open"] = False
    state["last_err"] = None
    _GLOBAL["sent"] += 1


def _record_ack(state: dict) -> None:
    state["acked"] += 1
    _GLOBAL["acked"] += 1


def _record_failure(state: dict, msg: str) -> None:
    state["failed"] += 1
    state["last_err"] = msg
    state["consecutive_errors"] += 1
    max_err = _LIMITS["max_consecutive_errors"]
    if max_err is not None and state["consecutive_errors"] >= max_err:
        state["circuit_open"] = True
    _GLOBAL["failed"] += 1
    _GLOBAL["last_err"] = msg


def tx_stats() -> dict:
    """返回发送统计快照（按 dev 分组；双射频互不混淆）。

    ::

        {
          "global":  {sent, acked, failed, retries, last_err, devices},
          "per_dev": {"key:radio-a": {sent, acked, failed, retries, last_err,
                                      per_band: {"2.4GHz": n, "5GHz": n},
                                      consecutive_errors, circuit_open,
                                      next_sn, first_send_mono, last_send_mono}},
          "limits":  dict(DEFAULT_TX_LIMITS 结构),
        }

    语义提醒：``retries`` 在 P0 恒 0（无 TXS 回读，HW 重传到被 ACK 的次数不可观测）；
    ``acked`` 仅在调用方给 ``send(..., ack_probe=...)`` 时增长（P1 的 0xD4 闭环入口）。
    """
    with _LOCK:
        per_dev = {}
        for key, state in _STATE.items():
            snapshot = {k: v for k, v in state.items() if k != "per_band"}
            snapshot["per_band"] = dict(state["per_band"])
            per_dev[key] = snapshot
        return {
            "global": {
                "sent": _GLOBAL["sent"],
                "acked": _GLOBAL["acked"],
                "failed": _GLOBAL["failed"],
                "retries": _GLOBAL["retries"],
                "last_err": _GLOBAL["last_err"],
                "devices": len(_STATE),
            },
            "per_dev": per_dev,
            "limits": dict(_LIMITS),
        }


def send(dev, frame, band, *, seq=None, confirm=False, pid: int = 0,
         wcid_idx: int = WCID_GLOBAL, ack_probe=None, clock=None,
         sleep=None) -> tuple[int, int, str | None]:
    """向具体设备发一条注入帧（六项差异全部生效），返回 ``(sent, acked, err)``。

    参数
    ----
    dev    : 驱动设备句柄（有 ``bulk_out(ep, data, timeout=...)``；不改其任何属性）
    frame  : 802.11 MPDU（无 FCS）。本函数在副本上盖 seq/duration，不改入参
    band   : "2.4GHz" / "5GHz"（物理频段；route→dev/band 的映射由 l0 维护）
    seq    : 显式 802.11 SN（0..4095）；None = 用本卡自增计数器
    confirm: 显式确认闸门；False（缺省）抛 ``TransmitNotAcknowledged``，不发
    pid / wcid_idx : 同 ``build_txwi``
    ack_probe : 可选 ``callable() -> bool``；发送成功后调用以判定"送达"（P1 接
                RX 0xD4 计数的注入口）。None = 无 ACK 观测（acked 返回 0）
    clock / sleep : 可注入的时间源（缺省 time.monotonic / time.sleep），离线单测用

    返回
    ----
    ``(sent, acked, err)``：sent=1 表示 bulk_out 成功；acked=1 表示 ack_probe 判定
    送达（无 probe 恒 0，不代表失败）；err 为 None 或错误字符串（不发异常，除
    策略拒绝：``TransmitNotAcknowledged`` / ``TxBudgetExceeded`` / ``TxCircuitOpen``）。

    并发/无状态说明：不在 dev 上挂任何属性；全部状态在模块级按 ``dev_key(dev)``
    分组（双射频各自独立 seq/限速/统计）。两条线程同时发同一张卡时，排程与计数
    在锁内串行，bulk_out 在锁外执行。
    """
    if not confirm:
        raise TransmitNotAcknowledged(
            "拒绝发送：需要显式确认参数 confirm=True"
            "（对应 CLI 的 --acknowledge-experimental-transmit）"
        )
    band = normalize_band(band)
    raw = _as_bytes(frame)
    _require_valid_frame(raw)
    # wcid/pid 在进锁前先校验：避免动到 per-dev 的 seq/限速状态
    if not isinstance(pid, int) or not 0 <= pid <= 0xFF:
        raise TxFrameError(f"pid 必须是 0..255 的整数，得到 {pid!r}")
    if not isinstance(wcid_idx, int) or not 0 <= wcid_idx <= 0x3FF:
        raise TxFrameError(f"wcid_idx 必须是 0..1023 的整数，得到 {wcid_idx!r}")
    clk = clock or time.monotonic
    slp = sleep or time.sleep
    key = dev_key(dev)

    with _LOCK:
        state = _state_for(key)
        now = clk()
        _check_limits(state, now)
        sn = _alloc_sn(state, seq, len(raw))
        wire, ep = build_wire(raw, band, sn=sn, wcid_idx=wcid_idx, pid=pid)
        wait = _schedule(state, now)
    if wait > 0:
        slp(wait)

    try:
        written = dev.bulk_out(ep, wire)
    except Exception as exc:                       # noqa: BLE001 —— 传输异常一律可观测
        msg = f"{type(exc).__name__}: {exc}"
        with _LOCK:
            _record_failure(state, msg)
        return 0, 0, msg

    if isinstance(written, int) and written != len(wire):
        msg = f"短写：bulk_out 返回 {written}，期望 {len(wire)} 字节"
        with _LOCK:
            _record_failure(state, msg)            # 短写按失败计入熔断
        return 0, 0, msg

    with _LOCK:
        _record_success(state, band)

    acked = 0
    err = None
    if ack_probe is not None:
        try:
            acked = 1 if ack_probe() else 0
        except Exception as exc:                   # noqa: BLE001 —— probe 失败不掩盖已发送事实
            err = f"ack_probe: {type(exc).__name__}: {exc}"
            acked = 0
        if acked:
            with _LOCK:
                _record_ack(state)
        elif err is not None:
            with _LOCK:
                state["last_err"] = err
                _GLOBAL["last_err"] = err
    return 1, acked, err


# ---------------------------------------------------------------------------
# 7. 自检（python mmcd/tx_frame.py 时跑一遍最小黄金路径，无硬件）
# ---------------------------------------------------------------------------

def _selfcheck() -> int:
    """极简离线自检：2.4G 单播 deauth / 5G 单播 data 各构造一次并打印摘要。"""
    frame = bytearray.fromhex(
        "c0000000" "020000000001" "020000000002" "020000000002" "0000" "0700"
    )
    frame_24g = bytes(frame)
    txd = build_txwi(frame_24g, BAND_2GHZ)
    wire, ep = build_wire(frame_24g, BAND_2GHZ)
    print(f"TXD(64B) 2.4GHz unicast deauth : {txd.hex()}")
    print(f"wire {len(wire)}B -> EP 0x{ep:02x}; "
          f"rate_field=0x{tx_rate_field(BAND_2GHZ):03x} "
          f"fix={fix_rate_required(frame_24g, BAND_2GHZ)}")
    data = bytes.fromhex("08000000" "020000000001" "020000000002" "020000000002" "0000")
    txd5 = build_txwi(data, BAND_5GHZ)
    print(f"TXD(64B) 5GHz unicast data     : {txd5.hex()}")
    print(f"rate_field(5GHz)=0x{tx_rate_field(BAND_5GHZ):03x} "
          f"ep=0x{tx_endpoint(data):02x} fix={fix_rate_required(data, BAND_5GHZ)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_selfcheck())
