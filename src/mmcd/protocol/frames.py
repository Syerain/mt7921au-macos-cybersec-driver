#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""frames.py — 802.11 管理/控制/数据帧字节构造器（纯函数，无硬件依赖）

**定位**：L0 能力层的"帧字节工厂"。只做字节构造 —— 不发送、不碰 USB、不判断
"该发给谁"、不含任何业务策略。发送时序/限速/熔断/ACK 判读全部在 `tx_frame.py`
与 `l0.py`；转发变换在 `relay_core.py`；链路状态机在 `relay_link.py`。

**依据**：
  * `L0 接口规格 v2` §3（发送原语签名）、§8（A3 中继原语）
  * `L0 装配集成规格` §3.1（接口冻结 SPEC-INT-261123 + R3/R4 修订）
  * `A3 空中中继设计指导` §2.3（AssocReq 能力集必须 1:1 复制）
  * IEEE 802.11-2020（每个构造器注释里标注对应章节）

**设计原则**（L0-接口规格 §1）：
  1. 纯字节函数：输出 `bytes`，**不含 FCS**（硬件 TX 侧追加）
  2. 命名中立：只用 `bssid / ra / ta / da / src_mac / ies`，不出现在
     任何"谁是目标/谁被允许"的语义
  3. 帧构造与发送解耦：`seq` 只写进帧头（默认 0），真正发送前由
     `tx_frame.send()` 按 TXD 规则重写 bytes 22-23 的序列号
  4. 能力集可整体注入：`ies=` 参数原样写入字节，供 L1 把靶机真实
     HT/VHT/ExtCap 能力集 1:1 复制进 AssocReq / 信标

**帧格式约定**（802.11-2020 §9.2 / §9.3）::

    管理帧头（24B）: FC(2, LE) Duration(2, LE) A1(6) A2(6) A3(6) SeqCtl(2, LE)
      A1=DA/RA, A2=SA/TA, A3=BSSID；序列号在 SeqCtl 的 bit4-15（12 bit），frag=bit0-3
    数据帧头: 同上，QoS 子类型追加 QoS Control(2)
    Duration: 单播 = NAV_UNICAST（0x013A，2×SIFS+ACK 经验常量，与 relay_core 一致）；
              组播/广播 = 0
    地址方向: ToDS=1 上行 A1=BSSID A2=STA A3=DA；FromDS=1 下行 A1=DA A2=BSSID A3=SA

**IE 注入语义**（两种构造器约定不同，均已写进各自 docstring）：
  * `assoc_req(..., ies=X)`：X 是**完整 Tagged Parameters**，原样使用（不再生成
    SSID/Rates）。A3 的 P3 前提用这条通道 1:1 复制靶机能力集。
  * `beacon(..., ies=X)`：X 是**附加 IE 序列**。SSID(0)/DS(3)/TIM(5) 由构造器
    接管（必须与 `ssid`/`channel`/`tim_aids` 一致），注入中被同行接管；注入的
    Supported Rates(1)/Extended Supported Rates(50) 会**替换**默认速率集；
    其余 IE（HT/VHT/ExtCap/WMM/RSN/Country…）原样追加。
  * `assoc_resp / reassoc_resp(..., ies=X)`：X 是**完整 IE 集**，原样使用。

**与既有模块的关系**：
  * 构造出的帧全部能被 `relay_core.classify_link_local()` 正确分类
    （`test_frames.py` 有逐类往返测试）
  * 与 `ieee80211.frame_kind / addr_roles / mgmt_caps` 的解析约定对称
  * 不 import radio/tx 模块（依赖方向单向：radio → protocol）

**未覆盖 / 需实机校准**：见本文件末尾 §未覆盖清单。
"""

from __future__ import annotations

import os
import struct

__all__ = [
    # 常量
    "BROADCAST", "NAV_UNICAST", "LLC_SNAP_EAPOL",
    # 工具
    "parse_mac", "mac_str", "iter_ies", "find_ie", "has_ie",
    # IE 助手（冻结清单）
    "ie_ssid", "ie_rates", "ie_ds", "ie_ht", "ie_vht", "ie_extcap",
    "ie_wmm", "ie_power_cap", "ie_tim",
    # IE 助手（扩展，非冻结清单但 P3 需要）
    "ie_ext_rates", "ie_csa", "ie_rsn", "ie_vendor", "ie_ht_op", "ie_vht_op",
    # 信标
    "beacon", "csa_beacon",
    # 定向管理帧
    "deauth", "disassoc", "deauth_pair",
    # AP 侧应答
    "auth_resp", "assoc_resp", "reassoc_resp",
    # STA 侧请求（A3 前提）
    "auth_req", "assoc_req",
    # Block Ack（Action Category 3）
    "addba_req", "addba_resp", "delba",
    # 数据面
    "qos_data", "qos_null", "eapol_m1",
]

# ---------------------------------------------------------------------------
# 0. 常量（全部来自 802.11-2020；LE = 小端，BE = 网络序）
# ---------------------------------------------------------------------------

BROADCAST = b"\xff\xff\xff\xff\xff\xff"

#: 单播帧 Duration/NAV 经验值（2×SIFS + 1Mbps ACK，与 relay_core.NAV_UNICAST 同值）
NAV_UNICAST = 0x013A

#: LLC/SNAP + EtherType 0x888E（EAPOL），8 字节（802.11-2020 §12.7 RSN 密钥管理 / 802.1X）
LLC_SNAP_EAPOL = bytes.fromhex("aaaa03000000888e")

# 帧类型 / 子类型（FC bit2-3 = type，bit4-7 = subtype）
FTYPE_MGMT, FTYPE_CTRL, FTYPE_DATA = 0, 1, 2
SUBTYPE_ASSOC_REQ = 0
SUBTYPE_ASSOC_RESP = 1
SUBTYPE_REASSOC_REQ = 2
SUBTYPE_REASSOC_RESP = 3
SUBTYPE_PROBE_REQ = 4
SUBTYPE_PROBE_RESP = 5
SUBTYPE_BEACON = 8
SUBTYPE_DISASSOC = 10
SUBTYPE_AUTH = 11
SUBTYPE_DEAUTH = 12
SUBTYPE_ACTION = 13
SUBTYPE_QOS_DATA = 8
SUBTYPE_QOS_NULL = 12

# Action 帧 Category / Action 码（802.11-2020 §9.6 Action 字段，Category 3 = Block Ack）
ACTION_CATEGORY_BLOCK_ACK = 3
ACTION_BLOCK_ACK_ADDBA_REQ = 0
ACTION_BLOCK_ACK_ADDBA_RESP = 1
ACTION_BLOCK_ACK_DELBA = 2

# ---- 元素 ID（802.11-2020 元素 ID 表；与 Linux WLAN_EID_* 一致）----
EID_SSID = 0
EID_SUPP_RATES = 1
EID_DS = 3
EID_TIM = 5
EID_CHALLENGE = 16
EID_POWER_CAP = 33
EID_CSA = 37
EID_RSN = 48
EID_EXT_SUPP_RATES = 50
EID_HT_CAP = 45
EID_HT_OP = 61
EID_EXT_CAP = 127
EID_VHT_CAP = 191
EID_VHT_OP = 192
EID_VENDOR = 221

# ---- Capability Info 位（802.11-2020 §9.4.1 固定字段）----
CAP_ESS = 0x0001
CAP_IBSS = 0x0002
CAP_PRIVACY = 0x0010
CAP_SPECTRUM_MGMT = 0x0100   # 5GHz 频段使用（Capability Info bit8）

# ---- 认证算法编号（802.11-2020 §9.4.1 固定字段）----
AUTH_ALGO_OPEN = 0
AUTH_ALGO_SHARED_KEY = 1
AUTH_ALGO_SAE = 3

# ---- 状态码（802.11-2020 状态码定义）----
STATUS_SUCCESS = 0
STATUS_REFUSED = 37          # "The request has been declined"（ADDBA 拒绝默认值）

# ---- 原因码（802.11-2020 原因码定义）----
REASON_UNSPECIFIED = 1
REASON_PREV_AUTH_INVALID = 2
REASON_DEAUTH_LEAVING = 3
REASON_DISASSOC_INACTIVITY = 4
REASON_CLASS2_FRAME = 6
REASON_CLASS3_FRAME = 7
REASON_DISASSOC_LEAVING = 8

# ---- 速率表（0.5 Mbps 单位编码在 _rate_octet 里）----
#: 2.4GHz 默认速率：1/2/5.5/11 为 basic（802.11 速率编码 + 常见 AP 实践）
_RATES_24 = ((1, True), (2, True), (5.5, True), (11, True),
             6, 9, 12, 18, 24, 36, 48, 54)
#: 5GHz 默认速率：6/12/24 为 basic（与 DFC4 实测 SupportedRates `8c 12 98 24 b0 48 60 6c` 一致）
_RATES_5 = ((6, True), 9, (12, True), 18, (24, True), 36, 48, 54)

#: 合法速率集合（Mbps）——用于 ie_rates 的入参校验（802.11-2020 §9.4.2）
_VALID_RATES = (1, 2, 5.5, 6, 9, 11, 12, 18, 24, 36, 48, 54)

#: 4 种合法信道宽度（beacon/csa 参数校验用；字节层面不写这个值）
_VALID_WIDTHS = (20, 40, 80, 160)

#: beacon 自有 IE（注入的同 EID 元素被接管，保证与参数一致）
_BEACON_OWNED_EIDS = frozenset({EID_SSID, EID_DS, EID_TIM})


# ---------------------------------------------------------------------------
# 1. 基础工具（MAC 解析 / 帧头拼装 / Duration / 校验）
# ---------------------------------------------------------------------------


def parse_mac(value, name="mac"):
    """把 MAC 参数归一为 6 字节。接受 ``bytes``/``bytearray``/``"aa:bb:cc:dd:ee:ff"``。

    构造器对外只要求"能给出 6 字节"，便于 L0 用字符串配置、relay 用解析后的字节。
    """
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if len(raw) != 6:
            raise ValueError(f"{name} 必须是 6 字节，得到 {len(raw)} 字节")
        return raw
    if isinstance(value, str):
        parts = value.split(":")
        if len(parts) != 6:
            raise ValueError(f"{name} 字符串格式应为 aa:bb:cc:dd:ee:ff，得到 {value!r}")
        try:
            return bytes(int(p, 16) for p in parts)
        except ValueError:
            raise ValueError(f"{name} 含非十六进制字符: {value!r}") from None
    raise TypeError(f"{name} 必须是 bytes 或字符串，得到 {type(value).__name__}")


def mac_str(mac):
    """6 字节 → ``"aa:bb:cc:dd:ee:ff"``（与 ieee80211.mac_str / relay_core.mac_str 同格式）。"""
    raw = parse_mac(mac)
    return ":".join(f"{b:02x}" for b in raw)


def _is_group(mac):
    """组播/广播判定：I/G 位（802.11-2020 §9.2 MAC 地址字段，首字节 bit0）。"""
    return bool(mac[0] & 0x01)


def _u8(value, name, lo=0, hi=0xFF):
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} 必须是 int，得到 {type(value).__name__}")
    if not lo <= value <= hi:
        raise ValueError(f"{name} 超出范围 [{lo}, {hi}]：{value}")
    return value


def _seq_ctrl(seq=0, frag=0):
    """Sequence Control（802.11-2020 §9.2 帧头字段）：Fragment 低 4 bit，Sequence 高 12 bit。"""
    _u8(seq, "seq", 0, 0xFFF)
    _u8(frag, "frag", 0, 0xF)
    return struct.pack("<H", ((seq & 0xFFF) << 4) | (frag & 0xF))


def _duration(raw_ra, duration=None):
    """Duration/ID：组播/广播 0；单播 NAV_UNICAST（与 relay_core._nav_for 口径一致）。"""
    if duration is not None:
        return _u8(duration, "duration", 0, 0xFFFF)
    return 0 if _is_group(raw_ra) else NAV_UNICAST


def _header(fc_u16, a1, a2, a3, duration, seq=0, frag=0):
    """拼 24 字节管理/数据公共帧头。"""
    return struct.pack("<HH", fc_u16, duration) + a1 + a2 + a3 + _seq_ctrl(seq, frag)


def _mgmt(subtype, da, sa, bssid, body, *, duration=None, seq=0):
    """管理帧头 + 帧体（type=0，无 ToDS/FromDS 等标志位）。

    DA/RA=addr1，SA/TA=addr2，BSSID=addr3（802.11-2020 §9.2 MAC 帧格式 地址字段）。
    """
    da_b, sa_b, bssid_b = parse_mac(da, "da"), parse_mac(sa, "sa"), parse_mac(bssid, "bssid")
    fc = subtype << 4                       # type=0；flags 全 0
    return _header(fc, da_b, sa_b, bssid_b, _duration(da_b, duration), seq) + bytes(body)


def _data(subtype, a1, a2, a3, body, *, to_ds=False, from_ds=False, pm=0,
          more_frag=0, retry=0, more_data=0, protected=0, order=0,
          duration=None, seq=0):
    """数据帧头 + 帧体（ToDS/FromDS/PM 等标志见 802.11-2020 Figure 9-4 帧控制字段）。"""
    if to_ds and from_ds:
        # 4 地址 WDS（ToDS=FromDS=1）不在本模块范围内：地址语义会变成 4 地址，无 A3 中继场景
        raise ValueError("to_ds 与 from_ds 不能同时为 True（4 地址 WDS 帧未实现）")
    flags = ((1 if to_ds else 0) << 0) | ((1 if from_ds else 0) << 1) \
        | ((1 if more_frag else 0) << 2) | ((1 if retry else 0) << 3) \
        | ((1 if pm else 0) << 4) | ((1 if more_data else 0) << 5) \
        | ((1 if protected else 0) << 6) | ((1 if order else 0) << 7)
    fc = (FTYPE_DATA << 2) | (subtype << 4) | (flags << 8)
    a1_b, a2_b, a3_b = parse_mac(a1, "a1"), parse_mac(a2, "a2"), parse_mac(a3, "a3")
    return _header(fc, a1_b, a2_b, a3_b, _duration(a1_b, duration), seq) + bytes(body)


# ---------------------------------------------------------------------------
# 2. 通用 IE 工具
# ---------------------------------------------------------------------------


def _ie(eid, body):
    """带长度前缀的元素：Element ID(1) + Length(1) + 载荷（802.11-2020 §9.4.2 通用格式）。"""
    body = bytes(body)
    _u8(eid, "eid")
    if len(body) > 255:
        raise ValueError(f"元素 {eid} 载荷 {len(body)} 字节超过 255（Length 字段只有 1 字节）")
    return bytes((eid, len(body))) + body


def iter_ies(blob):
    """遍历 Tagged Parameters，产出 ``(eid, body)``。截断的尾部元素抛 ValueError。

    与 ieee80211.mgmt_caps 的 "eid+len 逐元素走位" 约定一致（对称）。
    """
    blob = bytes(blob or b"")
    out = []
    off = 0
    n = len(blob)
    while off + 2 <= n:
        eid, elen = blob[off], blob[off + 1]
        if off + 2 + elen > n:
            raise ValueError(f"IE 序列被截断：offset={off} eid={eid} len={elen} 剩余={n - off - 2}")
        out.append((eid, blob[off + 2: off + 2 + elen]))
        off += 2 + elen
    if off != n:
        raise ValueError(f"IE 序列尾部有 {n - off} 个孤立字节")
    return out


def find_ie(blob, eid):
    """返回第一个匹配 ``eid`` 的元素完整字节（含 ID/Length），没有则 ``None``。"""
    for e, body in iter_ies(blob):
        if e == eid:
            return bytes((e, len(body))) + body
    return None


def has_ie(blob, eid):
    """IE 序列中是否存在指定 EID。"""
    return find_ie(blob, eid) is not None


# ---------------------------------------------------------------------------
# 3. IE 构造助手
# ---------------------------------------------------------------------------


def ie_ssid(ssid):
    """SSID 元素（EID 0，802.11-2020 §9.4.2 元素定义）。长度 0-32 字节；空串 = 隐藏 SSID。"""
    if isinstance(ssid, str):
        raw = ssid.encode("utf-8")
    elif isinstance(ssid, (bytes, bytearray, memoryview)):
        raw = bytes(ssid)
    else:
        raise TypeError(f"ssid 必须是 str 或 bytes，得到 {type(ssid).__name__}")
    if len(raw) > 32:
        raise ValueError(f"SSID 最长 32 字节，得到 {len(raw)}")
    return _ie(EID_SSID, raw)


def _rate_octet(rate, basic=False):
    """速率编码：字段值 = 速率(Mbps) × 2，bit7 = basic 标志（802.11-2020 §9.4.2）。"""
    if isinstance(rate, tuple):
        rate, basic = rate[0], bool(rate[1]) if len(rate) > 1 else basic
    if isinstance(rate, bool) or not isinstance(rate, (int, float)):
        raise TypeError(f"速率必须是数字或 (数字, basic) 元组，得到 {rate!r}")
    if rate not in _VALID_RATES:
        raise ValueError(f"非法速率 {rate} Mbps（合法值：{_VALID_RATES}）")
    units = int(round(rate * 2))
    return (units | 0x80) if basic else units


def _encode_rates(entries):
    return bytes(_rate_octet(e) for e in entries)


def ie_rates(rates):
    """Supported Rates + Extended Supported Rates（EID 1 / 50，802.11-2020 §9.4.2）。

    ``rates`` 为可迭代项，每项两种写法：

      * 数字：该速率非 basic（如 ``6``）
      * ``(速率, basic)`` 元组：显式指定 basic 位（如 ``(6, True)``）

    前 8 个速率写入 Supported Rates（Length 上限 8），其余写入
    Extended Supported Rates；两者都以完整 TLV 返回、直接拼接即可。
    """
    encoded = _encode_rates(rates)
    if len(encoded) > 16:
        raise ValueError(f"速率最多 16 个（8 + 8 个扩展），得到 {len(encoded)}")
    out = _ie(EID_SUPP_RATES, encoded[:8])
    if len(encoded) > 8:
        out += _ie(EID_EXT_SUPP_RATES, encoded[8:])
    return out


def ie_ext_rates(rates):
    """仅生成 Extended Supported Rates（EID 50）TLV；``rates`` 写法同 :func:`ie_rates`。"""
    encoded = _encode_rates(rates)
    if not encoded:
        raise ValueError("Extended Supported Rates 至少要有 1 个速率")
    return _ie(EID_EXT_SUPP_RATES, encoded)


def ie_ds(channel):
    """DS Parameter Set（EID 3，802.11-2020 §9.4.2）：当前信道号。"""
    _u8(channel, "channel", 1, 233)
    return _ie(EID_DS, bytes((channel,)))


def ie_ht(body):
    """HT Capabilities（EID 45，802.11-2020 §9.4.2）：载荷固定 26 字节。

    入参是**元素载荷**（不含 ID/Length），用于把抓到的真实能力集原样搬进来。
    """
    body = bytes(body)
    if len(body) != 26:
        raise ValueError(f"HT Capabilities 载荷固定 26 字节，得到 {len(body)}")
    return _ie(EID_HT_CAP, body)


def ie_vht(body):
    """VHT Capabilities（EID 191，802.11-2020 §9.4.2）：载荷固定 12 字节。"""
    body = bytes(body)
    if len(body) != 12:
        raise ValueError(f"VHT Capabilities 载荷固定 12 字节，得到 {len(body)}")
    return _ie(EID_VHT_CAP, body)


def ie_extcap(body):
    """Extended Capabilities（EID 127，802.11-2020 §9.4.2）：载荷长度 1-255。"""
    body = bytes(body)
    if not body:
        raise ValueError("Extended Capabilities 载荷不能为空")
    return _ie(EID_EXT_CAP, body)


def ie_wmm(qos_info=0):
    """WMM Information 元素（EID 221 + OUI 00:50:F2 type 2 subtype 0，802.11-2020 §9.4.2）。

    7 字节载荷（AssocReq/AssocResp 里出现的形态）::

        00 50 f2 | 02 | 00 | 01 | <qos_info>

    ``qos_info`` 默认 0（对 WMM 能力集最常见的取值）；信标里的 WMM Parameter
    元素（OUI subtype 1、载荷 24 字节）请用 `ie_vendor` 注入真实抓包字节。
    """
    _u8(qos_info, "qos_info")
    return _ie(EID_VENDOR, b"\x00\x50\xf2" + bytes((2, 0, 1, qos_info)))


def ie_power_cap(min_dbm, max_dbm):
    """Power Capability（EID 33，802.11-2020 §9.4.2）：两个 int8 有符号 dBm。

    DFC4 实测载荷 ``00 0e`` = 最小 0 dBm / 最大 14 dBm。
    """
    for name, v in (("min_dbm", min_dbm), ("max_dbm", max_dbm)):
        if not isinstance(v, int) or isinstance(v, bool) or not -128 <= v <= 127:
            raise ValueError(f"{name} 必须是 [-128, 127] 的整数，得到 {v!r}")
    return _ie(EID_POWER_CAP, struct.pack("<bb", min_dbm, max_dbm))


def ie_tim(aids=(), dtim_count=0, dtim_period=1, *, aid0=False):
    """TIM 元素（EID 5，802.11-2020 §9.4.2.5，位图编码见 §9.4.2.5.1）。

    **位图编码（规范原文口径）**：虚拟位图为 2008 bit，位号 N 对应八位组
    ``N // 8`` 的 bit ``N % 8``（低 bit 在前）；AID N 对应位号 N。

    * ``N1`` = 满足 "位号 1 ~ N1*8-1 全 0" 的最大偶数（= 首个置位 AID 所在
      八位组向下取偶）；唯一例外：无任何置位时 N1=0。
    * Partial Virtual Bitmap 取虚拟位图第 N1 ~ N2 个八位组（N2 = 末个置位
      AID 所在八位组）；无置位时按规范编码为单字节 0x00。
    * Bitmap Control = (N1//2)<<1 | AID0 指示位；AID0（组播缓冲指示）只在
      DTIM 帧（``dtim_count == 0``）且 ``aid0=True`` 时置位。

    参数：
      * ``aids``：AID 整数元组（1-2007），例如中继缓冲挂起时传 ``(1,)``
      * ``dtim_count``：0 ~ dtim_period-1
      * ``dtim_period``：1-255（A3 常醒方案默认 1 = 每个信标都是 DTIM）
      * ``aid0``：组播/广播缓冲指示位（扩展参数，冻结接口未含）
    """
    _u8(dtim_count, "dtim_count", 0, 255)
    _u8(dtim_period, "dtim_period", 1, 255)
    if dtim_count >= dtim_period:
        raise ValueError(f"dtim_count({dtim_count}) 必须小于 dtim_period({dtim_period})")
    aid_list = sorted({_u8(a, "aid", 1, 2007) for a in aids})
    mcast_bit = 0x01 if (aid0 and dtim_count == 0) else 0x00

    if not aid_list:
        # 规范：除 bit0 外全 0 时，PVB 编码为单八位组 0，Bitmap Offset = 0
        return _ie(EID_TIM, bytes((dtim_count, dtim_period, mcast_bit, 0x00)))

    n1 = (aid_list[0] >> 3) & 0xFE          # 首个置位八位组向下取偶
    n2 = aid_list[-1] >> 3
    partial = bytearray(n2 - n1 + 1)
    for aid in aid_list:
        partial[(aid >> 3) - n1] |= 1 << (aid & 0x07)
    control = n1 | mcast_bit                 # n1 为偶数：(n1//2)<<1 == n1
    return _ie(EID_TIM, bytes((dtim_count, dtim_period, control)) + bytes(partial))


def ie_csa(switch_mode, new_channel, switch_count):
    """Channel Switch Announcement（EID 37，802.11-2020 §9.4.2.18）。

    载荷 3 字节：Channel Switch Mode(1) + New Channel Number(1) + Channel Switch
    Count(1)。mode=1 表示"立即停发直到切换"，mode=0 表示"切换前允许继续使用旧信道"。
    """
    _u8(switch_mode, "switch_mode", 0, 1)
    _u8(new_channel, "new_channel", 1, 233)
    _u8(switch_count, "switch_count", 0, 255)
    return _ie(EID_CSA, bytes((switch_mode, new_channel, switch_count)))


def ie_vendor(oui, data):
    """Vendor Specific 元素（EID 221，802.11-2020 §9.4.2）：OUI(3) + 私有载荷。

    WMM Parameter（OUI 00:50:F2 type 2 subtype 1）等抓包元素可用它原样注入。
    """
    oui = bytes(oui)
    if len(oui) != 3:
        raise ValueError(f"OUI 必须 3 字节，得到 {len(oui)}")
    return _ie(EID_VENDOR, oui + bytes(data))


def ie_rsn(*, version=1, group_cipher=4, pairwise_ciphers=(4,), akm_suites=(2,),
           capabilities=0, pmkids=(), group_management_cipher=None):
    """RSNE（EID 48，802.11-2020 §9.4.2）：WPA2/WPA3 能力集构造。

    * ``group_cipher`` / ``pairwise_ciphers`` / ``akm_suites``：加密/AKM 套件
      *type* 编号，OUI 固定 00-0F-AC（4 = CCMP，2 = PSK，1 = 802.1X，8 = SAE）
    * ``capabilities``：RSN Capabilities 位（bit6 = MFP required，bit7 = MFP capable）
    * ``pmkids``：PMKID 列表（每个 16 字节；PMKID Count 自动写入）
    * ``group_management_cipher``：管理帧保护套件（BIP），给定时会追加
    """
    _u8(version, "version", 1, 0xFFFF)
    _u8(group_cipher, "group_cipher", 1, 0xFF)
    if not pairwise_ciphers:
        raise ValueError("pairwise_ciphers 至少 1 个")
    if not akm_suites:
        raise ValueError("akm_suites 至少 1 个")
    body = struct.pack("<H", version)
    body += b"\x00\x0f\xac" + bytes((group_cipher,))
    body += struct.pack("<H", len(pairwise_ciphers))
    for c in pairwise_ciphers:
        body += b"\x00\x0f\xac" + bytes((_u8(c, "pairwise_cipher", 1, 0xFF),))
    body += struct.pack("<H", len(akm_suites))
    for a in akm_suites:
        body += b"\x00\x0f\xac" + bytes((_u8(a, "akm_suite", 1, 0xFF),))
    body += struct.pack("<H", _u8(capabilities, "capabilities", 0, 0xFFFF))
    if pmkids:
        body += struct.pack("<H", len(pmkids))
        for pmkid in pmkids:
            pmkid = bytes(pmkid)
            if len(pmkid) != 16:
                raise ValueError(f"PMKID 必须 16 字节，得到 {len(pmkid)}")
            body += pmkid
    if group_management_cipher is not None:
        body += b"\x00\x0f\xac" + bytes((_u8(group_management_cipher, "group_management_cipher", 1, 0xFF),))
    return _ie(EID_RSN, body)


def ie_ht_op(primary_channel, *, secondary_offset=0, sta_width=0, rifs_mode=0,
             ht_protection=0, non_greenfield=0, basic_mcs=None):
    """HT Operation（EID 61，802.11-2020 §9.4.2）：22 字节载荷。

    * ``primary_channel``：主信道号
    * ``secondary_offset``：0=无/1=在上/3=在下（bit0-1）
    * ``sta_width``：1=40MHz（bit2），0=20MHz
    * ``basic_mcs``：16 字节 Basic HT-MCS Set，默认 1SS MCS0-7 = ``ff 00 …``
    """
    _u8(primary_channel, "primary_channel", 1, 233)
    _u8(secondary_offset, "secondary_offset", 0, 3)
    _u8(sta_width, "sta_width", 0, 1)
    _u8(rifs_mode, "rifs_mode", 0, 1)
    _u8(ht_protection, "ht_protection", 0, 3)
    _u8(non_greenfield, "non_greenfield", 0, 1)
    if basic_mcs is None:
        basic_mcs = b"\xff\x00" + b"\x00" * 14
    basic_mcs = bytes(basic_mcs)
    if len(basic_mcs) != 16:
        raise ValueError(f"Basic HT-MCS Set 固定 16 字节，得到 {len(basic_mcs)}")
    info0 = (secondary_offset & 0x3) | (sta_width << 2) | (rifs_mode << 3)
    info1 = (ht_protection & 0x3) | (non_greenfield << 2)
    return _ie(EID_HT_OP, bytes((primary_channel, info0, info1, 0, 0, 0)) + basic_mcs)


def ie_vht_op(width=0, center_seg0=0, center_seg1=0, basic_mcs_nss=0):
    """VHT Operation（EID 192，802.11-2020 §9.4.2）：5 字节载荷。

    ``width``：0=20/40MHz，1=80MHz，2=160MHz，3=80+80MHz；
    ``basic_mcs_nss``：2 字节 Basic VHT-MCS and NSS Set。
    """
    _u8(width, "width", 0, 3)
    _u8(center_seg0, "center_seg0", 0, 255)
    _u8(center_seg1, "center_seg1", 0, 255)
    _u8(basic_mcs_nss, "basic_mcs_nss", 0, 0xFFFF)
    return _ie(EID_VHT_OP, bytes((width, center_seg0, center_seg1))
               + struct.pack("<H", basic_mcs_nss))


# ---------------------------------------------------------------------------
# 4. 信标族（beacon / csa_beacon）
# ---------------------------------------------------------------------------


def _band_of_channel(channel):
    """信道号 → 频段名（与 device.tune 的 band 字符串一致：``"2.4GHz"/"5GHz"``）。

    仅支持本项目用到的 2.4GHz（1-14）与 5GHz（32-196）；6GHz 未纳入（见未覆盖清单）。
    """
    channel = _u8(channel, "channel", 1, 233)
    if 1 <= channel <= 14:
        return "2.4GHz"
    if 32 <= channel <= 196:
        return "5GHz"
    raise ValueError(f"非法信道 {channel}（支持 1-14 与 32-196）")


def _default_rates_ie(band):
    return ie_rates(_RATES_24 if band == "2.4GHz" else _RATES_5)


def _split_beacon_extras(ies):
    """把 beacon 注入的附加 IE 拆成 (rates_ies, rest_ies)。

    SSID/DS/TIM 由构造器接管并在调用处生成；注入的 Rates/ExtRates 替换默认速率集。
    """
    rates = b""
    rest = b""
    if not ies:
        return rates, rest
    for eid, body in iter_ies(ies):
        tlv = bytes((eid, len(body))) + body
        if eid in (EID_SUPP_RATES, EID_EXT_SUPP_RATES):
            rates += tlv
        elif eid in _BEACON_OWNED_EIDS:
            continue                        # 由 ssid/channel/tim_aids 接管，避免重复 IE
        else:
            rest += tlv
    return rates, rest


def _capability_2ghz(privacy):
    return CAP_ESS | (CAP_PRIVACY if privacy else 0)


def _capability_5ghz(privacy):
    return CAP_ESS | CAP_SPECTRUM_MGMT | (CAP_PRIVACY if privacy else 0)


def _beacon_body(ssid, channel, *, width, ies, interval_tu, tim_aids,
                 dtim_period, dtim_count, tim_aid0, tsf, privacy, capability,
                 rates, band=None, tail_ies=b""):
    """信标公共组装（beacon 与 csa_beacon 共用）：固定字段 + 强制 IE + 注入 IE。"""
    if width not in _VALID_WIDTHS:
        raise ValueError(f"width 必须是 {_VALID_WIDTHS} 之一，得到 {width!r}")
    _u8(interval_tu, "interval_tu", 1, 0xFFFF)
    if not isinstance(tsf, int) or isinstance(tsf, bool) or not 0 <= tsf <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError(f"tsf 必须是 [0, 2^64-1] 的整数，得到 {tsf!r}")

    if channel is not None:
        band = _band_of_channel(channel)
    elif band is None:
        band = "5GHz"

    injected_rates, extra_ies = _split_beacon_extras(ies)
    if rates is not None:                       # 显式覆盖优先级最高
        rates_ies = bytes(rates)
        if not rates_ies:
            raise ValueError("rates 覆盖值不能为空（信标必须带 Supported Rates IE）")
        iter_ies(rates_ies)                     # 校验为合法 IE 序列
    elif injected_rates:                        # 注入的 Rates/ExtRates 替换默认集
        rates_ies = injected_rates
    else:                                       # 按频段生成最小合法速率集
        rates_ies = _default_rates_ie(band)

    # Privacy 位：显式 privacy 优先；未显式给定时按注入 IE 里是否有 RSNE 自动推导
    if privacy is None:
        privacy = has_ie(extra_ies, EID_RSN)
    if capability is None:
        cap = _capability_5ghz(privacy) if band == "5GHz" else _capability_2ghz(privacy)
    else:
        cap = _u8(capability, "capability", 0, 0xFFFF)

    body = struct.pack("<QHH", tsf & 0xFFFFFFFFFFFFFFFF, interval_tu, cap)
    body += ie_ssid(ssid)
    body += rates_ies
    if channel is not None:
        body += ie_ds(channel)
    body += ie_tim(tim_aids, dtim_count, dtim_period, aid0=tim_aid0)
    body += bytes(tail_ies)
    body += extra_ies
    return body


def beacon(ssid, bssid, channel, *, width=20, ies=None, interval_tu=100,
           tim_aids=(), dtim_period=1, dtim_count=0, tim_aid0=False,
           tsf=0, privacy=None, capability=None, rates=None, seq=0):
    """构造 Beacon 帧（802.11-2020 §9.3.3.2，管理子类型 8）。

    **固定字段**：Timestamp(8, µs) + Beacon Interval(2, TU) + Capability Info(2)。
    **强制 IE**：SSID(0) + Supported Rates(1)（2.4GHz 自动追加 Ext Rates(50)）
    + DS Parameter Set(3) + TIM(5)。
    **能力集注入**：``ies`` 原样追加其余 IE（HT/VHT/ExtCap/WMM/RSN/Country…），
    用于把真实 AP 的能力集搬进伪 AP 信标；注入中的 Rates(1/50) 会替换默认速率集，
    SSID(0)/DS(3)/TIM(5) 由本构造器接管（保证与参数一致、不产生重复 IE）。

    参数：
      * ``ssid``/``bssid``/``channel``：SSID、BSSID、当前工作信道
      * ``width``：20/40/80/160 MHz（只做参数校验；字节层面的多 MHz 操作细节
        必须经 ``ies`` 注入真实 HT Operation(61)/VHT Operation(192)）
      * ``interval_tu``：Beacon Interval，默认 100 TU ≈ 102.4 ms
      * ``tim_aids``：需置位的 AID 整数元组（中继缓冲挂起时由 relay 提供）
      * ``dtim_period``/``dtim_count``：DTIM 周期/计数（A3 常醒方案默认 1/0）
      * ``tim_aid0``：AID0（组播/广播缓冲）TIM 指示位，只在 DTIM 帧生效（扩展参数）
      * ``tsf``：Timestamp，默认 0；需要递增时由调用方每次传入（构造器无状态）
      * ``privacy``：None = 按注入 RSNE 自动推导；True/False = 强制
      * ``capability``：完整覆盖 Capability Info（调试/克隆用）
      * ``rates``：覆盖默认速率 IE 字节（调试/克隆用）
    """
    body = _beacon_body(ssid, channel, width=width, ies=ies,
                        interval_tu=interval_tu, tim_aids=tim_aids,
                        dtim_period=dtim_period, dtim_count=dtim_count,
                        tim_aid0=tim_aid0,
                        tsf=tsf, privacy=privacy, capability=capability, rates=rates)
    return _mgmt(SUBTYPE_BEACON, BROADCAST, parse_mac(bssid, "bssid"),
                 parse_mac(bssid, "bssid"), body, seq=seq)


def csa_beacon(bssid, ssid, new_channel, *, switch_mode=1, switch_count=1, ies=None,
               channel=None, width=20, interval_tu=100, tim_aids=(),
               dtim_period=1, dtim_count=0, tsf=0, privacy=None, capability=None,
               rates=None, seq=0):
    """构造带 CSA 元素的 Beacon（802.11-2020 §9.3.3.2 + CSA 元素 §9.4.2.18）。

    用于把客户端引导到指定信道：``new_channel`` 写入 CSA 元素，``switch_mode``
    写 Channel Switch Mode（1 = 立即停发旧信道至切换；0 = 允许继续使用旧信道），
    ``switch_count`` 写 Channel Switch Count（切换前剩余 TBTT 数）。

    **注意**：CSA 元素只通告"新信道"；信标本身的 DS 元素必须仍指**当前信道**。
    冻结签名没有当前信道参数，因此：

      * ``channel`` 显式给出 → DS 元素 = 当前信道（推荐；L0 从调谐上下文传入）
      * ``channel=None`` → 不生成 DS 元素；速率集按 ``new_channel`` 的频段推断
    """
    _u8(switch_mode, "switch_mode", 0, 1)
    _u8(switch_count, "switch_count", 0, 255)
    band = None
    if channel is None:
        band = _band_of_channel(new_channel)    # 只做合法性校验并给速率集一个频段提示
    body = _beacon_body(ssid, channel, width=width, ies=ies,
                        interval_tu=interval_tu, tim_aids=tim_aids,
                        dtim_period=dtim_period, dtim_count=dtim_count, tim_aid0=False,
                        tsf=tsf, privacy=privacy, capability=capability, rates=rates,
                        band=band,
                        tail_ies=ie_csa(switch_mode, new_channel, switch_count))
    return _mgmt(SUBTYPE_BEACON, BROADCAST, parse_mac(bssid, "bssid"),
                 parse_mac(bssid, "bssid"), body, seq=seq)


# ---------------------------------------------------------------------------
# 5. 定向管理帧（deauth / disassoc）
# ---------------------------------------------------------------------------


def _reason_body(reason):
    return struct.pack("<H", _u8(reason, "reason", 0, 0xFFFF))


def deauth(bssid, ra, reason=REASON_CLASS3_FRAME, *, src_mac=None):
    """构造 Deauthentication 帧（802.11-2020 §9.3.3 管理帧格式，子类型 12）。

    地址（802.11-2020 §9.2 MAC 帧格式 地址字段）::

        a1 = ra        a2 = src_mac 或 bssid        a3 = bssid

    * ``src_mac=None``：真实源语义 —— AP→STA 方向（a2 = bssid）。P2 场景下
      AP 踢客户端用的就是这一帧。
    * ``src_mac`` 给定：以指定源 MAC 发送（active monitor 伪造源场景）。
      要把 STA→AP 方向显式构出来，可传 ``ra=bssid, src_mac=sta_mac``。
    * 组播/广播 ``ra``：Duration = 0；单播：Duration = NAV_UNICAST。

    原因码默认 7 = "收到非关联设备的 class 3 帧"（GUIDE-A3 §七 A3-2 观测口径之一）。
    """
    ra_b = parse_mac(ra, "ra")
    bssid_b = parse_mac(bssid, "bssid")
    sa = bssid_b if src_mac is None else parse_mac(src_mac, "src_mac")
    return _mgmt(SUBTYPE_DEAUTH, ra_b, sa, bssid_b, _reason_body(reason))


def disassoc(bssid, ra, reason=REASON_DISASSOC_LEAVING, *, src_mac=None):
    """构造 Disassociation 帧（802.11-2020 §9.3.3 管理帧格式，子类型 10）。

    地址与 ``deauth`` 完全一致；原因码默认 8 = "离开 BSS 去关联"。
    """
    ra_b = parse_mac(ra, "ra")
    bssid_b = parse_mac(bssid, "bssid")
    sa = bssid_b if src_mac is None else parse_mac(src_mac, "src_mac")
    return _mgmt(SUBTYPE_DISASSOC, ra_b, sa, bssid_b, _reason_body(reason))


def deauth_pair(bssid, ra, reason=REASON_CLASS3_FRAME):
    """双向成对 Deauth：``(AP→STA, STA→AP)``（L0-接口规格 §3 "真实源语义"）。

    两个帧的方向与地址（802.11-2020 §9.3.1.1）：:

        AP→STA:  a1 = ra,     a2 = bssid, a3 = bssid
        STA→AP:  a1 = bssid,  a2 = ra,    a3 = bssid

    ``ra`` 必须是单播 MAC（双向成对对广播地址没有意义）→ 否则 ValueError。
    """
    ra_b = parse_mac(ra, "ra")
    if _is_group(ra_b):
        raise ValueError(f"deauth_pair 要求单播 ra，得到 {mac_str(ra_b)}（组播/广播无双向语义）")
    bssid_b = parse_mac(bssid, "bssid")
    ap_to_sta = _mgmt(SUBTYPE_DEAUTH, ra_b, bssid_b, bssid_b, _reason_body(reason))
    sta_to_ap = _mgmt(SUBTYPE_DEAUTH, bssid_b, ra_b, bssid_b, _reason_body(reason))
    return ap_to_sta, sta_to_ap


# ---------------------------------------------------------------------------
# 6. AP 侧应答（auth_resp / assoc_resp / reassoc_resp）
# ---------------------------------------------------------------------------


def auth_resp(bssid, ra, seq=2, status=0, *, challenge=None, algo=AUTH_ALGO_OPEN):
    """构造 Authentication 应答（802.11-2020 §9.3.3 管理帧格式，子类型 11）。

    帧体：Auth Algorithm Number(2) + Auth Transaction Sequence(2) + Status Code(2)。

    * ``seq`` 是**认证事务序号**（不是 802.11 序列号）：开放系统认证应答 = 2，
      对应请求帧的 1
    * ``challenge``：共享密钥认证（``algo=1``）时的 Challenge Text IE 载荷；
      开放系统认证传 None
    """
    body = struct.pack("<HHH", _u8(algo, "algo", 0, 0xFFFF),
                       _u8(seq, "seq", 0, 0xFFFF), _u8(status, "status", 0, 0xFFFF))
    if challenge is not None:
        body += _ie(EID_CHALLENGE, bytes(challenge))
    return _mgmt(SUBTYPE_AUTH, parse_mac(ra, "ra"), parse_mac(bssid, "bssid"),
                 parse_mac(bssid, "bssid"), body)


def _assoc_resp_impl(subtype, bssid, ra, aid, status, ies, *, band, capability):
    """assoc_resp / reassoc_resp 公共实现（仅管理子类型不同）。"""
    _u8(aid, "aid", 1, 2007)
    _u8(status, "status", 0, 0xFFFF)
    if band not in ("2.4GHz", "5GHz"):
        raise ValueError(f'band 必须是 "2.4GHz" 或 "5GHz"，得到 {band!r}')
    bssid_b = parse_mac(bssid, "bssid")
    ra_b = parse_mac(ra, "ra")
    if ies is None:
        ies_bytes = _default_rates_ie(band)
        privacy = False
    else:
        ies_bytes = bytes(ies)
        iter_ies(ies_bytes)                 # 只做结构校验：注入的完整 IE 集必须自洽
        privacy = has_ie(ies_bytes, EID_RSN)
    if capability is None:
        cap = _capability_5ghz(privacy) if band == "5GHz" else _capability_2ghz(privacy)
    else:
        cap = _u8(capability, "capability", 0, 0xFFFF)
    # Association ID 字段 bits 14-15 = 1（802.11-2020 §9.4.1.8，已按规范核对）
    body = struct.pack("<HHH", cap, status, 0xC000 | (aid & 0x3FFF)) + ies_bytes
    return _mgmt(subtype, ra_b, bssid_b, bssid_b, body)


def assoc_resp(bssid, ra, aid=1, status=0, *, ies=None, band="5GHz", capability=None):
    """构造 Association Response（802.11-2020 §9.3.3 管理帧格式，子类型 1）。

    固定字段：Capability Info(2) + Status Code(2) + AID(2，bit14-15 置 1)。
    ``ies=None`` 时生成最小合法集（Supported Rates，按 ``band`` 选 2.4/5GHz）；
    ``ies`` 给定时按**完整 IE 集**原样使用（用于 1:1 回放真实 AP 的应答能力集）。
    RSNE 存在时 Capability 的 Privacy 位自动置 1（可用 ``capability`` 覆盖）。
    """
    return _assoc_resp_impl(SUBTYPE_ASSOC_RESP, bssid, ra, aid, status, ies,
                            band=band, capability=capability)


def reassoc_resp(bssid, ra, aid=1, status=0, *, ies=None, band="5GHz", capability=None):
    """构造 Reassociation Response（802.11-2020 §9.3.3 管理帧格式，子类型 3）。

    与 :func:`assoc_resp` 完全同构，唯一差异是管理子类型 = 3：靶机漫游时发
    **ReassocReq**（子类型 2），必须回 **ReassocResp**（子类型 3），回错子类型
    会被靶机直接拒绝。
    """
    return _assoc_resp_impl(SUBTYPE_REASSOC_RESP, bssid, ra, aid, status, ies,
                            band=band, capability=capability)


# ---------------------------------------------------------------------------
# 7. STA 侧请求（A3 前提：以 STA 身份关联真实 AP）
# ---------------------------------------------------------------------------


def auth_req(bssid, ssid=None, *, src_mac=None, algo=AUTH_ALGO_OPEN, seq=1, status=0):
    """构造 Authentication 请求（802.11-2020 §9.3.3 管理帧格式，子类型 11，STA→AP）。

    地址：a1 = bssid，a2 = src_mac，a3 = bssid。帧体 = 算法号(2) + 事务序号(2)
    + 状态码(2)；开放系统认证用 ``algo=0, seq=1``。

    ``ssid`` 只为与 :func:`assoc_req` 的调用形式对称而保留 —— **开放系统认证帧
    不含 SSID 元素**（SAE/共享密钥的载荷也不在此参数里）；构造器不使用它。
    ``src_mac`` 是 STA 侧身份，必须给出（L0 的 sta_auth 用自己的 MAC 填充）。
    """
    if src_mac is None:
        raise ValueError("auth_req 是 STA 侧帧，必须给 src_mac（STA 自身 MAC）")
    body = struct.pack("<HHH", _u8(algo, "algo", 0, 0xFFFF),
                       _u8(seq, "seq", 0, 0xFFFF), _u8(status, "status", 0, 0xFFFF))
    bssid_b = parse_mac(bssid, "bssid")
    return _mgmt(SUBTYPE_AUTH, bssid_b, parse_mac(src_mac, "src_mac"), bssid_b, body)


def _sta_assoc_impl(subtype, bssid, ssid, src_mac, ies, band, capability,
                    listen_interval):
    if src_mac is None:
        raise ValueError("assoc_req 是 STA 侧帧，必须给 src_mac（STA 自身 MAC）")
    if band not in ("2.4GHz", "5GHz"):
        raise ValueError(f'band 必须是 "2.4GHz" 或 "5GHz"，得到 {band!r}')
    _u8(listen_interval, "listen_interval", 0, 0xFFFF)
    if ies is None:
        ies_bytes = ie_ssid(ssid) + _default_rates_ie(band)
        privacy = False
    else:
        # IE 整体注入：原样使用，调用方负责自带 SSID/SupportedRates（A3 P3 前提）
        ies_bytes = bytes(ies)
        iter_ies(ies_bytes)
        privacy = has_ie(ies_bytes, EID_RSN)
    if capability is None:
        cap = _capability_5ghz(privacy) if band == "5GHz" else _capability_2ghz(privacy)
    else:
        cap = _u8(capability, "capability", 0, 0xFFFF)
    body = struct.pack("<HH", cap, listen_interval) + ies_bytes
    bssid_b = parse_mac(bssid, "bssid")
    return _mgmt(subtype, bssid_b, parse_mac(src_mac, "src_mac"), bssid_b, body)


def assoc_req(bssid, ssid, *, src_mac=None, ies=None, band="5GHz", capability=None,
              listen_interval=10):
    """构造 Association Request（802.11-2020 §9.3.3 管理帧格式，子类型 0，STA→AP）。

    地址：a1 = bssid，a2 = src_mac，a3 = bssid。
    固定字段：Capability Info(2) + Listen Interval(2)。

    **IE 注入（A3 P3 关键路径）**：``ies`` 给定时视为**完整 Tagged Parameters**，
    原样写入帧（不再生成 SSID/Rates）—— 把靶机抓到的 AssocReq IE 逐字节复制进
    来即可 1:1 复刻其 HT/VHT/ExtCap/WMM 能力集（GUIDE-A3 §2.3）。
    ``ies=None`` 时生成最小合法集（SSID + Supported Rates，按 ``band`` 选频段）。
    """
    return _sta_assoc_impl(SUBTYPE_ASSOC_REQ, bssid, ssid, src_mac, ies, band,
                           capability, listen_interval)


# ---------------------------------------------------------------------------
# 8. Block Ack 动作帧（Action Category 3，802.11-2020 §9.6）
# ---------------------------------------------------------------------------


def _ba_frame(action, *, ra, bssid, src_mac=None, dialog_token=1, params=0,
              timeout=0, status=None, start_seq=None, reason=None):
    """Block Ack Action 帧（Category 3，802.11-2020 §9.6 Action 字段）。

    帧头地址方向：
      * ``src_mac=None`` → AP→STA（a1 = ra, a2 = bssid, a3 = bssid）
      * ``src_mac`` 给定 → STA→AP（a1 = bssid, a2 = src_mac, a3 = bssid）

    三个动作的帧体结构（802.11-2020 §9.6 Block Ack Action 帧体）::

        ADDBA Request : Category(3) Action(0) Dialog(1) ParamSet(2) Timeout(2) StartSeq(2)
        ADDBA Response: Category(3) Action(1) Dialog(1) Status(2) ParamSet(2) Timeout(2)
        DELBA         : Category(3) Action(2) ParamSet(2) ReasonCode(2)
    """
    body = bytes((ACTION_CATEGORY_BLOCK_ACK, action))
    if action == ACTION_BLOCK_ACK_ADDBA_REQ:
        body += bytes((_u8(dialog_token, "dialog_token", 0, 255),))
        body += struct.pack("<HHH", _u8(params, "params", 0, 0xFFFF),
                            _u8(timeout, "timeout", 0, 0xFFFF), _u8(start_seq, "start_seq", 0, 0xFFFF))
    elif action == ACTION_BLOCK_ACK_ADDBA_RESP:
        body += bytes((_u8(dialog_token, "dialog_token", 0, 255),))
        body += struct.pack("<HHH", _u8(status, "status", 0, 0xFFFF),
                            _u8(params, "params", 0, 0xFFFF), _u8(timeout, "timeout", 0, 0xFFFF))
    elif action == ACTION_BLOCK_ACK_DELBA:
        body += struct.pack("<HH", _u8(params, "params", 0, 0xFFFF),
                            _u8(reason, "reason", 0, 0xFFFF))
    else:
        raise ValueError(f"未知 Block Ack Action 码 {action}")
    if src_mac is None:
        return _mgmt(SUBTYPE_ACTION, ra, bssid, bssid, body)
    return _mgmt(SUBTYPE_ACTION, bssid, src_mac, bssid, body)


def _ba_params(tid, win_size, *, policy=1, amsdu=0):
    """Block Ack Parameter Set（ADDBA Request/Response 用，802.11-2020 §9.6）。

    bits0 = A-MSDU Supported，bit1 = Block Ack Policy（1 = immediate），
    bits2-5 = TID，bits6-15 = Buffer Size（单位 = MPDU 个数，典型 64）。
    """
    _u8(tid, "tid", 0, 15)
    _u8(win_size, "win_size", 1, 1023)
    _u8(policy, "policy", 0, 1)
    _u8(amsdu, "amsdu", 0, 1)
    return (win_size & 0x3FF) << 6 | (tid & 0xF) << 2 | (policy & 1) << 1 | (amsdu & 1)


def addba_req(bssid, ra, tid=0, win_size=64, *, ssn=0, src_mac=None,
              dialog_token=1, timeout=0, policy=1, amsdu=0):
    """构造 ADDBA Request（802.11-2020 §9.6，Action Category 3 / Action 0）。

    Block Ack Parameter Set 与 Block Ack Starting Sequence Control::

        ParamSet     : A-MSDU(1) BA-Policy(1) TID(4) BufferSize(10)   ← 2 字节 LE
        StartSeqCtrl : Fragment(4)=0 + Starting Sequence(12)          ← 2 字节 LE

    ``ssn`` 是 12-bit 起始序列号（写进 StartSeqCtrl 的 bit4-15）。
    方向：``src_mac=None`` → AP→STA（a1=ra, a2=bssid）；``src_mac`` 给定 →
    STA→AP（a1=bssid, a2=src_mac，用于我们以 STA 身份向真实 AP 发起聚合）。
    """
    params = _ba_params(tid, win_size, policy=policy, amsdu=amsdu)
    return _ba_frame(ACTION_BLOCK_ACK_ADDBA_REQ, ra=parse_mac(ra, "ra"),
                     bssid=parse_mac(bssid, "bssid"), src_mac=src_mac,
                     dialog_token=dialog_token, params=params, timeout=timeout,
                     start_seq=(_u8(ssn, "ssn", 0, 0xFFF) & 0xFFF) << 4)


def addba_resp(bssid, ra, tid=0, status=0, *, win_size=64, ssn=0, src_mac=None,
               dialog_token=1, timeout=0, policy=1, amsdu=0):
    """构造 ADDBA Response（802.11-2020 §9.6，Action Category 3 / Action 1）。

    ``status`` 用整数：0 = SUCCESS，37 = REFUSED（802.11-2020 状态码定义；
    relay 的 ``addba_policy="refuse"`` 默认路径回 37）。

    **``ssn`` 参数只为与 :func:`addba_req` 调用形式对称而保留**：ADDBA Response
    帧没有 Block Ack Starting Sequence Control 字段，该值不写入帧。
    方向同 :func:`addba_req`（``src_mac`` 给定 → STA→AP，真实 AP 主动发起聚合时
    我们以 STA 身份应答）。
    """
    del ssn                                   # 规范无此字段：接受但忽略（见 docstring）
    params = _ba_params(tid, win_size, policy=policy, amsdu=amsdu)
    return _ba_frame(ACTION_BLOCK_ACK_ADDBA_RESP, ra=parse_mac(ra, "ra"),
                     bssid=parse_mac(bssid, "bssid"), src_mac=src_mac,
                     dialog_token=dialog_token, status=status,
                     params=params, timeout=timeout)


def delba(bssid, ra, tid=0, *, reason=0, src_mac=None, initiator=1):
    """构造 DELBA（802.11-2020 §9.6，Action Category 3 / Action 2）。

    DELBA Parameter Set（2 字节 LE）：bits0-10 保留，bit11 = Initiator
    （1 = 聚合发起方发出，0 = 接收方发出），bits12-15 = TID。
    方向同 :func:`addba_req`；``reason=0`` = "无特别原因"。
    """
    _u8(initiator, "initiator", 0, 1)
    params = ((_u8(tid, "tid", 0, 15) & 0xF) << 12) | ((initiator & 1) << 11)
    return _ba_frame(ACTION_BLOCK_ACK_DELBA, ra=parse_mac(ra, "ra"),
                     bssid=parse_mac(bssid, "bssid"), src_mac=src_mac,
                     params=params, reason=reason)


# ---------------------------------------------------------------------------
# 9. 数据面（QoS Data / QoS Null）
# ---------------------------------------------------------------------------


def _qos_control(tid=0, *, a_msdu=0, eosp=0, ack_policy=0):
    """QoS Control（2 字节 LE，802.11-2020 §9.2 MAC 帧格式 QoS Control 字段）。

    bits0-3 = TID，bit4 = EOSP，bits5-6 = Ack Policy（0 正常 / 1 No-Ack /
    2 No-Explicit-Ack / 3 BlockAck），bit7 = A-MSDU Present。
    （PM 位在 FC 的 bit12，不在 QoS Control 里。）
    """
    _u8(tid, "tid", 0, 15)
    _u8(eosp, "eosp", 0, 1)
    _u8(ack_policy, "ack_policy", 0, 3)
    _u8(a_msdu, "a_msdu", 0, 1)
    return struct.pack("<H", (tid & 0xF) | (eosp << 4) | ((ack_policy & 0x3) << 5)
                       | ((a_msdu & 1) << 7))


def qos_data(ra, ta, da, payload, *, tid=0, seq=0, pm=0, to_ds=True, from_ds=False,
             a_msdu=0, eosp=0, ack_policy=0, retry=0, more_data=0, more_frag=0,
             duration=None):
    """构造 QoS Data 帧（802.11-2020 §9.2 MAC 帧格式，数据子类型 8）。

    地址语义（802.11-2020 §9.2 地址字段规则）：``addr1 = ra``、``addr2 = ta``、``addr3 = da``；
    方向由 ``to_ds``/``from_ds`` 决定：

      * ToDS=1（STA→AP 上行）: ra=BSSID, ta=STA, da=目标（网关/对端）
      * FromDS=1（AP→STA 下行）: ra=STA, ta=BSSID, da=源地址

    ``pm`` 写 FC 的 Power Management 位（802.11-2020 Figure 9-4 bit12；A3 §6 睡/醒语义），
    ``a_msdu`` 写 QoS Control 的 A-MSDU Present 位。``to_ds`` 与 ``from_ds``
    不能同时为 True（4 地址 WDS 帧不在本模块范围）。
    """
    _u8(pm, "pm", 0, 1)
    qos = _qos_control(tid, a_msdu=a_msdu, eosp=eosp, ack_policy=ack_policy)
    return _data(SUBTYPE_QOS_DATA, ra, ta, da, qos + bytes(payload),
                 to_ds=to_ds, from_ds=from_ds, pm=pm, more_frag=more_frag,
                 retry=retry, more_data=more_data, duration=duration,
                 seq=_u8(seq, "seq", 0, 0xFFF))


def qos_null(ra, ta, da, *, tid=0, seq=0, pm=0, to_ds=True, from_ds=False,
             ack_policy=0, more_data=0, retry=0, duration=None):
    """构造 QoS Null 帧（802.11-2020 §9.2 MAC 帧格式，数据子类型 12，无载荷）。

    QoS Null 是心跳/省电状态上报的载体（GUIDE-A3 §6.4：靶机 QoS Null 可达
    147 帧/分钟，中继必须能识别并转发）。``pm=1`` 表示 STA 进入省电。

    默认方向 ToDS=1（STA→AP）；需要下行 QoS Null 时显式传 ``from_ds=True``
    （这两个方向关键字是冻结签名的向后兼容扩展）。
    """
    _u8(pm, "pm", 0, 1)
    qos = _qos_control(tid, ack_policy=ack_policy)
    return _data(SUBTYPE_QOS_NULL, ra, ta, da, qos,
                 to_ds=to_ds, from_ds=from_ds, pm=pm, more_data=more_data,
                 retry=retry, duration=duration,
                 seq=_u8(seq, "seq", 0, 0xFFF))


# ---------------------------------------------------------------------------
# 10. EAPOL M1（WPA2 四步握手第一帧，P3 保留能力）
# ---------------------------------------------------------------------------

_ANONCE_LEN = 32
_EAPOL_KEY_DESC_TYPE_RSN = 2
#: M1 Key Information：Key Descriptor Version 2（HMAC-SHA1/AES-CCMP）+ Key Type
#: pairwise(bit3) + Key ACK(bit7)（802.11-2020 §12.7 EAPOL-Key 帧；hostapd wpa_common.h 位定义）
_M1_KEY_INFO = 0x008A
_M1_KEY_LEN_CCMP = 16


def eapol_m1(bssid, ra, *, anonce=None, replay=1, key_info=_M1_KEY_INFO,
             key_len=_M1_KEY_LEN_CCMP, key_data=b""):
    """构造承载 EAPOL-Key Message 1 的 802.11 Data 帧（802.11-2020 §12.7 密钥管理 / 802.1X §11.9）。

    帧结构（AP→STA 单播，FromDS=1）::

        Data 头(24) + LLC/SNAP(aa aa 03 00 00 00 88 8e) + EAPOL-Key
        EAPOL-Key: Ver(2) Type(3=Key) Len(2,BE) | DescType(2=RSN) KeyInfo(2,BE)
                   KeyLen(2,BE) Replay(8,BE) ANonce(32) IV(16) RSC(8) KeyID(8)
                   MIC(16, M1 全 0) KeyDataLen(2,BE) KeyData

    * ``anonce``：32 字节 ANonce；None → 每次调用用 ``os.urandom(32)`` 随机生成
    * ``replay``：Replay Counter（默认 1）
    * ``key_data``：Key Data 载荷（默认空；PMKID KDE 等场景由调用方注入）
    """
    bssid_b = parse_mac(bssid, "bssid")
    ra_b = parse_mac(ra, "ra")
    if anonce is None:
        anonce = os.urandom(_ANONCE_LEN)
    anonce = bytes(anonce)
    if len(anonce) != _ANONCE_LEN:
        raise ValueError(f"ANonce 必须 {_ANONCE_LEN} 字节，得到 {len(anonce)}")
    if not isinstance(replay, int) or isinstance(replay, bool) or not 0 <= replay <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError(f"replay 必须是 [0, 2^64-1] 的整数，得到 {replay!r}")
    _u8(key_len, "key_len", 0, 0xFFFF)
    _u8(key_info, "key_info", 0, 0xFFFF)
    key_data = bytes(key_data)

    body = bytes((_EAPOL_KEY_DESC_TYPE_RSN,))
    body += struct.pack(">HH", key_info, key_len)
    body += struct.pack(">Q", replay)
    body += anonce
    body += bytes(16)                       # EAPOL-Key IV
    body += bytes(8)                        # Key RSC
    body += bytes(8)                        # Key ID / Reserved
    body += bytes(16)                       # Key MIC：M1 不带 MIC，全 0
    body += struct.pack(">H", len(key_data)) + key_data
    eapol = bytes((2, 3)) + struct.pack(">H", len(body)) + body   # 802.1X Ver=2, Type=Key(3)

    frame = _data(0, ra_b, bssid_b, bssid_b, LLC_SNAP_EAPOL + eapol,
                  to_ds=False, from_ds=True)
    return frame


# ---------------------------------------------------------------------------
# 未覆盖清单（交付时同步回报给 Lead；详见 内部设计文档  的报告）
# ---------------------------------------------------------------------------
# 1. Probe Request/Response、Reassoc Request（STA 侧）、Beacon 之外的周期帧
#    未实现：P3 关键路径不需要（伪 AP 只发 beacon；靶机漫游只需回 ReassocResp）。
# 2. WMM Parameter 元素（信标里的 OUI subtype 1、载荷 24 字节）未实现：
#    需要时用 ie_vendor(0x00_50_f2, ...) 注入真实抓包字节。
# 3. 控制帧（RTS/CTS/ACK/BlockAck/BlockAckReq/PS-Poll）未实现：
#    GUIDE-A3 §四 明确由硬件/驱动处理，不进帧构造层。
# 4. 4 地址 WDS 帧（ToDS=FromDS=1）未实现：A3 中继用不到。
# 5. A-MSDU 封装（子帧 + 4 字节对齐）未实现：载荷透明由 relay_core 原样搬运。
# 6. 加密/PMF（CCMP 帧体、BIP、MFP 管理帧保护）未实现：当前为开放网络场景。
# 7. 6GHz（信道号与 2.4GHz 重叠的 6GHz 编号体系）未纳入 _band_of_channel。
# 8. FCS 未追加（由硬件 TX 侧计算，relay_core 同样约定不含 FCS）。
# 9. TSF 需调用方每次传值（构造器无状态）；真实 TSF 递增由 L0 信标循环维护。
# 10. Addba Response 的 `ssn` 参数不写入帧（规范无该字段）；delba 的 initiator
#     默认 1，作为接收方发 DELBA 时需显式传 initiator=0。
#
# ---------------------------------------------------------------------------
# 自检（python mmcd/frames.py 可直接运行，无硬件依赖）
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    _bssid = bytes.fromhex("02005e100002")
    _sta = bytes.fromhex("02005e100003")
    _gw = bytes.fromhex("02005e100005")
    _frames = {
        "beacon": beacon("TEST-NET", _bssid, 36, tim_aids=(1,)),
        "csa_beacon": csa_beacon(_bssid, "TEST-NET", 6, channel=36),
        "deauth": deauth(_bssid, _sta),
        "auth_resp": auth_resp(_bssid, _sta),
        "assoc_resp": assoc_resp(_bssid, _sta),
        "reassoc_resp": reassoc_resp(_bssid, _sta),
        "auth_req": auth_req(_bssid, "TEST-NET", src_mac=_sta),
        "assoc_req": assoc_req(_bssid, "TEST-NET", src_mac=_sta),
        "addba_req": addba_req(_bssid, _sta),
        "addba_resp": addba_resp(_bssid, _sta, status=STATUS_REFUSED),
        "delba": delba(_bssid, _sta),
        "eapol_m1": eapol_m1(_bssid, _sta, anonce=bytes(32)),
        "qos_data": qos_data(_bssid, _sta, _gw, b"\x00" * 8),
        "qos_null": qos_null(_bssid, _sta, _gw, pm=1),
    }
    for _name, _frame in _frames.items():
        print(f"{_name:14s} len={len(_frame):3d}  {_frame.hex()[:60]}…")
    print("frames.py OK")
