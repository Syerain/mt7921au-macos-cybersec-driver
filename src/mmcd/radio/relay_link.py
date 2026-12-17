#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""relay_link.py — A3 空中中继有状态连接层（双关联状态机 + 省电缓冲 + BA 降级）

依据
----
- ``A3 空中中继设计指导``（GUIDE-A3-261120）§四/§五/§六/§九
- ``GUIDE-A3 回复 261120`` 增补 1（PS-Poll 响应式 flush）/ 2（TIM/DTIM 置位）/
  3（BA 双会话不对称降级）/ 4（早 ACK 由硬件承担）/ 5（Seq 空间正交）
- ``L0 装配集成规格``（SPEC-INT-261123）§3.3 接口冻结 + 修订 R1/R2：
  * ``feed()`` **不直接调用 tx_fn**，返回"待发帧列表"，由 ``l0.py`` 统一发送
  * ``tx_fn(frame, route)`` 仅用于 ``on_timeout()`` 等"必须立即发"的路径；
    ``route ∈ {"ap", "sta"}`` 是**射频路由标签**（A3 双射频同信道，频段无法区分两路射频）
  * 返回列表中的帧是 ``TxFrame``（``bytes`` 子类，附加 ``.route``），
    纯 ``list[bytes]`` 消费者不受影响（见 §五 分层合规说明）

本模块**只做状态与决策，不碰 USB、不构造帧字节**：
- 帧层地址改写/链路本地分类/PM 判定：只读调用 ``relay_core``
- 需要构造的帧（auth/assoc 应答、deauth、ADDBA 应答）：只调用 ``frames.*``

=========================== 状态转移图 ===========================

1) 靶机 ↔ 伪 AP（我们 = AP 侧，``ap_state``）
-----------------------------------------------------------------
                          ┌──────────────────────────────────────────┐
                          │                                          │
   [idle] ──AuthReq(策略允许)──► [authed] ──AssocReq(策略允许)──► [assoced]
      ▲                             ▲                                │
      │                             │                                │
      │                        ReassocReq(策略允许)──────────────────┤
      │                             │                                │
      ├──Deauth/Disassoc(靶机)───────┴────────────────────────────────┘
      │        （靶机主动离开：转发给真实 AP + 释放 AID + 清缓冲）
      │
      └──被踢且 forward_ap_deauth=True（真实 AP 的 Deauth 转发给靶机后回到 idle）
         被踢且 forward_ap_deauth=False（默认）**保持 assoced** —— 靶机无感，
         STA 侧重连（GUIDE §四 特别规则：转发会让靶机掉线 → 中继崩溃）

  * AID 分配：``_alloc_aid()`` 从 1 递增；Reassoc 保持既有 AID；重认证/离开释放 AID
  * ``assoc_policy`` 钩子在 AuthReq 与 AssocReq 两处都调用（L0 只提供钩子，内容是 L1）
  * 非 ``sta_mac`` 的第三方关联一律拒绝（单目标中继的架构约束，见 §2.2 P2）：
    不进入本状态机，只计 ``third_party_rejected``

2) 我们 STA ↔ 真实 AP（我们 = STA 侧，``sta_state``）
-----------------------------------------------------------------
   [idle] ──start()/on_timeout() 首次──► [authing] ──AuthResp(status=0)──► [authed]
                                            │                                │
                           AuthResp(≠0) /   │                                │ 自动发 AssocReq
                           超时重试耗尽      ▼                                ▼
                                          [failed]                        [associng]
                                                                              │
                                                          AssocResp(status=0) ▼
                                                                          [assoced]
                                                                              │
         Deauth/Disassoc(真实 AP，被踢) ──► [idle] ──auto_reconnect──► [authing]
                                           （reconnect_delay_s > 0 时延迟到 on_timeout 再发）

  * 超时重试：``on_timeout(now)`` 驱动，每条请求共发送 1 + ``max_retries`` 次，
    耗尽后进入 ``failed`` 并计 ``sta_failed``（GUIDE §五 失败模式 1/2/3 的可观测点）
  * 早 ACK 由双侧 active monitor 硬件承担（回复-261120 增补 4）：
    本模块不构造任何 ACK/BlockAck 帧，也不做软件重传

3) 数据面与省电（GUIDE §3.1/§3.2/§6）
-----------------------------------------------------------------
  上行 靶机 → 伪AP（feed "uplink"）：
      relay_core.relay_uplink() 只改 A1，帧原样 → 返回（route="sta"，由 l0 经射频 B 发出）
      字段顺序：先读 PM 位（可能唤醒 → flush 缓冲）→ 过滤 → 转发

  下行 真实AP → 我们STA（feed "downlink"）：
      relay_core.relay_downlink() 只改 A2 → 若靶机 PM=1：进环形缓冲
                                        若靶机 PM=0：立即返回（route="ap"）

  PS-Poll（``on_ps_poll``）→ assoc_pm=0 + **响应式 flush**（回复增补 1）
  ``tim_aids()`` → 缓冲非空时返回 AID 元组；AID 0 表示组播缓存（供 beacon TIM 置位，
  本模块只产信号，不构造 beacon/TIM IE —— 回复增补 2）
  缓冲溢出：丢最旧 + ``dl_overflow``（GUIDE §6.3）

=========================== 分层合规 ===========================
- 不 import ``tx_frame``（禁止反向依赖）；不直接操作 USB
- 命名只用 ``bssid / ra / ta / da / sta_mac / route / policy``（无业务语义命名）
- ``relay_filter`` / ``assoc_policy`` 只提供注入点，内容由 L1 提供
- ``feed()`` 返回 ``list[TxFrame]``（SPEC 修订 R5）：``TxFrame`` 是 ``bytes`` 子类（附加
  ``.route``），既是冻结接口要求的 ``list[bytes]``，又解决"同一次 feed 可能混合两路射频"
  的路由问题。``route`` 在**产出点显式赋值**（规则 1）；``route_of()`` 仅作调试兜底
  （规则 3），不用于实际发送路径；产出后不再切片（规则 4，切片会丢属性）

======================== 与 A3-1/2/3 实测结论的耦合点 ========================
- **A3-1（重放窗口是否重置）**：本模块原样透传 Seq（不重写）。若实测 5b（未重置），
  需在 ``_on_uplink_data`` / ``_on_downlink_data`` 的转发点前插入按 TID 的 Seq 重写
  （参数开关预留为 L1 决策；本模块不内置重写）。
- **A3-2（重复关联踢除）**：默认 ``forward_ap_deauth=False``（抑制 + ``kicked`` 计数 +
  STA 侧重连）；若实测"被踢 → A3 不成立"，L1 应 ``stop()`` 并换 AP / 缩短窗口。
  Deauth reason code 记录在 ``stats()["last_kick_reason"]``（6/7=WIDS，4=不活跃，3=离开）。
- **A3-3（单卡并发）**：本模块不假设射频数量，route 映射由 l0/L1 决定；不通过则用第二张卡。
"""

from __future__ import annotations

import inspect
import struct
import time
from collections import deque

from ..protocol import frames, relay_core

__all__ = [
    "RelayLink", "TxFrame", "route_of",
    "DIR_UPLINK", "DIR_DOWNLINK", "ROUTE_AP", "ROUTE_STA",
    "AP_IDLE", "AP_AUTHED", "AP_ASSOCED",
    "STA_IDLE", "STA_AUTHING", "STA_AUTHED", "STA_ASSOCING", "STA_ASSOCED", "STA_FAILED",
    "STATUS_SUCCESS", "STATUS_UNSPEC_FAILURE", "STATUS_ASSOC_DENIED", "STATUS_BA_REFUSED",
]

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

# 方向：uplink = 靶机→伪AP（我们收到的帧）；downlink = 真实AP→我们STA（我们收到的帧）
DIR_UPLINK = "uplink"
DIR_DOWNLINK = "downlink"

# tx_fn 第二参数 / TxFrame.route 的取值（SPEC-INT-261123 修订 R2）
ROUTE_AP = "ap"      # 射频 A（伪 AP，对靶机）
ROUTE_STA = "sta"    # 射频 B（STA，对真实 AP）

# 靶机 ↔ 伪 AP 状态（我们 = AP 侧）
AP_IDLE = "idle"
AP_AUTHED = "authed"
AP_ASSOCED = "assoced"

# 我们 STA ↔ 真实 AP 状态（我们 = STA 侧）
STA_IDLE = "idle"
STA_AUTHING = "authing"
STA_AUTHED = "authed"
STA_ASSOCING = "associng"
STA_ASSOCED = "assoced"
STA_FAILED = "failed"

# 802.11 状态码（IEEE 802.11-2016 Table 9-50 摘录）
STATUS_SUCCESS = 0
STATUS_UNSPEC_FAILURE = 1
STATUS_ASSOC_DENIED = 17
STATUS_BA_REFUSED = 37

# 认证算法
AUTH_ALG_OPEN = 0

# Deauth reason（802.11-2016 Table 9-49 摘录）
DEAUTH_REASON_CLASS3 = 7     # Class 3 frame received from nonassociated station
DEFAULT_DEAUTH_REASON = 3    # Deauthenticated because sending STA is leaving BSS

# BA Action 字段（Category 3）
BA_CATEGORY = 3
BA_ACTION_ADDBA_REQ = 0
BA_ACTION_DELBA = 2

# 解析用帧偏移（802.11 管理帧定长头 24 字节）
_HDR_LEN = 24


# ---------------------------------------------------------------------------
# 返回帧：bytes 子类 + 路由标签
# ---------------------------------------------------------------------------


class TxFrame(bytes):
    """待发帧：``bytes`` 子类 + ``.route`` 路由标签（"ap" / "sta"）。

    冻结接口是 ``list[bytes]``，``TxFrame`` 满足该契约（isinstance/内容比较均按 bytes），
    同时给 l0 提供"这一帧该走哪路射频"的唯一可靠信息：
    同一次 ``feed()`` 可能混合（例：靶机唤醒时先 flush 的下行缓存帧走 "ap"，
    随后转发的唤醒帧本身走 "sta"）。
    """

    def __new__(cls, data, route):
        if route not in (ROUTE_AP, ROUTE_STA):
            raise ValueError(f"route 必须是 {ROUTE_AP!r} 或 {ROUTE_STA!r}，得到 {route!r}")
        obj = super().__new__(cls, bytes(data))
        obj.route = route
        return obj

    def __repr__(self):  # pragma: no cover - 调试用
        return f"TxFrame({len(self)}B, route={self.route!r})"


def route_of(frame, direction):
    """route 兜底推断（**仅调试用**，SPEC 修订 R5 规则 3：不得用于实际发送路径）。

    帧带 ``.route`` 就直接返回；否则按"转发数据走对向射频，本链路应答帧走本侧射频"
    的规则推断（``direction`` 是 feed 的方向）。实际发送必须用 ``TxFrame.route``
    （本模块所有产出帧都在产出点显式赋值）。
    """
    route = getattr(frame, "route", None)
    if route in (ROUTE_AP, ROUTE_STA):
        return route
    if direction not in (DIR_UPLINK, DIR_DOWNLINK):
        raise ValueError(f"direction 必须是 {DIR_UPLINK!r} 或 {DIR_DOWNLINK!r}")
    kind = relay_core.kind(frame)
    is_data = bool(kind) and kind[0] == relay_core.FTYPE_DATA
    if direction == DIR_UPLINK:
        return ROUTE_STA if is_data else ROUTE_AP
    return ROUTE_AP if is_data else ROUTE_STA


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------


def _mac_equal(a, b):
    """bytes/str MAC 比较（None 安全）。"""
    if a is None or b is None:
        return False
    return _mac_bytes(a) == _mac_bytes(b)


def _mac_bytes(value):
    """MAC 归一化为 6 字节（接受 bytes / bytearray / "aa:bb:.." / "aabb.."，大小写不敏感）。"""
    if isinstance(value, (bytes, bytearray)):
        if len(value) != 6:
            raise ValueError(f"MAC 必须是 6 字节，得到 {len(value)}")
        return bytes(value)
    if isinstance(value, str):
        text = value.replace(":", "").replace("-", "").replace(".", "")
        if len(text) != 12:
            raise ValueError(f"非法 MAC 字符串: {value!r}")
        return bytes.fromhex(text)
    raise TypeError(f"不支持的 MAC 类型: {type(value)!r}")


def _normalize_filter(relay_filter):
    """relay_filter 归一化：None | MAC 列表（字节集合）| callable。"""
    if relay_filter is None or callable(relay_filter):
        return relay_filter
    if isinstance(relay_filter, (list, tuple, set, frozenset)):
        return frozenset(_mac_bytes(item) for item in relay_filter)
    raise TypeError("relay_filter 必须是 None / MAC 列表 / callable(frame)->bool")


def _accepts(func, param):
    """frames.py 能力探测：该函数签名是否接受 ``param`` 关键字。

    只用于"规格尚未覆盖的可选参数"（如 ADDBA Response 的 dialog_token/src_mac），
    不做任何帧构造替身 —— 帧字节永远只由 frames.* 产出（SPEC-INT-261123 修订 R1）。
    """
    try:
        return param in inspect.signature(func).parameters
    except (TypeError, ValueError):  # 内建/不可反射：按不支持处理
        return False


def _ie_ssid(raw_ies):
    """从 IE 字节流里取 SSID（Element ID 0）；无则返回 None。"""
    i = 0
    n = len(raw_ies)
    while i + 2 <= n:
        eid = raw_ies[i]
        ln = raw_ies[i + 1]
        i += 2
        if i + ln > n:
            break
        if eid == 0:
            return raw_ies[i:i + ln].decode("utf-8", "replace")
        i += ln
    return None


def _reason_of(frame):
    """Deauth/Disassoc 的 Reason Code（帧体偏移 24，2 字节 LE）。"""
    if len(frame) >= _HDR_LEN + 2:
        return struct.unpack_from("<H", frame, _HDR_LEN)[0]
    return 0


def _status_of(frame, offset):
    """管理帧体在给定偏移处的 2 字节 LE status code。"""
    if len(frame) >= offset + 2:
        return struct.unpack_from("<H", frame, offset)[0]
    return STATUS_UNSPEC_FAILURE


def _addba_params_of(frame):
    """ADDBA Request 的 (tid, win_size, amsdu, dialog)（帧体偏移见 802.11 §9.6.7）。"""
    if len(frame) < _HDR_LEN + 5:
        return None
    params = struct.unpack_from("<H", frame, _HDR_LEN + 3)[0]
    return {
        "dialog_token": frame[_HDR_LEN + 2],
        "params_raw": params,
        "tid": (params >> 2) & 0xF,
        "win_size": (params >> 6) & 0x3FF,
        "amsdu": bool(params & 0x0001),
    }


# ---------------------------------------------------------------------------
# 中继状态机
# ---------------------------------------------------------------------------


class RelayLink:
    """A3 空中中继的有状态连接层（双关联状态机 + 省电缓冲 + BA 降级 + 统计）。

    参数（冻结签名 = SPEC-INT-261123 §3.3）
    ------------------------------------
    tx_fn(frame, route) -> (sent, acked, err)
        发送能力注入。**只用于 on_timeout() 等"必须立即发"的路径**（见 §3.3 决策）；
        feed()/on_ps_poll() 走返回列表，不调用它。``route`` ∈ {"ap", "sta"}。
        ``err`` 非 None 时计 ``tx_errors`` 并记 ``last_err``。
    ap_bssid / sta_bssid / sta_mac
        伪 AP BSSID（≠ 真实 BSSID，禁止同 BSSID 克隆，GUIDE §2.1）、真实 AP BSSID、
        靶机 MAC（STA 侧身份，GUIDE §2.2 P2）。
    relay_filter
        None=全部转发 | MAC 列表 | callable(frame)->bool。内容属 L1，本层只执行。
    ack_policy
        "early"（默认）| "delayed"：早 ACK 由硬件承担（回复增补 4），本层不构造 ACK；
        "delayed" 为规格预留，行为上不做软件 ACK（保留参数以免 L1 传参失败）。
    addba_policy
        "refuse"（默认，增补 3 降级路径）| "accept"（留接口：只登记会话，不实现重排序）。
    max_retries
        STA 侧 auth/assoc 请求的重传次数上限（共 1+max_retries 次发送）。
    downlink_buffer_max
        下行环形缓冲帧数上限（GUIDE §6.3 建议 256）；溢出丢最旧 + ``dl_overflow``。
    forward_ap_deauth
        真实 AP 的 deauth/disassoc 是否转发给靶机；默认 False（抑制 + ``kicked`` 计数）。
    assoc_policy
        None=接受靶机 | MAC 列表 | callable(req)->bool；在 AuthReq 与 AssocReq 两处调用。
    now_fn
        伪时钟 ``() -> float``（秒）。默认 ``time.monotonic``；测试注入确定性时钟。

    扩展参数（规格未覆盖、L1/测试用；默认值即规格行为）
    ------------------------------------------------
    ssid / assoc_ies
        STA 侧 AssocReq 的 SSID 与 IE 字节（由 L1 注入靶机能力集，GUIDE §2.3 P3）。
    auth_timeout_s / assoc_timeout_s
        STA 侧超时重试间隔（默认 1.0 s）。
    deny_action
        "silent"（默认，不应答）| "status"（回 status≠0 的应答，L0 规格 §4 行为开关）。
    auto_reconnect
        被踢/靶机离开后是否自动重启 STA 关联（默认 True）。
    reconnect_delay_s
        重启延迟（0 = 立即发；>0 延迟到 on_timeout 再发）。
    max_duration_s
        运行时长熔断（None=不限；超时 stop() + ``duration_tripped``，L0 规格 §6）。
    enforce_assoc
        未关联时上行数据按 class 3 违规处理（默认 True：丢弃 + 回 deauth reason 7）。
    strict_src_mac
        上行数据源 MAC 必须 == sta_mac（默认 True，单目标中继的防串流校验）。
    assoc_idle_timeout_s
        靶机无帧超时（None=关；超时只计 ``assoc_idle_events``，失败模式 §9-#5 可观测）。
    """

    def __init__(self, *, tx_fn, ap_bssid, sta_bssid, sta_mac,
                 relay_filter=None, ack_policy="early",
                 addba_policy="refuse", max_retries=15,
                 downlink_buffer_max=256, forward_ap_deauth=False,
                 assoc_policy=None, now_fn=None,
                 # ---- 扩展（规格未覆盖，默认值 = 规格行为）----
                 ssid=None, assoc_ies=None,
                 auth_timeout_s=1.0, assoc_timeout_s=1.0,
                 deny_action="silent", auto_reconnect=True,
                 reconnect_delay_s=0.0, max_duration_s=None,
                 enforce_assoc=True, strict_src_mac=True,
                 assoc_idle_timeout_s=None):
        # ---- 参数校验（尽早失败，避免半途 TypeError）----
        if ack_policy not in ("early", "delayed"):
            raise ValueError("ack_policy 必须是 'early' 或 'delayed'")
        if addba_policy not in ("refuse", "accept"):
            raise ValueError("addba_policy 必须是 'refuse' 或 'accept'")
        if deny_action not in ("silent", "status"):
            raise ValueError("deny_action 必须是 'silent' 或 'status'")
        max_retries = int(max_retries)
        if max_retries < 0:
            raise ValueError("max_retries 必须 >= 0")
        downlink_buffer_max = int(downlink_buffer_max)
        if downlink_buffer_max < 1:
            raise ValueError("downlink_buffer_max 必须 >= 1")
        if not callable(tx_fn) and tx_fn is not None:
            raise TypeError("tx_fn 必须是 callable(frame, route) 或 None（None=干跑）")

        # ---- 静态配置 ----
        self.tx_fn = tx_fn
        self.ap_bssid = _mac_bytes(ap_bssid)
        self.sta_bssid = _mac_bytes(sta_bssid)
        self.sta_mac = _mac_bytes(sta_mac)
        if self.ap_bssid == self.sta_bssid:
            raise ValueError("ap_bssid 不能等于 sta_bssid（GUIDE §2.1 P1：禁止克隆 BSSID）")
        self.relay_filter = _normalize_filter(relay_filter)
        self.ack_policy = ack_policy
        self.addba_policy = addba_policy
        self.max_retries = max_retries
        self.downlink_buffer_max = downlink_buffer_max
        self.forward_ap_deauth = bool(forward_ap_deauth)
        self.assoc_policy = assoc_policy
        self.now_fn = now_fn if callable(now_fn) else time.monotonic
        # 扩展
        self.ssid = ssid
        self.assoc_ies = assoc_ies
        self.auth_timeout_s = float(auth_timeout_s)
        self.assoc_timeout_s = float(assoc_timeout_s)
        self.deny_action = deny_action
        self.auto_reconnect = bool(auto_reconnect)
        self.reconnect_delay_s = float(reconnect_delay_s)
        self.max_duration_s = None if max_duration_s is None else float(max_duration_s)
        self.enforce_assoc = bool(enforce_assoc)
        self.strict_src_mac = bool(strict_src_mac)
        self.assoc_idle_timeout_s = (None if assoc_idle_timeout_s is None
                                      else float(assoc_idle_timeout_s))

        # ---- 靶机 ↔ 伪 AP 状态 ----
        self.ap_state = AP_IDLE
        self.assoc_mac = None
        self.aid = None
        self._next_aid = 1

        # ---- 我们 STA ↔ 真实 AP 状态 ----
        self.sta_state = STA_IDLE
        self.sta_aid = None
        self._auth_attempts = 0
        self._auth_deadline = None
        self._assoc_attempts = 0
        self._assoc_deadline = None
        self._next_sta_action_at = None

        # ---- 省电 / 下行缓冲 ----
        self.assoc_pm = 0
        self._buf = deque()          # [(fwd_frame_bytes, is_group)]
        self._last_flush_reason = None

        # ---- BA 会话（accept 升级接口用；refuse 模式恒空）----
        self._ba_sessions = {}       # (side, peer_mac_str, tid) -> dict

        # ---- 运行控制 ----
        self._running = False
        self._stopped = False
        self._started_at = None
        self._immediate = False      # True 时 _send() 走 tx_fn（on_timeout 路径）

        # ---- 观测 ----
        self._last_rssi = None
        self._last_kick_reason = None
        self._last_err = None
        self._last_uplink_ts = None
        self._assoc_idle_latched = False

        # ---- 统计（全部初始化为 0，保证 stats() 字段完整）----
        self._stats = {
            # 上行（靶机→伪AP→真实AP）
            "ul_forwarded": 0,
            "ul_drop": 0,
            "ul_retries": 0,
            "ul_fcs_drop": 0,
            "ul_wrong_dir": 0,
            "ul_foreign": 0,
            "ul_class3": 0,
            "ul_filtered": 0,
            # 下行（真实AP→我们STA→靶机）
            "dl_forwarded": 0,
            "dl_drop": 0,
            "dl_buffered": 0,
            "dl_overflow": 0,
            "dl_flushed": 0,
            "dl_fcs_drop": 0,
            "dl_wrong_dir": 0,
            "dl_foreign": 0,
            "dl_filtered": 0,
            "dl_buffer_dropped_teardown": 0,
            # 省电
            "ps_polls": 0,
            "ps_poll_ignored": 0,
            "assoc_idle_events": 0,
            # 踢除
            "kicked": 0,
            "ap_deauth_suppressed": 0,
            "ap_deauth_forwarded": 0,
            # 靶机侧关联（我们 = AP）
            "auth_req": 0,
            "auth_ok": 0,
            "auth_denied": 0,
            "auth_dup": 0,
            "assoc_req": 0,
            "assoc_ok": 0,
            "assoc_denied": 0,
            "assoc_dup": 0,
            "assoc_out_of_order": 0,
            "reassoc_req": 0,
            "reassoc_ok": 0,
            "third_party_rejected": 0,
            # STA 侧关联（我们 = STA）
            "sta_auth_sent": 0,
            "sta_auth_retries": 0,
            "sta_auth_ok": 0,
            "sta_auth_fail": 0,
            "sta_assoc_sent": 0,
            "sta_assoc_retries": 0,
            "sta_assoc_ok": 0,
            "sta_assoc_fail": 0,
            "sta_failed": 0,
            "sta_reconnect": 0,
            # L1 未注入 ssid（R9）→ 用空 SSID 关联的降级标志（spec：stats()["sta_assoc_degraded"]）
            "sta_assoc_degraded": False,
            # BA 降级
            "ba_refused": 0,
            "ba_accepted": 0,
            "ba_silent_refused": 0,
            "ba_link_local": 0,
            "ba_delba": 0,
            # 靶机主动离开
            "assoc_deauth": 0,
            "assoc_disassoc": 0,
            "deauth_forwarded": 0,
            "disassoc_forwarded": 0,
            "class3_deauth_sent": 0,
            # 其它
            "mgmt_ignored": 0,
            "ctrl_ignored": 0,
            "probe_ignored": 0,
            "malformed": 0,
            "tx_errors": 0,
            "duration_tripped": 0,
            "stopped_events": 0,
        }

    # ------------------------------------------------------------------
    # 内部小工具
    # ------------------------------------------------------------------

    def _bump(self, name, n=1):
        self._stats[name] = self._stats.get(name, 0) + int(n)

    def _send(self, frame, route, out):
        """发送出口。

        - 默认（feed/on_ps_poll/start 路径）：追加到返回列表（SPEC §3.3 决策）
        - ``on_timeout()`` 期间（``_immediate=True``）：调用注入的 ``tx_fn`` 立即发，
          不再进返回列表（"必须立即发"路径，修订 R2）
        - ``tx_fn is None``（干跑）：一律进返回列表
        """
        if self._immediate and self.tx_fn is not None:
            result = self.tx_fn(bytes(frame), route)
            self._note_tx_result(result)
            return
        out.append(TxFrame(frame, route))

    def _note_tx_result(self, result):
        """解析 tx_fn 返回 ``(sent, acked, err)``（也容忍其它形状）。"""
        if isinstance(result, tuple) and len(result) >= 3:
            err = result[2]
            if err:
                self._bump("tx_errors")
                self._last_err = str(err)

    def _check_duration(self, now):
        if (self._running and self.max_duration_s is not None
                and self._started_at is not None
                and now - self._started_at >= self.max_duration_s):
            self._bump("duration_tripped")
            self.stop()

    # ------------------------------------------------------------------
    # 对外：输入
    # ------------------------------------------------------------------

    def feed(self, frame, direction, *, rssi=None, fcs_err=False):
        """喂入一个收到的帧，返回需要发出的帧（``list[TxFrame]``，每帧带 ``.route``）。

        - ``direction="uplink"``：靶机→伪AP 方向收到的帧（射频 A 收）
        - ``direction="downlink"``：真实AP→我们STA 方向收到的帧（射频 B 收）
        - ``fcs_err=True``：硬闸门 —— 不转发，只计 ``ul_fcs_drop`` / ``dl_fcs_drop``
          （防转发时 FCS 重算把坏帧"洗白"进真实链路，分析报告 261120 §2.2-#4）

        链路本地帧（auth/assoc/reassoc/deauth/disassoc/ADDBA/DELBA/BlockAck/PS-Poll/probe）
        由本模块按类别路由；数据帧经 relay_core 改地址后返回（或按 PM 进缓冲）。
        """
        if direction not in (DIR_UPLINK, DIR_DOWNLINK):
            raise ValueError(f"direction 必须是 {DIR_UPLINK!r} 或 {DIR_DOWNLINK!r}")

        if rssi is not None:
            self._last_rssi = rssi
        out = []
        if self._stopped:
            return out
        if frame is None or len(frame) < 2:
            self._bump("malformed")
            return out
        if self._running:
            self._check_duration(self.now_fn())
            if self._stopped:
                return out

        if direction == DIR_UPLINK:
            self._last_uplink_ts = self.now_fn()
            self._assoc_idle_latched = False

        category = relay_core.classify_link_local(frame)

        # ---- FCS 错帧硬闸门 ----
        if fcs_err:
            if category is None:
                # 数据帧仍过一次 relay_core 的 fcs_err 硬闸门（语义双保险，承诺返回 None）
                if direction == DIR_UPLINK:
                    gated = relay_core.relay_uplink(frame, self.sta_bssid, fcs_err=True)
                else:
                    gated = relay_core.relay_downlink(frame, self.ap_bssid, fcs_err=True)
                if gated is not None:   # 不可达：relay_core 承诺 fcs_err=True → None
                    self._bump("malformed")
            self._bump("ul_fcs_drop" if direction == DIR_UPLINK else "dl_fcs_drop")
            return out

        # ---- 链路本地帧（§四，永不跨链路转发）----
        if category is not None:
            return self._dispatch_link_local(frame, direction, category)

        # ---- 数据/其它帧 ----
        return self._dispatch_forward(frame, direction)

    def on_ps_poll(self, frame):
        """PS-Poll 事件（回复增补 1）：置清醒 + **响应式 flush** 下行缓冲，返回待发帧。

        也接受经 feed(uplink, cat="ps_poll") 进来的同一帧（feed 内部转调本方法）。
        """
        out = []
        if self._stopped:
            return out
        if frame is None or len(frame) < 2:
            self._bump("malformed")
            return out
        # PS-Poll 只有 2 个地址（RA/TA），16 字节；有地址信息时做归属校验
        if len(frame) >= 16:
            if not _mac_equal(frame[4:10], self.ap_bssid) or not _mac_equal(frame[10:16], self.sta_mac):
                self._bump("ps_poll_ignored")
                return out
        if self.ap_state != AP_ASSOCED:
            self._bump("ps_poll_ignored")
            return out
        self._bump("ps_polls")
        self.assoc_pm = 0
        out.extend(self._flush_buffer("ps_poll"))
        return out

    def on_timeout(self, now=None):
        """定时事件：驱动 STA 侧关联（首次调用自动启动）、超时重试、延迟重连、熔断。

        此路径上的帧通过 ``tx_fn(frame, route)`` **立即发出**（SPEC §3.3 决策；
        ``tx_fn is None`` 时改为返回待发帧列表，便于干跑/测试）。
        """
        if now is None:
            now = self.now_fn()
        else:
            now = float(now)
        self._immediate = True
        try:
            out = []
            if self._stopped:
                return out
            if self._running:
                self._check_duration(now)
                if self._stopped:
                    return out

            # 首次 on_timeout：自动启动 STA 侧关联（l0 的定时循环驱动）
            if not self._running:
                self._running = True
                self._started_at = now
                self._sta_send_auth(now, out)
                return out

            # 延迟重连到点
            if self._next_sta_action_at is not None and now >= self._next_sta_action_at:
                self._next_sta_action_at = None
                if self.sta_state in (STA_IDLE, STA_FAILED):
                    self._sta_send_auth(now, out)

            # STA 侧超时重试
            if self.sta_state == STA_AUTHING and self._auth_deadline is not None \
                    and now >= self._auth_deadline:
                if self._auth_attempts <= self.max_retries:
                    self._auth_attempts += 1
                    self._auth_deadline = now + self.auth_timeout_s
                    self._bump("sta_auth_retries")
                    self._bump("sta_auth_sent")
                    self._send(frames.auth_req(self.sta_bssid, self.ssid,
                                               src_mac=self.sta_mac), ROUTE_STA, out)
                else:
                    self.sta_state = STA_FAILED
                    self._bump("sta_auth_fail")
                    self._bump("sta_failed")
            elif self.sta_state == STA_ASSOCING and self._assoc_deadline is not None \
                    and now >= self._assoc_deadline:
                if self._assoc_attempts <= self.max_retries:
                    self._assoc_attempts += 1
                    self._assoc_deadline = now + self.assoc_timeout_s
                    self._bump("sta_assoc_retries")
                    self._bump("sta_assoc_sent")
                    self._send(self._assoc_req_frame(), ROUTE_STA, out)
                else:
                    self.sta_state = STA_FAILED
                    self._bump("sta_assoc_fail")
                    self._bump("sta_failed")

            # 靶机无帧超时（失败模式 §9-#5 可观测）
            if (self.assoc_idle_timeout_s is not None and self.ap_state == AP_ASSOCED
                    and self._last_uplink_ts is not None
                    and not self._assoc_idle_latched
                    and now - self._last_uplink_ts >= self.assoc_idle_timeout_s):
                self._assoc_idle_latched = True
                self._bump("assoc_idle_events")
            return out
        finally:
            self._immediate = False

    def start(self, now=None):
        """启动 STA 侧关联（扩展口；l0 也可直接靠 ``on_timeout()`` 首次调用自动启动）。

        返回待发帧（同 feed 语义，不调用 tx_fn）。
        """
        out = []
        if self._stopped or self._running:
            return out
        now = self.now_fn() if now is None else float(now)
        self._running = True
        self._started_at = now
        self._sta_send_auth(now, out)
        return out

    def stop(self):
        """停止中继：状态复位、清空下行缓冲、此后 feed/on_timeout 不再产出帧。"""
        if self._stopped:
            return
        self._stopped = True
        self._running = False
        self.ap_state = AP_IDLE
        self.sta_state = STA_IDLE
        self.assoc_mac = None
        self.aid = None
        self.assoc_pm = 0
        n = len(self._buf)
        if n:
            self._buf.clear()
            self._bump("dl_buffer_dropped_teardown", n)
        self._bump("stopped_events")

    # ------------------------------------------------------------------
    # 对外：状态查询
    # ------------------------------------------------------------------

    def tim_aids(self):
        """供 beacon 层置位的 AID 元组（本模块只产信号，不构造 beacon/TIM IE）。

        - 缓冲为空 → ``()``
        - 单播缓存 → ``(靶机 AID,)``；组播/广播缓存 → 额外含 **0**（TIM bit 0 = group）
        """
        if not self._buf:
            return ()
        aids = set()
        has_group = any(is_group for _frame, is_group in self._buf)
        has_unicast = any(not is_group for _frame, is_group in self._buf)
        if has_group:
            aids.add(0)
        if has_unicast and self.aid is not None:
            aids.add(int(self.aid))
        return tuple(sorted(aids))

    def stats(self):
        """完整统计（L0-接口规格-v2 §8 / GUIDE §九：所有失败模式都应可计数）。"""
        data = dict(self._stats)
        now = self.now_fn()
        uptime = None if self._started_at is None else max(0.0, now - self._started_at)
        data.update({
            "ap_state": self.ap_state,
            "sta_state": self.sta_state,
            "assoc_mac": None if self.assoc_mac is None else relay_core.mac_str(self.assoc_mac),
            "aid": self.aid,
            "sta_aid": self.sta_aid,
            "assoc_pm": self.assoc_pm,
            "buffered": len(self._buf),
            "tim_aids": list(self.tim_aids()),
            "ba_sessions": {
                "count": len(self._ba_sessions),
                "sessions": [dict(v) for _k, v in sorted(self._ba_sessions.items())],
            },
            "ack_policy": self.ack_policy,
            "addba_policy": self.addba_policy,
            "forward_ap_deauth": self.forward_ap_deauth,
            "running": self._running,
            "stopped": self._stopped,
            "uptime_s": None if uptime is None else round(uptime, 6),
            "last_rssi": self._last_rssi,
            "last_kick_reason": self._last_kick_reason,
            "last_err": self._last_err,
            "last_flush_reason": self._last_flush_reason,
        })
        return data

    # L0-接口规格-v2 §8 的名字为 relay_stats()；冻结装配接口叫 stats()，保留别名便于对表
    relay_stats = stats

    def __repr__(self):  # pragma: no cover - 调试用
        return (f"RelayLink(ap={relay_core.mac_str(self.ap_bssid)}, "
                f"sta={relay_core.mac_str(self.sta_bssid)}, "
                f"mac={relay_core.mac_str(self.sta_mac)}, "
                f"ap_state={self.ap_state}, sta_state={self.sta_state}, "
                f"buffered={len(self._buf)})")

    # ------------------------------------------------------------------
    # 链路本地帧分派（§四）
    # ------------------------------------------------------------------

    def _dispatch_link_local(self, frame, direction, category):
        if direction == DIR_UPLINK:
            if category == "auth":
                return self._on_station_auth(frame)
            if category in ("assoc", "reassoc"):
                return self._on_station_assoc(frame, reassoc=(category == "reassoc"))
            if category in ("deauth", "disassoc"):
                return self._on_station_teardown(frame, category)
            if category == "ps_poll":
                return self.on_ps_poll(frame)
            if category == "action_addba":
                return self._on_addba(frame, direction)
            if category == "action_delba":
                return self._on_delba(frame, direction)
            if category in ("blockack", "blockack_req"):
                self._bump("ba_link_local")
                return []
            if category == "probe":
                self._bump("probe_ignored")
                return []
            self._bump("mgmt_ignored")
            return []

        # downlink（真实 AP → 我们 STA）
        if category == "auth":
            return self._on_sta_auth_resp(frame)
        if category in ("assoc", "reassoc"):
            return self._on_sta_assoc_resp(frame)
        if category in ("deauth", "disassoc"):
            return self._on_ap_teardown(frame, category)
        if category == "ps_poll":
            self._bump("ps_poll_ignored")
            return []
        if category == "action_addba":
            return self._on_addba(frame, direction)
        if category == "action_delba":
            return self._on_delba(frame, direction)
        if category in ("blockack", "blockack_req"):
            self._bump("ba_link_local")
            return []
        if category == "probe":
            self._bump("probe_ignored")
            return []
        self._bump("mgmt_ignored")
        return []

    # ------------------------------------------------------------------
    # 靶机 ↔ 伪 AP 状态机（我们 = AP 侧）
    # ------------------------------------------------------------------

    def _on_station_auth(self, frame):
        """靶机 Auth Request：策略检查 → 回 Auth Response（开放系统认证）。"""
        out = []
        if len(frame) < _HDR_LEN + 6:
            self._bump("malformed")
            return out
        a1 = frame[4:10]     # RA = 伪 AP BSSID
        a2 = frame[10:16]    # SA = 发起方 MAC
        if not _mac_equal(a1, self.ap_bssid):
            self._bump("mgmt_ignored")
            return out
        self._bump("auth_req")

        if not _mac_equal(a2, self.sta_mac):
            # 第三方：单目标中继不服务（架构约束，见模块 docstring §2.2 P2）
            self._bump("third_party_rejected")
            if self.deny_action == "status":
                resp = frames.auth_resp(self.ap_bssid, a2, seq=2,
                                        status=STATUS_UNSPEC_FAILURE)
                out.append(TxFrame(resp, ROUTE_AP))
            return out

        alg = struct.unpack_from("<H", frame, _HDR_LEN)[0]
        allowed = (alg == AUTH_ALG_OPEN
                   and self._assoc_allowed(frame, a2, ssid=None, ies=b""))
        if not allowed:
            self._bump("auth_denied")
            if self.deny_action == "status":
                resp = frames.auth_resp(self.ap_bssid, a2, seq=2,
                                        status=STATUS_UNSPEC_FAILURE)
                out.append(TxFrame(resp, ROUTE_AP))
            return out

        if self.ap_state == AP_ASSOCED:
            # 重认证：既有关联被重置，等靶机重新 Assoc
            self._release_aid()
        elif self.ap_state == AP_AUTHED:
            self._bump("auth_dup")
        self.ap_state = AP_AUTHED
        self.assoc_mac = self.sta_mac
        self._bump("auth_ok")
        resp = frames.auth_resp(self.ap_bssid, self.sta_mac, seq=2, status=STATUS_SUCCESS)
        out.append(TxFrame(resp, ROUTE_AP))
        return out

    def _on_station_assoc(self, frame, reassoc):
        """靶机 Assoc/Reassoc Request：策略检查 → 分配 AID → 回应答。"""
        out = []
        if len(frame) < _HDR_LEN + 4:
            self._bump("malformed")
            return out
        a1 = frame[4:10]
        a2 = frame[10:16]
        if not _mac_equal(a1, self.ap_bssid):
            self._bump("mgmt_ignored")
            return out
        self._bump("reassoc_req" if reassoc else "assoc_req")

        if not _mac_equal(a2, self.sta_mac):
            self._bump("third_party_rejected")
            if self.deny_action == "status":
                out.append(TxFrame(
                    self._assoc_like_resp(reassoc, self.ap_bssid, a2,
                                          aid=1, status=STATUS_ASSOC_DENIED),
                    ROUTE_AP))
            return out

        # IE 起点：AssocReq 定长体 4 字节（cap+listen）；ReassocReq 另有 6 字节 Current AP
        ie_offset = _HDR_LEN + (10 if reassoc else 4)
        if len(frame) < _HDR_LEN + (10 if reassoc else 4):
            self._bump("malformed")
            return out
        ssid = _ie_ssid(frame[ie_offset:])
        ies = frame[ie_offset:]

        if not self._assoc_allowed(frame, a2, ssid=ssid, ies=ies):
            self._bump("assoc_denied")
            if self.deny_action == "status":
                out.append(TxFrame(
                    self._assoc_like_resp(reassoc, self.ap_bssid, a2,
                                          aid=1, status=STATUS_ASSOC_DENIED),
                    ROUTE_AP))
            return out

        if self.ap_state == AP_ASSOCED:
            if not reassoc:
                # 重复 Assoc：幂等回成功（真实 AP 常见行为）
                self._bump("assoc_dup")
                if self.aid is None:
                    self.aid = self._alloc_aid()
                out.append(TxFrame(
                    self._assoc_like_resp(False, self.ap_bssid, a2,
                                          aid=self.aid, status=STATUS_SUCCESS),
                    ROUTE_AP))
                return out
        elif self.ap_state != AP_AUTHED:
            # 未认证就 Assoc：class 2 违规 → 拒绝（不做隐式认证）
            self._bump("assoc_out_of_order")
            self._bump("assoc_denied")
            if self.deny_action == "status":
                out.append(TxFrame(
                    self._assoc_like_resp(reassoc, self.ap_bssid, a2,
                                          aid=1, status=STATUS_ASSOC_DENIED),
                    ROUTE_AP))
            return out

        if self.aid is None:
            self.aid = self._alloc_aid()
        self.ap_state = AP_ASSOCED
        self.assoc_mac = self.sta_mac
        self._bump("reassoc_ok" if reassoc else "assoc_ok")
        out.append(TxFrame(
            self._assoc_like_resp(reassoc, self.ap_bssid, a2,
                                  aid=self.aid, status=STATUS_SUCCESS),
            ROUTE_AP))
        return out

    def _on_station_teardown(self, frame, category):
        """靶机主动 Deauth/Disassoc：转发给真实 AP 释放会话 + 释放靶机侧关联。"""
        out = []
        if len(frame) < _HDR_LEN:
            self._bump("malformed")
            return out
        a1 = frame[4:10]
        a2 = frame[10:16]
        if not _mac_equal(a1, self.ap_bssid):
            self._bump("mgmt_ignored")
            return out
        if not _mac_equal(a2, self.sta_mac):
            # 非本中继绑定站的 deauth/disassoc：链路本地噪声，不进入状态机
            self._bump("mgmt_ignored")
            return out
        reason = _reason_of(frame)
        if category == "deauth":
            self._bump("assoc_deauth")
            fwd = frames.deauth(self.sta_bssid, self.sta_bssid, reason=reason,
                                src_mac=self.sta_mac)
            self._bump("deauth_forwarded")
        else:
            self._bump("assoc_disassoc")
            fwd = frames.disassoc(self.sta_bssid, self.sta_bssid, reason=reason,
                                  src_mac=self.sta_mac)
            self._bump("disassoc_forwarded")
        # 靶机→真实AP 方向：guide §四 默认转发（让真实 AP 同步释放会话）
        out.append(TxFrame(bytes(fwd), ROUTE_STA))
        self._teardown_assoc()
        # 真实 AP 侧的会话已被我们的 deauth/disassoc 拆掉 → STA 侧重新关联
        self._restart_sta(self.now_fn(), out, self.reconnect_delay_s)
        return out

    def _assoc_like_resp(self, reassoc, bssid, ra, *, aid, status):
        """构造 Assoc/Reassoc Response。

        SPEC 修订 R3：ReassocReq 必须回 Reassoc Response（subtype 3），
        直接调用 ``frames.reassoc_resp``（不做 getattr 兜底 —— R3 明确要求）。
        注：拒绝应答的 AID 填 1（``frames.py`` 校验 aid ∈ [1, 2007]；802.11
        失败应答的 AID 字段本身无意义，靶机忽略）。
        """
        if reassoc:
            return frames.reassoc_resp(bssid, ra, aid=aid, status=status)
        return frames.assoc_resp(bssid, ra, aid=aid, status=status)

    def _teardown_assoc(self):
        """释放靶机侧关联与缓冲（靶机离开/被转发 deauth 后）。"""
        self.ap_state = AP_IDLE
        self.aid = None
        self.assoc_mac = None
        self.assoc_pm = 0
        n = len(self._buf)
        if n:
            self._buf.clear()
            self._bump("dl_buffer_dropped_teardown", n)
        # AP 侧（uplink）BA 会话随关联一起失效（链路本地，不会转发给真实 AP）
        for key in [key for key in self._ba_sessions if key[0] == "uplink"]:
            self._ba_sessions.pop(key, None)

    def _alloc_aid(self):
        aid = self._next_aid
        self._next_aid = 1 if self._next_aid >= 2007 else self._next_aid + 1
        return aid

    def _release_aid(self):
        self.aid = None

    # ------------------------------------------------------------------
    # 我们 STA ↔ 真实 AP 状态机（我们 = STA 侧）
    # ------------------------------------------------------------------

    def _assoc_req_frame(self):
        """构造 STA 侧 AssocReq。

        R9：``ssid`` 由 L1 经 ``relay_start(..., ssid=...)`` 注入；未注入（None）时
        用空 SSID 关联并置 ``stats()["sta_assoc_degraded"] = True``（降级可观测）。
        """
        if self.ssid is None:
            self._stats["sta_assoc_degraded"] = True
            ssid = ""
        else:
            ssid = self.ssid
        return frames.assoc_req(self.sta_bssid, ssid,
                                src_mac=self.sta_mac, ies=self.assoc_ies)

    def _sta_send_auth(self, now, out):
        """发 Auth Request 并进入 authing（路由 "sta"）。"""
        self.sta_state = STA_AUTHING
        self._auth_attempts = 1
        self._auth_deadline = now + self.auth_timeout_s
        self._bump("sta_auth_sent")
        self._send(frames.auth_req(self.sta_bssid, self.ssid,
                                   src_mac=self.sta_mac), ROUTE_STA, out)

    def _sta_send_assoc(self, now, out):
        """发 Assoc Request 并进入 associng（路由 "sta"）。"""
        self.sta_state = STA_ASSOCING
        self._assoc_attempts = 1
        self._assoc_deadline = now + self.assoc_timeout_s
        self._bump("sta_assoc_sent")
        self._send(self._assoc_req_frame(), ROUTE_STA, out)

    def _restart_sta(self, now, out, delay):
        """被踢/靶机离开后重启 STA 关联（delay>0 时延迟到 on_timeout 再发）。

        若 STA 侧尚未启动（``_running=False``，l0 还未调 on_timeout），只复位状态；
        启动/重连由 l0 的 on_timeout 循环承担，避免在 feed() 路径上产生意外发送。
        """
        self.sta_state = STA_IDLE
        self._auth_attempts = 0
        self._assoc_attempts = 0
        self._auth_deadline = None
        self._assoc_deadline = None
        if not self.auto_reconnect or not self._running:
            return
        self._bump("sta_reconnect")
        if delay and delay > 0:
            self._next_sta_action_at = now + float(delay)
        else:
            self._next_sta_action_at = None
            self._sta_send_auth(now, out)

    def _on_sta_auth_resp(self, frame):
        """真实 AP 的 Auth Response（我们处于 authing 时）：成功 → 自动发 AssocReq。"""
        out = []
        if len(frame) < _HDR_LEN + 6:
            self._bump("malformed")
            return out
        a1 = frame[4:10]     # RA = 我们（sta_mac）
        a2 = frame[10:16]    # TA = 真实 AP BSSID
        if not (_mac_equal(a1, self.sta_mac) and _mac_equal(a2, self.sta_bssid)):
            self._bump("mgmt_ignored")
            return out
        if self.sta_state != STA_AUTHING:
            self._bump("mgmt_ignored")
            return out
        status = _status_of(frame, _HDR_LEN + 4)   # alg(2)+seq(2)+status(2)
        if status != STATUS_SUCCESS:
            self._bump("sta_auth_fail")
            self._bump("sta_failed")
            self.sta_state = STA_FAILED
            return out
        self._bump("sta_auth_ok")
        self.sta_state = STA_AUTHED
        self._sta_send_assoc(self.now_fn(), out)
        return out

    def _on_sta_assoc_resp(self, frame):
        """真实 AP 的 Assoc/Reassoc Response：成功 → assoced（中继数据面就绪）。"""
        out = []
        if len(frame) < _HDR_LEN + 6:
            self._bump("malformed")
            return out
        a1 = frame[4:10]
        a2 = frame[10:16]
        if not (_mac_equal(a1, self.sta_mac) and _mac_equal(a2, self.sta_bssid)):
            self._bump("mgmt_ignored")
            return out
        if self.sta_state != STA_ASSOCING:
            self._bump("mgmt_ignored")
            return out
        status = _status_of(frame, _HDR_LEN + 2)   # cap(2)+status(2)+aid(2)
        if status != STATUS_SUCCESS:
            self._bump("sta_assoc_fail")
            self._bump("sta_failed")
            self.sta_state = STA_FAILED
            return out
        aid = 0
        if len(frame) >= _HDR_LEN + 6:
            aid = struct.unpack_from("<H", frame, _HDR_LEN + 4)[0] & 0x3FFF
        self.sta_aid = aid
        self.sta_state = STA_ASSOCED
        self._bump("sta_assoc_ok")
        return out

    def _on_ap_teardown(self, frame, category):
        """真实 AP 的 Deauth/Disassoc（**被踢**）：默认抑制 + kicked 计数 + STA 侧重连。"""
        out = []
        if len(frame) < _HDR_LEN:
            self._bump("malformed")
            return out
        a1 = frame[4:10]
        a2 = frame[10:16]
        if not (_mac_equal(a1, self.sta_mac) and _mac_equal(a2, self.sta_bssid)):
            self._bump("mgmt_ignored")
            return out
        reason = _reason_of(frame)
        self._last_kick_reason = reason
        self._bump("kicked")

        if self.forward_ap_deauth:
            # 诚实语义：真实 AP 踢我们 → 靶机也应感知（GUIDE §四 "或转发"）
            if category == "deauth":
                fwd = frames.deauth(self.ap_bssid, self.sta_mac, reason=reason)
            else:
                fwd = frames.disassoc(self.ap_bssid, self.sta_mac, reason=reason)
            out.append(TxFrame(bytes(fwd), ROUTE_AP))
            self._bump("ap_deauth_forwarded")
            self._teardown_assoc()
        else:
            # 默认：抑制（转发会让靶机掉线 → 中继崩溃，GUIDE §四 特别规则）
            self._bump("ap_deauth_suppressed")
        self._restart_sta(self.now_fn(), out, self.reconnect_delay_s)
        return out

    # ------------------------------------------------------------------
    # BA 双会话不对称降级（回复增补 3）
    # ------------------------------------------------------------------

    def _on_addba(self, frame, direction):
        """ADDBA Request（Category 3, Action 0）：按 addba_policy 回 Refused / Accepted。"""
        out = []
        if len(frame) < _HDR_LEN + 5:
            self._bump("malformed")
            return out
        if frame[_HDR_LEN] != BA_CATEGORY or frame[_HDR_LEN + 1] != BA_ACTION_ADDBA_REQ:
            self._bump("mgmt_ignored")
            return out
        parsed = _addba_params_of(frame)
        if parsed is None:
            self._bump("malformed")
            return out
        tid = parsed["tid"]
        dialog = parsed["dialog_token"]

        if direction == DIR_UPLINK:
            peer = frame[10:16]          # SA = 靶机
            if not _mac_equal(peer, self.sta_mac):
                self._bump("third_party_rejected")
                return out
            side, route, bssid, ra, src_mac = (
                "uplink", ROUTE_AP, self.ap_bssid, peer, None)
        else:
            peer = frame[10:16]          # TA = 真实 AP
            if not _mac_equal(peer, self.sta_bssid):
                self._bump("mgmt_ignored")
                return out
            side, route, bssid, ra, src_mac = (
                "downlink", ROUTE_STA, self.sta_bssid, self.sta_bssid, self.sta_mac)

        if self.addba_policy == "refuse":
            self._bump("ba_refused")
            # ADDBA Response 的 Buffer Size 必须落在 [1,1023]（frames.py 校验），
            # 拒绝时回一个"我方本地值"（64），不回 0
            status = STATUS_BA_REFUSED
            win_size = min(parsed["win_size"] or 64, 64)
        else:
            # accept：只登记会话（升级接口）。重排序/BlockAck 维护未实现，不得用于生产。
            status = STATUS_SUCCESS
            win_size = min(parsed["win_size"] or 64, 64)

        resp = self._addba_resp_frame(bssid, ra, tid=tid, status=status,
                                      win_size=win_size, dialog=dialog,
                                      src_mac=src_mac)
        if resp is None:
            # 降级路径（R4 允许保留）：frames.addba_resp 不支持 src_mac 时，
            # STA→AP 方向无法正确寻址 → 不回帧（AP 超时回落 legacy，协议合法）。
            self._bump("ba_silent_refused")
            return out
        if self.addba_policy == "accept":
            self._bump("ba_accepted")
            key = (side, relay_core.mac_str(peer), tid)
            self._ba_sessions[key] = {
                "tid": tid,
                "peer": relay_core.mac_str(peer),
                "side": side,
                "win_size": win_size,
                "amsdu": parsed["amsdu"],
                "dialog_token": dialog,
            }
        out.append(TxFrame(resp, route))
        return out

    def _addba_resp_frame(self, bssid, ra, *, tid, status, win_size, dialog, src_mac):
        """构造 ADDBA Response（帧字节只由 ``frames.addba_resp`` 产出）。

        - R4：``src_mac`` 支持后，``None`` = AP→STA 语义（A2=bssid），
          给定 = STA→AP 方向（A2=src_mac）。不支持则返回 None 走降级路径。
        - R6：ADDBA **Response** 无 Block Ack Starting Sequence Control 字段
          （802.11-2020 §9.6.2.3），因此不传 ``ssn`` 也不读其值。
        - ``dialog_token``：802.11 要求回显请求的 Dialog Token；冻结签名未列出该参数，
          但 frames.py 实现提供了（探测到就回显，否则省略）。
        """
        kwargs = {"tid": tid, "status": status, "win_size": win_size}
        fn = frames.addba_resp
        if src_mac is not None:
            if not _accepts(fn, "src_mac"):
                return None
            kwargs["src_mac"] = src_mac
        if dialog is not None and _accepts(fn, "dialog_token"):
            kwargs["dialog_token"] = dialog
        return fn(bssid, ra, **kwargs)

    def _on_delba(self, frame, direction):
        """DELBA（Category 3, Action 2）：删除对应 BA 会话（链路本地，永不转发）。"""
        if len(frame) < _HDR_LEN + 6:
            self._bump("malformed")
            return []
        if frame[_HDR_LEN] != BA_CATEGORY or frame[_HDR_LEN + 1] != BA_ACTION_DELBA:
            self._bump("mgmt_ignored")
            return []
        params = struct.unpack_from("<H", frame, _HDR_LEN + 2)[0]
        tid = (params >> 12) & 0xF
        side = "uplink" if direction == DIR_UPLINK else "downlink"
        peer = relay_core.mac_str(frame[10:16])
        key = (side, peer, tid)
        self._ba_sessions.pop(key, None)
        self._bump("ba_delba")
        return []

    # ------------------------------------------------------------------
    # 数据面（§三 帧变换 + §六 省电缓冲）
    # ------------------------------------------------------------------

    def _dispatch_forward(self, frame, direction):
        kind = relay_core.kind(frame)
        if not kind:
            self._bump("malformed")
            return []
        if kind[0] == relay_core.FTYPE_MGMT:
            # Beacon/ProbeResp 等由我方自行生成，不转发（§四）；转发它们会造成状态混乱
            self._bump("mgmt_ignored")
            return []
        if kind[0] == relay_core.FTYPE_CTRL:
            # RTS/CTS/ACK 等由硬件处理，不进中继引擎（§四）
            self._bump("ctrl_ignored")
            return []
        if kind[0] != relay_core.FTYPE_DATA:
            self._bump("malformed")
            return []
        if direction == DIR_UPLINK:
            return self._on_uplink_data(frame)
        return self._on_downlink_data(frame)

    def _on_uplink_data(self, frame):
        """上行数据：改 A1 → 转发（route "sta"）；先读 PM 位，可能触发唤醒 flush。"""
        out = []
        if len(frame) < _HDR_LEN:
            self._bump("malformed")
            return out
        kind = relay_core.kind(frame)
        a1 = frame[4:10]
        a2 = frame[10:16]
        if not kind[2] or kind[3] or not _mac_equal(a1, self.ap_bssid):
            self._bump("ul_wrong_dir")
            self._bump("ul_drop")
            return out
        if self.strict_src_mac and not _mac_equal(a2, self.sta_mac):
            self._bump("ul_foreign")
            self._bump("ul_drop")
            return out

        if self.ap_state != AP_ASSOCED:
            self._bump("ul_class3")
            self._bump("ul_drop")
            if self.enforce_assoc:
                deauth = frames.deauth(self.ap_bssid, a2, reason=DEAUTH_REASON_CLASS3)
                out.append(TxFrame(bytes(deauth), ROUTE_AP))
                self._bump("class3_deauth_sent")
            return out

        # 省电：PM 位（QoS Data / QoS Null 都可能带，§6.4）→ 维护下行缓冲状态
        pm = relay_core.pm_state(frame)
        if pm is not None:
            self.assoc_pm = pm
        if relay_core.should_flush(self.assoc_pm, len(self._buf)):
            # 靶机醒来（PM=0）→ 立即 flush 缓存（GUIDE §6.1）
            out.extend(self._flush_buffer("pm_awake"))

        if not self._filter(frame):
            self._bump("ul_filtered")
            return out
        fwd = relay_core.relay_uplink(frame, self.sta_bssid)
        if fwd is None:
            self._bump("ul_drop")
            return out
        out.append(TxFrame(bytes(fwd), ROUTE_STA))
        self._bump("ul_forwarded")
        return out

    def _on_downlink_data(self, frame):
        """下行数据：改 A2；靶机睡 → 环形缓冲（TIM 信号），醒 → 转发（route "ap"）。"""
        out = []
        if len(frame) < _HDR_LEN:
            self._bump("malformed")
            return out
        kind = relay_core.kind(frame)
        a1 = frame[4:10]
        a2 = frame[10:16]
        if kind[2] or not kind[3]:
            self._bump("dl_wrong_dir")
            self._bump("dl_drop")
            return out
        if not _mac_equal(a2, self.sta_bssid):
            self._bump("dl_foreign")
            self._bump("dl_drop")
            return out
        is_group = bool(a1[0] & 0x01)
        if not is_group and not _mac_equal(a1, self.sta_mac):
            self._bump("dl_foreign")
            self._bump("dl_drop")
            return out
        if not self._filter(frame):
            self._bump("dl_filtered")
            return out
        if self.ap_state != AP_ASSOCED:
            # 靶机未关联：无人可投递（不缓存未关联站点的帧）
            self._bump("dl_drop")
            return out

        fwd = relay_core.relay_downlink(frame, self.ap_bssid)
        if fwd is None:
            self._bump("dl_drop")
            return out
        if self.assoc_pm == 1:
            while len(self._buf) >= self.downlink_buffer_max:
                self._buf.popleft()
                self._bump("dl_overflow")
            self._buf.append((bytes(fwd), is_group))
            self._bump("dl_buffered")
            return out
        if self._buf:
            # 防御性：理论上醒着时缓冲应为空；若不为空先投递旧帧保持顺序
            out.extend(self._flush_buffer("queued"))
        out.append(TxFrame(bytes(fwd), ROUTE_AP))
        self._bump("dl_forwarded")
        return out

    def _flush_buffer(self, reason):
        """下行缓冲 → 待发帧（route "ap"）；清空缓冲并更新统计。"""
        out = []
        while self._buf:
            raw, _is_group = self._buf.popleft()
            out.append(TxFrame(raw, ROUTE_AP))
            self._bump("dl_flushed")
            self._bump("dl_forwarded")
        if out:
            self._last_flush_reason = reason
        return out

    # ------------------------------------------------------------------
    # 过滤 / 策略钩子（只提供注入点，内容属 L1）
    # ------------------------------------------------------------------

    def _filter(self, frame):
        """relay_filter 执行：None=全转；MAC 集合=命中 A1/A2/A3 任一即转发；callable 直调。"""
        flt = self.relay_filter
        if flt is None:
            return True
        if callable(flt):
            return bool(flt(frame))
        if len(frame) < _HDR_LEN:
            return False
        return any(bytes(frame[off:off + 6]) in flt for off in (4, 10, 16))

    def _assoc_allowed(self, frame, ra, ssid, ies):
        """assoc_policy 钩子：None=接受；MAC 集合=来源须在集合内；callable(req)->bool。"""
        policy = self.assoc_policy
        if policy is None:
            return True
        if callable(policy):
            req = {
                "ra": relay_core.mac_str(ra),
                "sa": relay_core.mac_str(ra),
                "ssid": ssid,
                "ies": bytes(ies),
                "frame": bytes(frame),
            }
            return bool(policy(req))
        if isinstance(policy, (list, tuple, set, frozenset)):
            allowed = frozenset(_mac_bytes(item) for item in policy)
            return _mac_bytes(ra) in allowed
        # 非法策略类型：按拒绝处理（保守方向；不抛异常以免中断接收循环）
        return False


# ---------------------------------------------------------------------------
# 模块自检占位：本模块依赖 frames.py（SPEC-INT-261123 R1），
# 独立运行需 frames.py 就绪；单测见 test_relay_link.py（用同签名替身）。
# ---------------------------------------------------------------------------
