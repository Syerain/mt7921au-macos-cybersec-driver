#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_relay_link.py — A3 中继有状态连接层 · 无硬件确定性测试

运行：``python mmcd/test_relay_link.py``（纯标准库 unittest，Windows/macOS 均可）

frames 处理（SPEC-INT-261123 修订 R1）
------------------------------------
``relay_link`` 通过包内导入使用 ``mmcd.protocol.frames``，不得内置 fallback。
本文件把 ``relay_link.frames`` monkeypatch 为**同签名测试替身** ``_FakeFrames``，
替身只返回可辨识标记字节（``b"\\xfa\\xde" + kind + repr(kwargs)``），不模拟帧语义；
``TestRealFramesSeam`` 再把 ``relay_link.frames`` 换回真实模块跑缝测试。

测试覆盖（任务书场景）
--------------------
正常中继 / 靶机睡→醒→flush / 缓冲溢出 / PS-Poll / 第三方关联被拒 / 真实AP踢人 /
FCS 错帧闸门 / 方向不符 / 状态机超时 / BA 降级 / TIM 信号 / 统计字段 / 熔断。
"""

import ast
import struct
import unittest

from mmcd.protocol import frames as real_frames
from mmcd.protocol import relay_core as rc
from mmcd.radio import relay_link as rl

# ---------------------------------------------------------------------------
# frames.py 同签名测试替身（只产出标记字节，不模拟帧语义）
# ---------------------------------------------------------------------------

_MARK = b"\xfa\xde"


class _FakeFrames:
    """frames.py 同签名替身（SPEC R1/R3/R4）。返回可辨识标记字节。

    标记格式：``b"\xfa\xde" + kind + b"|" + repr(sorted(kwargs.items()))``，
    测试用 ``marker(frame)`` 解回 ``(kind, kwargs)``。
    """

    @staticmethod
    def _mk(kind, **kwargs):
        payload = repr(sorted(kwargs.items())).encode("utf-8")
        return _MARK + kind.encode("ascii") + b"|" + payload

    # ---- 定向管理帧 ----
    def deauth(self, bssid, ra, reason=7, *, src_mac=None):
        return self._mk("deauth", bssid=bssid, ra=ra, reason=reason, src_mac=src_mac)

    def disassoc(self, bssid, ra, reason=8, *, src_mac=None):
        return self._mk("disassoc", bssid=bssid, ra=ra, reason=reason, src_mac=src_mac)

    def deauth_pair(self, bssid, ra, reason=7):
        return (self.deauth(bssid, ra, reason),
                self.deauth(bssid, bssid, reason, src_mac=ra))

    # ---- AP 侧应答 ----
    def auth_resp(self, bssid, ra, seq=2, status=0, *, challenge=None):
        return self._mk("auth_resp", bssid=bssid, ra=ra, seq=seq, status=status)

    def assoc_resp(self, bssid, ra, aid=1, status=0, *, ies=None):
        return self._mk("assoc_resp", bssid=bssid, ra=ra, aid=aid, status=status)

    def reassoc_resp(self, bssid, ra, aid=1, status=0, *, ies=None):   # R3
        return self._mk("reassoc_resp", bssid=bssid, ra=ra, aid=aid, status=status)

    # ---- STA 侧请求 ----
    def auth_req(self, bssid, ssid=None, *, src_mac=None):
        return self._mk("auth_req", bssid=bssid, ssid=ssid, src_mac=src_mac)

    def assoc_req(self, bssid, ssid, *, src_mac=None, ies=None):
        return self._mk("assoc_req", bssid=bssid, ssid=ssid, src_mac=src_mac, ies=ies)

    # ---- BA Action（R4：src_mac）----
    def addba_req(self, bssid, ra, tid=0, win_size=64, *, ssn=0, src_mac=None):
        return self._mk("addba_req", bssid=bssid, ra=ra, tid=tid,
                        win_size=win_size, src_mac=src_mac)

    def addba_resp(self, bssid, ra, tid=0, status=0, *, win_size=64, ssn=0, src_mac=None):
        return self._mk("addba_resp", bssid=bssid, ra=ra, tid=tid, status=status,
                        win_size=win_size, src_mac=src_mac)

    def delba(self, bssid, ra, tid=0, *, reason=0):
        return self._mk("delba", bssid=bssid, ra=ra, tid=tid, reason=reason)


class _FakeFramesNoSrcMac(_FakeFrames):
    """R4 之前的 frames 签名（ADDBA-Resp 无 src_mac）——验证"静默拒绝"降级路径。"""

    def addba_resp(self, bssid, ra, tid=0, status=0, *, win_size=64, ssn=0):
        return self._mk("addba_resp", bssid=bssid, ra=ra, tid=tid,
                        status=status, win_size=win_size)


class _FakeFramesWithDialog(_FakeFrames):
    """额外支持 dialog_token 回显的 frames（规格尚未覆盖，见交付回报 R8 建议）。"""

    def addba_resp(self, bssid, ra, tid=0, status=0, *,
                   win_size=64, ssn=0, src_mac=None, dialog_token=None):
        return self._mk("addba_resp", bssid=bssid, ra=ra, tid=tid, status=status,
                        win_size=win_size, src_mac=src_mac,
                        dialog_token=dialog_token)


_FRAMES = _FakeFrames()


def marker(frame):
    """解标记帧 → ``(kind, kwargs)``；非标记帧返回 None。"""
    raw = bytes(frame)
    if not raw.startswith(_MARK):
        return None
    kind, _, payload = raw[2:].partition(b"|")
    items = ast.literal_eval(payload.decode("utf-8"))
    return kind.decode("ascii"), dict(items)


def markers(frames):
    out = []
    for frame in frames:
        item = marker(frame)
        if item is not None:
            out.append(item)
    return out


def is_marker(frame):
    return bytes(frame).startswith(_MARK)


def data_frames(frames):
    return [frame for frame in frames if not is_marker(frame)]


# ---------------------------------------------------------------------------
# 真实 frames 模块（包内 mmcd.protocol.frames）缝测试
# ---------------------------------------------------------------------------

_REAL_FRAMES = real_frames


# ---------------------------------------------------------------------------
# 测试基建：MAC / 帧构造 / 伪时钟 / 被测对象工厂
# ---------------------------------------------------------------------------

def mac(text):
    return bytes(int(part, 16) for part in text.split(":"))


FAKE_BSSID = mac("02:00:5e:10:00:02")     # 伪 AP（与真实 BSSID 相邻，GUIDE §2.1 P1）
REAL_BSSID = mac("02:00:5e:10:00:01")     # 真实 AP
STA_MAC = mac("02:00:5e:10:00:03")        # 靶机 MAC（STA 侧身份，P2）
OTHER_MAC = mac("02:00:00:00:00:99")      # 第三方
GW_MAC = mac("02:00:5e:10:00:05")         # 网关（上行 A3=DA）

FC_AUTH = 0x00B0
FC_ASSOC_REQ, FC_ASSOC_RESP = 0x0000, 0x0010
FC_REASSOC_REQ, FC_REASSOC_RESP = 0x0020, 0x0030
FC_DEAUTH, FC_DISASSOC = 0x00C0, 0x00A0
FC_ACTION = 0x00D0
FC_QOS_DATA = 0x0088
FC_QOS_NULL = 0x00C8
FC_PS_POLL = 0x00A4
FC_BLOCKACK = 0x0094

TODS = 0x0100
FROMDS = 0x0200
PM_BIT = 0x1000   # FC bit12 = Power Management（802.11-2020 Figure 9-4）
                  # 2026-11-23 修正：原 0x0400 实为 bit10 = More Fragments，
                  # 与 relay_core.pm_state 的同一处误读配套；frames.py 一直用 bit12。


def hdr(fc, a1, a2, a3, seq=0):
    return struct.pack("<HH", fc, 0) + a1 + a2 + a3 + struct.pack("<H", (seq & 0xFFF) << 4)


def auth_req_frame(sa=STA_MAC, bssid=FAKE_BSSID, seq=1, alg=0):
    return hdr(FC_AUTH, bssid, sa, bssid) + struct.pack("<HHH", alg, seq, 0)


def auth_resp_frame(ra=STA_MAC, bssid=REAL_BSSID, seq=2, status=0, alg=0):
    return hdr(FC_AUTH, ra, bssid, bssid) + struct.pack("<HHH", alg, seq, status)


def assoc_req_frame(sa=STA_MAC, bssid=FAKE_BSSID, ssid="example-a3", caps=0x0411):
    ssid_ie = bytes([0, len(ssid)]) + ssid.encode("utf-8")
    return hdr(FC_ASSOC_REQ, bssid, sa, bssid) + struct.pack("<HH", caps, 10) + ssid_ie


def reassoc_req_frame(sa=STA_MAC, bssid=FAKE_BSSID, current_ap=None,
                      ssid="example-a3", caps=0x0411):
    ssid_ie = bytes([0, len(ssid)]) + ssid.encode("utf-8")
    body = (struct.pack("<HH", caps, 10) + (current_ap or bssid) + ssid_ie)
    return hdr(FC_REASSOC_REQ, bssid, sa, bssid) + body


def assoc_resp_frame(ra=STA_MAC, bssid=REAL_BSSID, status=0, aid=1):
    body = struct.pack("<HHH", 0x0411, status, 0xC000 | (aid & 0x3FFF))
    return hdr(FC_ASSOC_RESP, ra, bssid, bssid) + body


def reassoc_resp_frame(ra=STA_MAC, bssid=REAL_BSSID, status=0, aid=1):
    body = struct.pack("<HHH", 0x0411, status, 0xC000 | (aid & 0x3FFF))
    return hdr(FC_REASSOC_RESP, ra, bssid, bssid) + body


def deauth_frame(a1, a2, a3, reason=3):
    return hdr(FC_DEAUTH, a1, a2, a3) + struct.pack("<H", reason)


def disassoc_frame(a1, a2, a3, reason=8):
    return hdr(FC_DISASSOC, a1, a2, a3) + struct.pack("<H", reason)


def addba_req_frame(ta, ra, bssid, tid=0, win_size=64, dialog=7, amsdu=0, policy=0, ssn=0):
    params = ((win_size & 0x3FF) << 6) | ((tid & 0xF) << 2) | ((policy & 1) << 1) | (amsdu & 1)
    body = bytes([3, 0, dialog]) + struct.pack("<HHH", params, 0, ssn & 0xFFF)
    return hdr(FC_ACTION, ra, ta, bssid) + body


def delba_frame(ta, ra, bssid, tid=0, initiator=1, reason=1):
    params = ((tid & 0xF) << 12) | ((initiator & 1) << 11)
    return hdr(FC_ACTION, ra, ta, bssid) + bytes([3, 2]) + struct.pack("<HH", params, reason)


def ps_poll_frame(ra=FAKE_BSSID, ta=STA_MAC):
    return struct.pack("<HH", FC_PS_POLL, 0) + ra + ta


def blockack_frame(ra=FAKE_BSSID, ta=STA_MAC):
    return struct.pack("<HH", FC_BLOCKACK, 0) + ra + ta + struct.pack("<H", 0)


def uplink_data(seq=0, pm=0, sa=STA_MAC, ra=FAKE_BSSID, da=GW_MAC,
                payload=b"\x00" * 8, tid=0):
    """靶机→伪AP 方向 ToDS=1 QoS Data（可带 PM 位）。"""
    fc = FC_QOS_DATA | TODS | (PM_BIT if pm else 0)
    return hdr(fc, ra, sa, da, seq) + struct.pack("<H", tid) + payload


def uplink_qos_null(pm=0, sa=STA_MAC, ra=FAKE_BSSID, da=GW_MAC):
    """靶机 QoS Null 心跳（§6.4：PM 位可能出现在 QoS Null 中，仍要转发）。"""
    fc = FC_QOS_NULL | TODS | (PM_BIT if pm else 0)
    return hdr(fc, ra, sa, da) + struct.pack("<H", 0)


def downlink_data(seq=0, ra=STA_MAC, ta=REAL_BSSID, sa=GW_MAC,
                  payload=b"\x00" * 8, tid=0):
    """真实AP→我们STA 方向 FromDS=1 QoS Data。"""
    return hdr(FC_QOS_DATA | FROMDS, ra, ta, sa, seq) + struct.pack("<H", tid) + payload


class FakeClock:
    def __init__(self, start=0.0):
        self.t = float(start)

    def __call__(self):
        return self.t

    def advance(self, dt):
        self.t += float(dt)


def make_link(**overrides):
    """构造被测 RelayLink，返回 (link, clock, sent)。

    ``sent`` 收集 on_timeout 路径经 tx_fn 立即发出的 (frame, route)。
    """
    clock = overrides.pop("clock", None) or FakeClock()
    tx_result = overrides.pop("tx_result", (1, 1, None))
    sent = []

    def tx_fn(frame, route):
        sent.append((bytes(frame), route))
        return tx_result

    kwargs = dict(tx_fn=tx_fn, ap_bssid=FAKE_BSSID, sta_bssid=REAL_BSSID,
                  sta_mac=STA_MAC, now_fn=clock)
    kwargs.update(overrides)
    return rl.RelayLink(**kwargs), clock, sent


def associate_station(link):
    """靶机侧 auth + assoc 握手（返回两段 feed 的输出）。"""
    out_auth = link.feed(auth_req_frame(), rl.DIR_UPLINK)
    out_assoc = link.feed(assoc_req_frame(), rl.DIR_UPLINK)
    return out_auth, out_assoc


def associate_sta(link):
    """我们 STA 侧 auth + assoc 握手（返回 start/feed 的输出）。"""
    out = list(link.start())
    out.extend(link.feed(auth_resp_frame(), rl.DIR_DOWNLINK))
    out.extend(link.feed(assoc_resp_frame(aid=3), rl.DIR_DOWNLINK))
    return out


class RelayLinkTestCase(unittest.TestCase):
    """统一 monkeypatch relay_link.frames（SPEC R1：生产代码无 fallback）。"""

    @classmethod
    def setUpClass(cls):
        cls._orig_frames = rl.frames
        rl.frames = _FRAMES

    @classmethod
    def tearDownClass(cls):
        rl.frames = cls._orig_frames


# ---------------------------------------------------------------------------
# 1) 靶机 ↔ 伪 AP 状态机
# ---------------------------------------------------------------------------

class TestApAssociation(RelayLinkTestCase):
    def test_auth_then_assoc_flow(self):
        link, _clock, _sent = make_link()
        self.assertEqual(link.ap_state, rl.AP_IDLE)

        out = link.feed(auth_req_frame(), rl.DIR_UPLINK)
        self.assertEqual(len(out), 1)
        kind, kw = marker(out[0])
        self.assertEqual(kind, "auth_resp")
        self.assertEqual(kw["bssid"], FAKE_BSSID)     # 伪 AP 发
        self.assertEqual(kw["ra"], STA_MAC)           # 发给靶机
        self.assertEqual(kw["status"], rl.STATUS_SUCCESS)
        self.assertEqual(out[0].route, rl.ROUTE_AP)   # R5：产出点显式路由
        self.assertEqual(link.ap_state, rl.AP_AUTHED)

        out = link.feed(assoc_req_frame(), rl.DIR_UPLINK)
        self.assertEqual(len(out), 1)
        kind, kw = marker(out[0])
        self.assertEqual(kind, "assoc_resp")
        self.assertEqual(kw["aid"], 1)                # AID 从 1 开始分配
        self.assertEqual(kw["status"], rl.STATUS_SUCCESS)
        self.assertEqual(out[0].route, rl.ROUTE_AP)
        self.assertEqual(link.ap_state, rl.AP_ASSOCED)
        self.assertEqual(link.assoc_mac, STA_MAC)
        stats = link.stats()
        self.assertEqual((stats["auth_ok"], stats["assoc_ok"]), (1, 1))

    def test_assoc_without_auth_rejected(self):
        """未 Auth 就 Assoc = class 2 违规：拒绝（不做隐式认证）。"""
        link, _c, _s = make_link()
        out = link.feed(assoc_req_frame(), rl.DIR_UPLINK)
        self.assertEqual(out, [])
        stats = link.stats()
        self.assertEqual(stats["assoc_out_of_order"], 1)
        self.assertEqual(stats["assoc_denied"], 1)
        self.assertEqual(link.ap_state, rl.AP_IDLE)

    def test_aid_allocation_and_release(self):
        link, _c, _s = make_link()
        associate_station(link)
        self.assertEqual(link.aid, 1)
        # 靶机主动离开：释放 AID + 转发 deauth 给真实 AP
        out = link.feed(deauth_frame(FAKE_BSSID, STA_MAC, FAKE_BSSID, reason=3),
                        rl.DIR_UPLINK)
        self.assertEqual(link.aid, None)
        self.assertEqual(link.ap_state, rl.AP_IDLE)
        self.assertEqual(len(out), 1)
        self.assertEqual(marker(out[0])[0], "deauth")
        # 重新关联 → 新 AID
        link.feed(auth_req_frame(), rl.DIR_UPLINK)
        out = link.feed(assoc_req_frame(), rl.DIR_UPLINK)
        self.assertEqual(marker(out[0])[1]["aid"], 2)
        self.assertEqual(link.aid, 2)

    def test_reassoc_handled_with_reassoc_resp(self):
        """SPEC R3：ReassocReq 必须回 Reassoc Response（subtype 3），AID 保持。"""
        link, _c, _s = make_link()
        associate_station(link)
        out = link.feed(reassoc_req_frame(), rl.DIR_UPLINK)
        self.assertEqual(len(out), 1)
        kind, kw = marker(out[0])
        self.assertEqual(kind, "reassoc_resp")
        self.assertEqual(kw["aid"], 1)
        self.assertEqual(kw["status"], rl.STATUS_SUCCESS)
        stats = link.stats()
        self.assertEqual((stats["reassoc_req"], stats["reassoc_ok"]), (1, 1))
        self.assertEqual(link.aid, 1)

    def test_duplicate_assoc_idempotent(self):
        link, _c, _s = make_link()
        associate_station(link)
        out = link.feed(assoc_req_frame(), rl.DIR_UPLINK)
        self.assertEqual(len(out), 1)
        self.assertEqual(marker(out[0])[1]["aid"], 1)   # 幂等回成功
        stats = link.stats()
        self.assertEqual(stats["assoc_dup"], 1)
        self.assertEqual(stats["assoc_ok"], 1)          # 不重复计

    def test_third_party_rejected_silently(self):
        """第三方关联被拒（默认 deny_action="silent"：不应答）。"""
        link, _c, _s = make_link()
        out = link.feed(auth_req_frame(sa=OTHER_MAC), rl.DIR_UPLINK)
        self.assertEqual(out, [])
        out = link.feed(assoc_req_frame(sa=OTHER_MAC), rl.DIR_UPLINK)
        self.assertEqual(out, [])
        stats = link.stats()
        self.assertEqual(stats["third_party_rejected"], 2)
        self.assertEqual(link.ap_state, rl.AP_IDLE)
        self.assertIsNone(link.assoc_mac)

    def test_deny_action_status_responds_with_status(self):
        link, _c, _s = make_link(deny_action="status")
        out = link.feed(auth_req_frame(sa=OTHER_MAC), rl.DIR_UPLINK)
        self.assertEqual(len(out), 1)
        kind, kw = marker(out[0])
        self.assertEqual(kind, "auth_resp")
        self.assertNotEqual(kw["status"], rl.STATUS_SUCCESS)
        self.assertEqual(out[0].route, rl.ROUTE_AP)
        out = link.feed(assoc_req_frame(sa=OTHER_MAC), rl.DIR_UPLINK)
        self.assertEqual(len(out), 1)
        kind, kw = marker(out[0])
        self.assertEqual(kind, "assoc_resp")
        self.assertEqual(kw["status"], rl.STATUS_ASSOC_DENIED)

    def test_assoc_policy_callable_hook(self):
        """assoc_policy 钩子必须在 AuthReq / AssocReq 两处被调用，req 携带 ra/ssid/frame。"""
        calls = []

        def policy(req):
            calls.append(req)
            return req["ra"] == "02:00:5e:10:00:03"

        link, _c, _s = make_link(assoc_policy=policy)
        link.feed(auth_req_frame(), rl.DIR_UPLINK)
        link.feed(assoc_req_frame(ssid="example-a3"), rl.DIR_UPLINK)
        self.assertEqual(len(calls), 2)
        self.assertIsNone(calls[0]["ssid"])            # AuthReq 无 SSID IE
        self.assertEqual(calls[1]["ssid"], "example-a3")
        self.assertEqual(calls[1]["ra"], "02:00:5e:10:00:03")
        self.assertIn("frame", calls[1])
        self.assertEqual(link.ap_state, rl.AP_ASSOCED)

    def test_assoc_policy_mac_list_denies_station(self):
        link, _c, _s = make_link(assoc_policy=[OTHER_MAC])
        out = link.feed(auth_req_frame(), rl.DIR_UPLINK)
        self.assertEqual(out, [])
        self.assertEqual(link.stats()["auth_denied"], 1)
        self.assertEqual(link.ap_state, rl.AP_IDLE)


# ---------------------------------------------------------------------------
# 2) 数据面转发（§3.1/§3.2：只改 2 个字段）
# ---------------------------------------------------------------------------

class TestForwarding(RelayLinkTestCase):
    def test_uplink_only_a1_rewritten(self):
        link, _c, _s = make_link()
        associate_station(link)
        frame = uplink_data(seq=7, payload=b"\xaa\xbb\xcc")
        out = link.feed(frame, rl.DIR_UPLINK)
        self.assertEqual(len(out), 1)
        tx = out[0]
        self.assertIsInstance(tx, bytes)               # R5：list[bytes] 契约
        self.assertEqual(tx.route, rl.ROUTE_STA)
        expected = rc.relay_uplink(frame, REAL_BSSID)
        self.assertEqual(bytes(tx), expected)          # 只改 A1 + NAV 重算
        self.assertEqual(bytes(tx)[4:10], REAL_BSSID)  # A1 改
        self.assertEqual(bytes(tx)[10:16], STA_MAC)    # A2 不动
        self.assertEqual(bytes(tx)[16:22], GW_MAC)     # A3（DA）不动
        self.assertEqual(rc.seq_of(bytes(tx)), 7)      # Seq 原样
        self.assertEqual(bytes(tx)[26:], frame[26:])   # 载荷原样
        self.assertEqual(link.stats()["ul_forwarded"], 1)

    def test_downlink_only_a2_rewritten(self):
        link, _c, _s = make_link()
        associate_station(link)
        frame = downlink_data(seq=3, payload=b"\x11\x22")
        out = link.feed(frame, rl.DIR_DOWNLINK)
        self.assertEqual(len(out), 1)
        tx = out[0]
        self.assertEqual(tx.route, rl.ROUTE_AP)
        self.assertEqual(bytes(tx), rc.relay_downlink(frame, FAKE_BSSID))
        self.assertEqual(bytes(tx)[4:10], STA_MAC)     # RA 不动
        self.assertEqual(bytes(tx)[10:16], FAKE_BSSID)  # A2 改
        self.assertEqual(bytes(tx)[16:22], GW_MAC)     # A3 不动
        self.assertEqual(link.stats()["dl_forwarded"], 1)

    def test_wrong_direction_data_dropped(self):
        link, _c, _s = make_link()
        associate_station(link)
        out = link.feed(downlink_data(), rl.DIR_UPLINK)     # FromDS 帧走 uplink
        self.assertEqual(out, [])
        out = link.feed(uplink_data(), rl.DIR_DOWNLINK)     # ToDS 帧走 downlink
        self.assertEqual(out, [])
        stats = link.stats()
        self.assertEqual(stats["ul_wrong_dir"], 1)
        self.assertEqual(stats["dl_wrong_dir"], 1)
        self.assertEqual(stats["ul_forwarded"], 0)
        self.assertEqual(stats["dl_forwarded"], 0)

    def test_uplink_data_before_assoc_is_class3(self):
        link, _c, _s = make_link()
        out = link.feed(uplink_data(), rl.DIR_UPLINK)
        stats = link.stats()
        self.assertEqual(stats["ul_class3"], 1)
        self.assertEqual(stats["ul_drop"], 1)
        self.assertEqual(len(out), 1)
        kind, kw = marker(out[0])                        # 标准 AP 行为：回 reason 7 deauth
        self.assertEqual(kind, "deauth")
        self.assertEqual(kw["reason"], 7)
        self.assertEqual(out[0].route, rl.ROUTE_AP)

    def test_foreign_src_and_ra_dropped(self):
        link, _c, _s = make_link()
        associate_station(link)
        out = link.feed(uplink_data(sa=OTHER_MAC), rl.DIR_UPLINK)
        self.assertEqual(out, [])
        self.assertEqual(link.stats()["ul_foreign"], 1)
        out = link.feed(downlink_data(ra=OTHER_MAC), rl.DIR_DOWNLINK)
        self.assertEqual(out, [])
        self.assertEqual(link.stats()["dl_foreign"], 1)

    def test_relay_filter_list_and_callable(self):
        link, _c, _s = make_link(relay_filter=[STA_MAC])
        associate_station(link)
        self.assertEqual(len(link.feed(uplink_data(), rl.DIR_UPLINK)), 1)

        link2, _c2, _s2 = make_link(relay_filter=[OTHER_MAC])
        associate_station(link2)
        self.assertEqual(link2.feed(uplink_data(), rl.DIR_UPLINK), [])
        self.assertEqual(link2.stats()["ul_filtered"], 1)

        link3, _c3, _s3 = make_link(relay_filter=lambda frame: False)
        associate_station(link3)
        self.assertEqual(link3.feed(downlink_data(), rl.DIR_DOWNLINK), [])
        self.assertEqual(link3.stats()["dl_filtered"], 1)

    def test_managed_and_control_frames_not_forwarded(self):
        link, _c, _s = make_link()
        associate_station(link)
        beacon = hdr(0x0080, b"\xff" * 6, REAL_BSSID, REAL_BSSID)
        self.assertEqual(link.feed(beacon, rl.DIR_DOWNLINK), [])
        self.assertEqual(link.stats()["mgmt_ignored"], 1)
        self.assertEqual(link.feed(blockack_frame(), rl.DIR_UPLINK), [])
        self.assertEqual(link.stats()["ba_link_local"], 1)
        probe_req = hdr(0x0040, FAKE_BSSID, STA_MAC, FAKE_BSSID)
        self.assertEqual(link.feed(probe_req, rl.DIR_UPLINK), [])
        self.assertEqual(link.stats()["probe_ignored"], 1)


# ---------------------------------------------------------------------------
# 3) 省电与下行缓冲（§六 + 回复增补 1/2）
# ---------------------------------------------------------------------------

class TestPowerSave(RelayLinkTestCase):
    def test_sleep_then_wake_flush_with_mixed_routes(self):
        """靶机睡 → 缓冲 + TIM 置位；醒 → flush（route=ap）后再转发唤醒帧（route=sta）。"""
        link, _c, _s = make_link()
        associate_station(link)

        # 靶机进入省电（QoS Null 心跳 PM=1 仍须转发，§6.4）
        out = link.feed(uplink_qos_null(pm=1), rl.DIR_UPLINK)
        self.assertEqual(len(out), 1)
        self.assertEqual(data_frames(out)[0].route, rl.ROUTE_STA)
        self.assertEqual(link.stats()["assoc_pm"], 1)

        # 真实 AP 的下行帧被缓存，不立即发出
        d1 = downlink_data(seq=1)
        d2 = downlink_data(seq=2)
        self.assertEqual(link.feed(d1, rl.DIR_DOWNLINK), [])
        self.assertEqual(link.feed(d2, rl.DIR_DOWNLINK), [])
        stats = link.stats()
        self.assertEqual((stats["dl_buffered"], stats["buffered"]), (2, 2))
        self.assertEqual(link.tim_aids(), (1,))            # beacon TIM 置 AID 1

        # 靶机醒来：先 flush 两帧（route ap），再转发唤醒帧（route sta）
        wake = uplink_data(seq=3, pm=0)
        out = link.feed(wake, rl.DIR_UPLINK)
        self.assertEqual([frame.route for frame in out], [rl.ROUTE_AP, rl.ROUTE_AP, rl.ROUTE_STA])
        self.assertEqual(bytes(out[0]), rc.relay_downlink(d1, FAKE_BSSID))
        self.assertEqual(bytes(out[1]), rc.relay_downlink(d2, FAKE_BSSID))
        self.assertEqual(bytes(out[2]), rc.relay_uplink(wake, REAL_BSSID))
        stats = link.stats()
        self.assertEqual((stats["dl_flushed"], stats["dl_forwarded"]), (2, 2))
        self.assertEqual(link.tim_aids(), ())
        self.assertEqual(stats["assoc_pm"], 0)

    def test_ps_poll_triggers_flush(self):
        """回复增补 1：PS-Poll 到达 → 响应式 flush。"""
        link, _c, _s = make_link()
        associate_station(link)
        link.feed(uplink_qos_null(pm=1), rl.DIR_UPLINK)
        link.feed(downlink_data(seq=1), rl.DIR_DOWNLINK)
        link.feed(downlink_data(seq=2), rl.DIR_DOWNLINK)
        self.assertEqual(link.tim_aids(), (1,))

        out = link.feed(ps_poll_frame(), rl.DIR_UPLINK)     # feed 分派到 on_ps_poll
        self.assertEqual(len(out), 2)
        self.assertTrue(all(f.route == rl.ROUTE_AP for f in out))
        stats = link.stats()
        self.assertEqual(stats["ps_polls"], 1)
        self.assertEqual(stats["dl_flushed"], 2)
        self.assertEqual(stats["assoc_pm"], 0)
        self.assertEqual(link.tim_aids(), ())

    def test_buffer_overflow_drops_oldest(self):
        link, _c, _s = make_link(downlink_buffer_max=2)
        associate_station(link)
        link.feed(uplink_qos_null(pm=1), rl.DIR_UPLINK)
        for seq in (1, 2, 3):
            link.feed(downlink_data(seq=seq), rl.DIR_DOWNLINK)
        stats = link.stats()
        self.assertEqual(stats["dl_buffered"], 3)
        self.assertEqual(stats["dl_overflow"], 1)
        self.assertEqual(stats["buffered"], 2)
        # 丢最旧：剩下的应是 seq=2,3
        out = link.on_ps_poll(ps_poll_frame())
        self.assertEqual(len(out), 2)
        self.assertEqual([rc.seq_of(bytes(frame)) for frame in out], [2, 3])

    def test_group_frame_sets_tim_bit0(self):
        link, _c, _s = make_link()
        associate_station(link)
        link.feed(uplink_qos_null(pm=1), rl.DIR_UPLINK)
        broadcast = downlink_data(ra=b"\xff" * 6)          # 组播/广播缓存 → TIM bit 0
        link.feed(broadcast, rl.DIR_DOWNLINK)
        self.assertEqual(link.tim_aids(), (0,))

    def test_tim_aids_empty_when_awake(self):
        link, _c, _s = make_link()
        associate_station(link)
        self.assertEqual(link.tim_aids(), ())
        link.feed(uplink_qos_null(pm=1), rl.DIR_UPLINK)
        self.assertEqual(link.tim_aids(), ())


# ---------------------------------------------------------------------------
# 4) BA 双会话不对称降级（回复增补 3 + SPEC R4/R6）
# ---------------------------------------------------------------------------

class TestBaDowngrade(RelayLinkTestCase):
    def test_addba_refused_uplink(self):
        """靶机（会话 A 发送方）发 ADDBA-Req → 我们（AP 侧接收方）回 Refused。"""
        link, _c, _s = make_link()
        associate_station(link)
        out = link.feed(addba_req_frame(STA_MAC, FAKE_BSSID, FAKE_BSSID,
                                        tid=1, dialog=9), rl.DIR_UPLINK)
        self.assertEqual(len(out), 1)
        kind, kw = marker(out[0])
        self.assertEqual(kind, "addba_resp")
        self.assertEqual(kw["tid"], 1)
        self.assertEqual(kw["status"], rl.STATUS_BA_REFUSED)   # 37
        self.assertEqual(out[0].route, rl.ROUTE_AP)
        self.assertEqual(link.stats()["ba_refused"], 1)
        self.assertEqual(link.stats()["ba_sessions"]["count"], 0)

    def test_addba_refused_downlink_uses_src_mac(self):
        """SPEC R4：真实 AP 主动 ADDBA（下行方向）→ 我们以 sta_mac 为 A2 回 Refused。"""
        link, _c, _s = make_link()
        associate_station(link)
        associate_sta(link)
        out = link.feed(addba_req_frame(REAL_BSSID, STA_MAC, REAL_BSSID,
                                        tid=0, dialog=5), rl.DIR_DOWNLINK)
        self.assertEqual(len(out), 1)
        kind, kw = marker(out[0])
        self.assertEqual(kind, "addba_resp")
        self.assertEqual(kw["status"], rl.STATUS_BA_REFUSED)
        self.assertEqual(kw["src_mac"], STA_MAC)       # A2 = 我们的 MAC
        self.assertEqual(out[0].route, rl.ROUTE_STA)
        self.assertEqual(link.stats()["ba_refused"], 1)

    def test_addba_silent_degraded_without_src_mac(self):
        """降级路径（R4）：frames 不支持 src_mac 时静默拒绝（不回帧，协议合法）。"""
        link, _c, _s = make_link()
        associate_station(link)
        old = rl.frames
        rl.frames = _FakeFramesNoSrcMac()
        try:
            out = link.feed(addba_req_frame(REAL_BSSID, STA_MAC, REAL_BSSID,
                                            tid=0), rl.DIR_DOWNLINK)
        finally:
            rl.frames = old
        self.assertEqual(out, [])
        self.assertEqual(link.stats()["ba_silent_refused"], 1)
        self.assertEqual(link.stats()["ba_refused"], 1)

    def test_addba_dialog_token_echo_when_supported(self):
        """dialog_token 是协议必需回显字段（规格尚未覆盖，见交付回报 R8）。"""
        link, _c, _s = make_link()
        associate_station(link)
        old = rl.frames
        rl.frames = _FakeFramesWithDialog()
        try:
            out = link.feed(addba_req_frame(STA_MAC, FAKE_BSSID, FAKE_BSSID,
                                            tid=0, dialog=9), rl.DIR_UPLINK)
        finally:
            rl.frames = old
        self.assertEqual(len(out), 1)
        self.assertEqual(marker(out[0])[1]["dialog_token"], 9)

    def test_addba_accept_interface_and_delba(self):
        link, _c, _s = make_link(addba_policy="accept")
        associate_station(link)
        out = link.feed(addba_req_frame(STA_MAC, FAKE_BSSID, FAKE_BSSID,
                                        tid=2, dialog=1, win_size=32), rl.DIR_UPLINK)
        self.assertEqual(len(out), 1)
        kind, kw = marker(out[0])
        self.assertEqual(kind, "addba_resp")
        self.assertEqual(kw["status"], rl.STATUS_SUCCESS)
        self.assertEqual(kw["win_size"], 32)
        stats = link.stats()
        self.assertEqual(stats["ba_accepted"], 1)
        self.assertEqual(stats["ba_sessions"]["count"], 1)

        out = link.feed(delba_frame(STA_MAC, FAKE_BSSID, FAKE_BSSID, tid=2),
                        rl.DIR_UPLINK)
        self.assertEqual(out, [])
        stats = link.stats()
        self.assertEqual(stats["ba_delba"], 1)
        self.assertEqual(stats["ba_sessions"]["count"], 0)


# ---------------------------------------------------------------------------
# 5) 我们 STA ↔ 真实 AP 状态机
# ---------------------------------------------------------------------------

class TestStaLink(RelayLinkTestCase):
    def test_start_and_association_sequence(self):
        link, _clock, _sent = make_link(ssid="example-a3")
        self.assertEqual(link.sta_state, rl.STA_IDLE)
        out = link.start()
        self.assertEqual(len(out), 1)
        kind, kw = marker(out[0])
        self.assertEqual(kind, "auth_req")
        self.assertEqual(kw["bssid"], REAL_BSSID)
        self.assertEqual(kw["src_mac"], STA_MAC)
        self.assertEqual(out[0].route, rl.ROUTE_STA)
        self.assertEqual(link.sta_state, rl.STA_AUTHING)

        out = link.feed(auth_resp_frame(status=0), rl.DIR_DOWNLINK)
        self.assertEqual(len(out), 1)
        kind, kw = marker(out[0])
        self.assertEqual(kind, "assoc_req")
        self.assertEqual(kw["ssid"], "example-a3")
        self.assertEqual(kw["src_mac"], STA_MAC)
        self.assertEqual(link.sta_state, rl.STA_ASSOCING)

        out = link.feed(assoc_resp_frame(status=0, aid=3), rl.DIR_DOWNLINK)
        self.assertEqual(out, [])
        self.assertEqual(link.sta_state, rl.STA_ASSOCED)
        self.assertEqual(link.sta_aid, 3)
        stats = link.stats()
        self.assertEqual((stats["sta_auth_sent"], stats["sta_auth_ok"]), (1, 1))
        self.assertEqual((stats["sta_assoc_sent"], stats["sta_assoc_ok"]), (1, 1))
        self.assertIs(stats["sta_assoc_degraded"], False)   # L1 已注入 SSID（R9）

    def test_assoc_degraded_when_ssid_missing(self):
        """SPEC R9：L1 未注入 ssid 时用空 SSID 关联，且 stats()["sta_assoc_degraded"]=True。"""
        link, _c, _s = make_link()          # 不传 ssid
        link.start()
        out = link.feed(auth_resp_frame(), rl.DIR_DOWNLINK)
        kind, kw = marker(out[0])
        self.assertEqual(kind, "assoc_req")
        self.assertEqual(kw["ssid"], "")               # 空 SSID 降级路径
        self.assertIs(link.stats()["sta_assoc_degraded"], True)

    def test_auth_failure_enters_failed(self):
        link, _c, _s = make_link()
        link.start()
        out = link.feed(auth_resp_frame(status=rl.STATUS_UNSPEC_FAILURE),
                        rl.DIR_DOWNLINK)
        self.assertEqual(out, [])
        self.assertEqual(link.sta_state, rl.STA_FAILED)
        self.assertEqual(link.stats()["sta_failed"], 1)

    def test_timeout_retry_then_fail(self):
        """状态机超时：1 + max_retries 次发送后 failed（on_timeout 走 tx_fn 立即发）。"""
        link, clock, sent = make_link(max_retries=2, auth_timeout_s=1.0)
        link.start()
        self.assertEqual(sent, [])                     # start 走返回列表，不调 tx_fn

        link.on_timeout(0.5)                            # 未到 1.0 s
        self.assertEqual(sent, [])
        link.on_timeout(1.5)                            # 第 1 次重传
        link.on_timeout(2.5)                            # 第 2 次重传
        self.assertEqual(len(sent), 2)
        self.assertEqual(sent[0][1], rl.ROUTE_STA)      # tx_fn 收到 route
        self.assertEqual(marker(sent[0][0])[0], "auth_req")
        link.on_timeout(3.5)                            # 重传耗尽 → failed
        self.assertEqual(link.sta_state, rl.STA_FAILED)
        stats = link.stats()
        self.assertEqual(stats["sta_auth_retries"], 2)
        self.assertEqual(stats["sta_failed"], 1)
        link.on_timeout(5.0)                            # failed 后不再发
        self.assertEqual(len(sent), 2)

    def test_auto_start_on_first_timeout(self):
        """l0 只需调用 on_timeout()：首次调用自动启动 STA 侧关联。"""
        link, _c, sent = make_link()
        out = link.on_timeout(0.0)
        self.assertEqual(out, [])                      # 已经由 tx_fn 立即发出
        self.assertEqual(len(sent), 1)
        self.assertEqual(marker(sent[0][0])[0], "auth_req")
        self.assertEqual(link.sta_state, rl.STA_AUTHING)
        self.assertTrue(link.stats()["running"])

    def test_assoc_timeout_retry(self):
        link, _c, sent = make_link(assoc_timeout_s=1.0)
        link.start()
        link.feed(auth_resp_frame(), rl.DIR_DOWNLINK)   # → associng（返回列表）
        self.assertEqual(link.sta_state, rl.STA_ASSOCING)
        link.on_timeout(1.5)
        self.assertEqual(len(sent), 1)
        self.assertEqual(marker(sent[0][0])[0], "assoc_req")
        self.assertEqual(link.stats()["sta_assoc_retries"], 1)

    def test_on_timeout_tx_result_error_counted(self):
        link, _c, _sent = make_link(max_retries=1, tx_result=(1, 0, "no-ack"))
        link.start()
        link.on_timeout(2.0)
        stats = link.stats()
        self.assertEqual(stats["tx_errors"], 1)
        self.assertEqual(stats["last_err"], "no-ack")


# ---------------------------------------------------------------------------
# 6) 被踢 / 靶机离开 / 停止
# ---------------------------------------------------------------------------

class TestKicksAndTeardown(RelayLinkTestCase):
    def _kick_ready(self, **overrides):
        link, clock, sent = make_link(**overrides)
        associate_station(link)
        associate_sta(link)
        self.assertEqual(link.sta_state, rl.STA_ASSOCED)
        self.assertEqual(link.ap_state, rl.AP_ASSOCED)
        return link, clock, sent

    def test_ap_kick_suppressed_by_default(self):
        """GUIDE §四：默认抑制真实 AP 的 deauth（转发会让靶机掉线）+ kicked 计数 + STA 重连。"""
        link, _c, _s = self._kick_ready()
        out = link.feed(deauth_frame(STA_MAC, REAL_BSSID, REAL_BSSID, reason=7),
                        rl.DIR_DOWNLINK)
        stats = link.stats()
        self.assertEqual(stats["kicked"], 1)
        self.assertEqual(stats["last_kick_reason"], 7)
        self.assertEqual(stats["ap_deauth_suppressed"], 1)
        self.assertEqual(link.ap_state, rl.AP_ASSOCED)     # 靶机侧无感
        self.assertEqual(link.sta_state, rl.STA_AUTHING)   # STA 侧重连
        self.assertEqual([marker(frame)[0] for frame in out], ["auth_req"])
        self.assertEqual(out[0].route, rl.ROUTE_STA)

    def test_ap_kick_forwarded_when_enabled(self):
        link, _c, _s = self._kick_ready(forward_ap_deauth=True)
        out = link.feed(deauth_frame(STA_MAC, REAL_BSSID, REAL_BSSID, reason=7),
                        rl.DIR_DOWNLINK)
        kinds = [marker(frame)[0] for frame in out]
        self.assertEqual(kinds, ["deauth", "auth_req"])
        self.assertEqual([frame.route for frame in out], [rl.ROUTE_AP, rl.ROUTE_STA])
        kind, kw = marker(out[0])
        self.assertEqual(kw["bssid"], FAKE_BSSID)          # 伪 AP 发给靶机
        self.assertEqual(kw["ra"], STA_MAC)
        self.assertEqual(kw["reason"], 7)
        self.assertEqual(link.stats()["kicked"], 1)
        self.assertEqual(link.stats()["ap_deauth_forwarded"], 1)
        self.assertEqual(link.ap_state, rl.AP_IDLE)        # 靶机侧被诚实告知

    def test_reconnect_delay(self):
        link, clock, sent = self._kick_ready(reconnect_delay_s=5.0)
        out = link.feed(deauth_frame(STA_MAC, REAL_BSSID, REAL_BSSID, reason=7),
                        rl.DIR_DOWNLINK)
        self.assertEqual(out, [])                          # 未到延迟点
        link.on_timeout(4.0)
        self.assertEqual(sent, [])
        link.on_timeout(6.0)                               # 延迟到点 → 立即发 auth
        self.assertEqual(len(sent), 1)
        self.assertEqual(marker(sent[0][0])[0], "auth_req")
        self.assertEqual(link.stats()["sta_reconnect"], 1)

    def test_assoc_deauth_forwarded_to_real_ap(self):
        """靶机 → 伪AP 的 deauth：默认转发给真实 AP 释放会话（GUIDE §四）。"""
        link, _c, _s = make_link()
        associate_station(link)
        out = link.feed(deauth_frame(FAKE_BSSID, STA_MAC, FAKE_BSSID, reason=3),
                        rl.DIR_UPLINK)
        self.assertEqual(len(out), 1)
        kind, kw = marker(out[0])
        self.assertEqual(kind, "deauth")
        self.assertEqual(kw["bssid"], REAL_BSSID)
        self.assertEqual(kw["ra"], REAL_BSSID)
        self.assertEqual(kw["src_mac"], STA_MAC)           # 以靶机 MAC 发往真实 AP
        self.assertEqual(out[0].route, rl.ROUTE_STA)
        stats = link.stats()
        self.assertEqual(stats["assoc_deauth"], 1)
        self.assertEqual(stats["deauth_forwarded"], 1)
        self.assertEqual(link.ap_state, rl.AP_IDLE)

    def test_stop_clears_buffer_and_blocks_feed(self):
        link, _c, _s = make_link()
        associate_station(link)
        link.feed(uplink_qos_null(pm=1), rl.DIR_UPLINK)
        link.feed(downlink_data(seq=1), rl.DIR_DOWNLINK)
        link.feed(downlink_data(seq=2), rl.DIR_DOWNLINK)
        self.assertEqual(link.tim_aids(), (1,))
        link.stop()
        stats = link.stats()
        self.assertTrue(stats["stopped"])
        self.assertFalse(stats["running"])
        self.assertEqual(stats["buffered"], 0)
        self.assertEqual(stats["dl_buffer_dropped_teardown"], 2)
        self.assertEqual(link.tim_aids(), ())
        before = dict(link.stats())
        self.assertEqual(link.feed(uplink_data(), rl.DIR_UPLINK), [])
        after = dict(link.stats())
        self.assertEqual(before["ul_drop"], after["ul_drop"])


# ---------------------------------------------------------------------------
# 7) 硬闸门 / 熔断 / 统计
# ---------------------------------------------------------------------------

class TestGatesAndStats(RelayLinkTestCase):
    def test_fcs_gate_data_frames(self):
        """FCS 错帧硬闸门（SPEC fcs_err）：不转发，只计 ul_fcs_drop / dl_fcs_drop。"""
        link, _c, _s = make_link()
        associate_station(link)
        out = link.feed(uplink_data(), rl.DIR_UPLINK, fcs_err=True)
        self.assertEqual(out, [])
        out = link.feed(downlink_data(), rl.DIR_DOWNLINK, fcs_err=True)
        self.assertEqual(out, [])
        stats = link.stats()
        self.assertEqual(stats["ul_fcs_drop"], 1)
        self.assertEqual(stats["dl_fcs_drop"], 1)
        self.assertEqual(stats["ul_forwarded"], 0)
        self.assertEqual(stats["dl_forwarded"], 0)
        self.assertEqual(stats["ul_drop"], 0)      # 错帧只计 fcs 计数（硬闸门）

    def test_fcs_gate_link_local_does_not_drive_state(self):
        link, _c, _s = make_link()
        out = link.feed(auth_req_frame(), rl.DIR_UPLINK, fcs_err=True)
        self.assertEqual(out, [])
        self.assertEqual(link.ap_state, rl.AP_IDLE)
        self.assertEqual(link.stats()["ul_fcs_drop"], 1)
        self.assertEqual(link.stats()["auth_req"], 0)

    def test_max_duration_breaker(self):
        link, clock, _sent = make_link(max_duration_s=5.0)
        link.start()
        clock.advance(6.0)
        out = link.feed(auth_req_frame(), rl.DIR_UPLINK)
        self.assertEqual(out, [])
        stats = link.stats()
        self.assertTrue(stats["stopped"])
        self.assertEqual(stats["duration_tripped"], 1)

    def test_assoc_idle_timeout_observable(self):
        """失败模式 §9-#5：靶机深度省电（长时间无帧）可计数。"""
        link, clock, _s = make_link(assoc_idle_timeout_s=10.0)
        link.start()
        associate_station(link)
        clock.advance(11.0)
        link.on_timeout(11.0)
        self.assertEqual(link.stats()["assoc_idle_events"], 1)
        link.on_timeout(12.0)
        self.assertEqual(link.stats()["assoc_idle_events"], 1)   # 锁存，不重复计

    def test_stats_fields_complete(self):
        """O-1 可观测性：L0 §8 + GUIDE §九 要求的计数字段必须齐全可读。"""
        link, _c, _s = make_link()
        stats = link.stats()
        required = {
            # L0-接口规格-v2 §8 冻结字段
            "ul_forwarded", "ul_drop", "ul_retries",
            "dl_forwarded", "dl_drop", "dl_buffered", "dl_overflow",
            "dl_flushed", "ps_polls", "kicked",
            # 任务书要求 / 失败模式可区分（GUIDE §九）
            "ul_fcs_drop", "dl_fcs_drop", "ul_wrong_dir", "dl_wrong_dir",
            "third_party_rejected", "ba_refused", "ba_sessions",
            "ap_deauth_suppressed", "ap_deauth_forwarded",
            "sta_failed", "sta_auth_retries", "sta_assoc_retries",
            "sta_assoc_degraded", "assoc_idle_events", "duration_tripped",
            # 状态/派生
            "ap_state", "sta_state", "assoc_mac", "aid", "sta_aid",
            "assoc_pm", "buffered", "tim_aids", "ack_policy",
            "addba_policy", "running", "stopped", "uptime_s",
            "last_rssi", "last_kick_reason", "last_err", "last_flush_reason",
        }
        missing = required - set(stats)
        self.assertFalse(missing, f"stats() 缺字段: {sorted(missing)}")
        self.assertEqual(stats["ack_policy"], "early")
        self.assertEqual(stats["addba_policy"], "refuse")

    def test_stats_is_copy_not_live(self):
        link, _c, _s = make_link()
        snapshot = link.stats()
        link.feed(auth_req_frame(), rl.DIR_UPLINK)
        self.assertEqual(snapshot["auth_req"], 0)
        self.assertEqual(link.stats()["auth_req"], 1)

    def test_parameter_validation(self):
        with self.assertRaises(ValueError):
            make_link(ack_policy="bogus")
        with self.assertRaises(ValueError):
            make_link(addba_policy="bogus")
        with self.assertRaises(ValueError):
            make_link(downlink_buffer_max=0)
        with self.assertRaises(ValueError):
            make_link(ap_bssid=REAL_BSSID)                  # P1：禁止克隆同 BSSID
        link, _c, _s = make_link()
        with self.assertRaises(ValueError):
            link.feed(auth_req_frame(), "sideways")

    def test_route_of_debug_fallback(self):
        """R5 规则 3：route_of 仅调试兜底 —— 本模块产出帧都自带 .route。"""
        link, _c, _s = make_link()
        associate_station(link)
        out = link.feed(downlink_data(), rl.DIR_DOWNLINK)
        self.assertEqual(rl.route_of(bytes(out[0]), rl.DIR_DOWNLINK), rl.ROUTE_AP)
        self.assertEqual(out[0].route, rl.ROUTE_AP)
        with self.assertRaises(ValueError):
            rl.route_of(b"\x00\x00", "sideways")


# ---------------------------------------------------------------------------
# 8) 真实 frames.py 缝测试（合龙判据的一部分；frames 未落地时跳过）
# ---------------------------------------------------------------------------

def frame_addrs(frame):
    """解析 802.11 三地址（A1/A2/A3）。"""
    raw = bytes(frame)
    return raw[4:10], raw[10:16], raw[16:22]


class TestRealFramesSeam(RelayLinkTestCase):
    """验证 relay_link 调用的每一个 frames.* 在真实实现下可用且帧语义正确。"""

    def setUp(self):
        self._saved = rl.frames
        rl.frames = _REAL_FRAMES

    def tearDown(self):
        rl.frames = self._saved

    def test_ap_side_handshake_frames(self):
        """auth_resp / assoc_resp / reassoc_resp（含 deny_action=status 路径）。"""
        link, _c, _s = make_link(deny_action="status")
        out = link.feed(auth_req_frame(), rl.DIR_UPLINK)
        self.assertEqual(rc.classify_link_local(bytes(out[0])), "auth")
        self.assertEqual(frame_addrs(out[0]), (STA_MAC, FAKE_BSSID, FAKE_BSSID))
        self.assertEqual(out[0].route, rl.ROUTE_AP)

        out = link.feed(assoc_req_frame(), rl.DIR_UPLINK)
        self.assertEqual(rc.classify_link_local(bytes(out[0])), "assoc")
        self.assertEqual(struct.unpack_from("<H", bytes(out[0]), 28)[0] & 0x3FFF, 1)

        out = link.feed(reassoc_req_frame(), rl.DIR_UPLINK)
        self.assertEqual(rc.classify_link_local(bytes(out[0])), "reassoc")
        self.assertEqual(link.aid, 1)

        # 第三方 deny（status 路径）也必须是合法应答帧
        out = link.feed(auth_req_frame(sa=OTHER_MAC), rl.DIR_UPLINK)
        self.assertEqual(rc.classify_link_local(bytes(out[0])), "auth")
        self.assertNotEqual(struct.unpack_from("<H", bytes(out[0]), 28)[0], 0)
        out = link.feed(assoc_req_frame(sa=OTHER_MAC), rl.DIR_UPLINK)
        self.assertEqual(rc.classify_link_local(bytes(out[0])), "assoc")
        self.assertEqual(struct.unpack_from("<H", bytes(out[0]), 26)[0],
                         rl.STATUS_ASSOC_DENIED)

    def test_sta_side_request_frames(self):
        """auth_req / assoc_req（我们 STA → 真实 AP 方向）。"""
        link, _c, _s = make_link(ssid="example-a3")
        out = link.start()
        self.assertEqual(rc.classify_link_local(bytes(out[0])), "auth")
        self.assertEqual(frame_addrs(out[0]), (REAL_BSSID, STA_MAC, REAL_BSSID))
        self.assertEqual(out[0].route, rl.ROUTE_STA)

        out = link.feed(auth_resp_frame(), rl.DIR_DOWNLINK)
        self.assertEqual(rc.classify_link_local(bytes(out[0])), "assoc")
        self.assertIn(b"example-a3", bytes(out[0]))          # SSID IE
        self.assertEqual(frame_addrs(out[0]), (REAL_BSSID, STA_MAC, REAL_BSSID))

        out = link.feed(assoc_resp_frame(aid=3), rl.DIR_DOWNLINK)
        self.assertEqual(out, [])
        self.assertEqual(link.sta_aid, 3)

    def test_ba_refused_both_directions(self):
        """addba_resp：AP 侧（A2=bssid）与 STA 侧（A2=sta_mac，R4）都必须合法。"""
        link, _c, _s = make_link()
        associate_station(link)
        out = link.feed(addba_req_frame(STA_MAC, FAKE_BSSID, FAKE_BSSID,
                                        tid=1, dialog=9), rl.DIR_UPLINK)
        resp = bytes(out[0])
        self.assertEqual(rc.classify_link_local(resp), "action_addba")
        self.assertEqual(struct.unpack_from("<H", resp, 27)[0], rl.STATUS_BA_REFUSED)
        self.assertEqual(resp[26], 9)                     # Dialog Token 回显
        self.assertEqual(frame_addrs(out[0]), (STA_MAC, FAKE_BSSID, FAKE_BSSID))

        link2, _c2, _s2 = make_link()
        associate_station(link2)
        associate_sta(link2)
        out = link2.feed(addba_req_frame(REAL_BSSID, STA_MAC, REAL_BSSID,
                                         tid=0, dialog=5), rl.DIR_DOWNLINK)
        resp = bytes(out[0])
        self.assertEqual(struct.unpack_from("<H", resp, 27)[0], rl.STATUS_BA_REFUSED)
        self.assertEqual(resp[26], 5)
        self.assertEqual(frame_addrs(out[0]), (REAL_BSSID, STA_MAC, REAL_BSSID))
        self.assertEqual(out[0].route, rl.ROUTE_STA)

    def test_teardown_frames_directions(self):
        """deauth：靶机→真实AP（A2=sta_mac）与 真实AP→靶机（A2=bssid）两个方向。"""
        link, _c, _s = make_link()
        associate_station(link)
        out = link.feed(deauth_frame(FAKE_BSSID, STA_MAC, FAKE_BSSID), rl.DIR_UPLINK)
        self.assertEqual(rc.classify_link_local(bytes(out[0])), "deauth")
        self.assertEqual(frame_addrs(out[0]), (REAL_BSSID, STA_MAC, REAL_BSSID))

        link2, _c2, _s2 = make_link(forward_ap_deauth=True)
        associate_station(link2)
        associate_sta(link2)
        out = link2.feed(disassoc_frame(STA_MAC, REAL_BSSID, REAL_BSSID),
                         rl.DIR_DOWNLINK)
        self.assertEqual(rc.classify_link_local(bytes(out[0])), "disassoc")
        self.assertEqual(frame_addrs(out[0]), (STA_MAC, FAKE_BSSID, FAKE_BSSID))


if __name__ == "__main__":
    unittest.main(verbosity=2)
