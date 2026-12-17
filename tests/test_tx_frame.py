#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_tx_frame.py — tx_frame（MT7921AU connac2 TX 基座）离线单元测试

运行：``python mmcd/test_tx_frame.py``（纯标准库 unittest，无硬件；Windows/macOS 均可）

覆盖范围（对照任务书六项 TXD 差异）：
  1. 速率按频段（2.4G CCK1 0x000 / 5G OFDM6 0x10b→rate val 0x4b）
  2. FIX_RATE 触发（非 data ∨ 组播 ∨ 5GHz）
  3. 端点纪律（mgmt/ctrl → EP 0x09；data → EP 0x04）
  4. seq 盖戳（帧字节 22-23 + TXD3 SN_VALID/SEQ）
  5. ACK 策略（组播 NO_ACK / 单播请求 ACK + REM_TX_COUNT=15）
  6. NAV（单播 0x013A / 组播 0）
  + 64B TXD 逐字节黄金样本、wire 头部/pad 公式、send 时序/限速/熔断/确认闸门、
    按 dev 分组统计（双射频）、输入校验与"纯标准库"卫生检查。
"""

import struct
import unittest

from mmcd.radio import tx_frame as tx


# ---------------------------------------------------------------------------
# 帧构造辅助（802.11 规范；与 lib_probe/test_lib_probe 的写法保持一致）
# ---------------------------------------------------------------------------

CLI = bytes.fromhex("020000000001")        # 单播 addr1（客户端）
AP = bytes.fromhex("020000000002")         # addr2/addr3
OTHER = bytes.fromhex("020000000003")
BCAST = b"\xff" * 6

FTYPE_MGMT = tx.IEEE80211_FTYPE_MGMT
FTYPE_CTL = tx.IEEE80211_FTYPE_CTL
FTYPE_DATA = tx.IEEE80211_FTYPE_DATA
FTYPE_EXT = tx.IEEE80211_FTYPE_EXT


def mgmt(subtype=0x0C, a1=CLI, a2=AP, a3=AP, dur=0, seq_ctrl=0, body=b"\x07\x00"):
    """管理帧（deauth 缺省；body 字节数决定总长）。"""
    fc = (FTYPE_MGMT << 2) | (subtype << 4)
    return struct.pack("<HH", fc, dur) + a1 + a2 + a3 + struct.pack("<H", seq_ctrl) + body


def data(subtype=0x00, a1=CLI, a2=AP, a3=AP, seq_ctrl=0, tods=False, fromds=False,
         qos=False, body=b""):
    """数据帧（缺省 24B 头）。"""
    fc = (FTYPE_DATA << 2) | (subtype << 4)
    if tods:
        fc |= tx.IEEE80211_FCTL_TODS
    if fromds:
        fc |= tx.IEEE80211_FCTL_FROMDS
    hdr = struct.pack("<HH", fc, 0) + a1 + a2 + a3 + struct.pack("<H", seq_ctrl)
    if qos:
        hdr += b"\x00\x00"      # QoS Control
    return hdr + body


def ctrl(subtype=tx.IEEE80211_STYPE_ACK, a1=CLI, dur=0):
    """控制帧（ACK/CTS 10B）。"""
    fc = (FTYPE_CTL << 2) | (subtype << 4)
    return struct.pack("<HH", fc, dur) + a1


def ext_frame(a1=CLI, a2=AP, a3=AP, seq_ctrl=0):
    """扩展帧（type=3，24B 头）。"""
    return (struct.pack("<HH", FTYPE_EXT << 2, 0) + a1 + a2 + a3
            + struct.pack("<H", seq_ctrl))


def words(txd):
    """64B TXD → 16 个 u32 小端字。"""
    assert len(txd) == tx.TXWI_LEN, len(txd)
    return list(struct.unpack("<16I", txd))


def fld(value, lo, hi):
    """取位段（hi/lo 为闭区间位下标，等价内核 FIELD_GET(GENMASK(hi,lo))）。"""
    return (value >> lo) & ((1 << (hi - lo + 1)) - 1)


def wire_frame(wire):
    """wire 中 MPDU 的起点：4B hdr + 64B TXD。"""
    return wire[4 + tx.TXWI_LEN:]


# ---------------------------------------------------------------------------
# 假设备 / 假时钟（离线测 send 的时序、限速、熔断；不碰 pyusb）
# ---------------------------------------------------------------------------

class FakeDev:
    """极简 bulk_out 桩：记录 (ep, bytes)，可注入失败/短写。"""

    def __init__(self, key=None, fail_times=0, short_by=0):
        self.calls = []
        self.tx_stats_key = key
        self.fail_times = fail_times
        self.short_by = short_by

    def bulk_out(self, ep, data, timeout=1000):
        if self.fail_times > 0:
            self.fail_times -= 1
            raise OSError("bus boom")
        self.calls.append((ep, bytes(data)))
        return len(data) - self.short_by


class NullReturnDev:
    """bulk_out 返回 None 的桩（部分驱动/桩不返回写入字节数）。"""

    def __init__(self):
        self.calls = []

    def bulk_out(self, ep, data, timeout=1000):
        self.calls.append((ep, bytes(data)))
        return None


class FakeClock:
    """可注入 send(clock=, sleep=) 的假时钟：sleep 推进 t 并记录时长。"""

    def __init__(self, t=0.0):
        self.t = t
        self.sleeps = []

    def __call__(self):
        return self.t

    def sleep(self, dt):
        self.sleeps.append(dt)
        self.t += dt


# ---------------------------------------------------------------------------
# 1. 频段与速率（六项差异 #1）
# ---------------------------------------------------------------------------

class TestBandAndRate(unittest.TestCase):
    def test_normalize_aliases(self):
        for alias in ("2.4GHz", "2.4ghz", "2.4g", "2.4", "2g", "2GHz", " 2.4GHz "):
            self.assertEqual(tx.normalize_band(alias), tx.BAND_2GHZ)
        for alias in ("5GHz", "5ghz", "5g", "5", " 5GHz "):
            self.assertEqual(tx.normalize_band(alias), tx.BAND_5GHZ)

    def test_normalize_rejects_unknown_and_6ghz(self):
        with self.assertRaises(tx.TxFrameError):
            tx.normalize_band("6GHz")
        with self.assertRaises(tx.TxFrameError):
            tx.normalize_band("900MHz")
        with self.assertRaises(tx.TxFrameError):
            tx.normalize_band(None)

    def test_hw_value_2g_is_cck1(self):
        """2.4GHz 最低基本速率 = CCK 1M（mt76_rates[0] hw_value 0x000）。"""
        self.assertEqual(tx.tx_rate_hw_value(tx.BAND_2GHZ), 0x000)

    def test_hw_value_5g_is_ofdm6(self):
        """5GHz 最低基本速率 = OFDM 6M（mt76_rates[4] hw_value 0x10b）。"""
        self.assertEqual(tx.tx_rate_hw_value(tx.BAND_5GHZ), 0x10B)

    def test_rate_field_2g_is_zero(self):
        """TXD6.TX_RATE：CCK1 → idx 0 / mode 0 → 0x000。"""
        self.assertEqual(tx.tx_rate_field(tx.BAND_2GHZ), 0x000)

    def test_rate_field_5g_is_0x4b(self):
        """TXD6.TX_RATE：OFDM6 → idx 0x0b / mode OFDM(1)<<6 → 0x4b。"""
        self.assertEqual(tx.tx_rate_field(tx.BAND_5GHZ), 0x04B)

    def test_rate_field_decomposition(self):
        """0x4b 必须等于 FIELD_PREP(MT_TX_RATE_IDX,0x0b)|FIELD_PREP(MT_TX_RATE_MODE,1)。"""
        self.assertEqual(tx.tx_rate_field(tx.BAND_5GHZ), 0x0B | (1 << 6))
        # mode 段在 bit[9:6]，idx 段在 bit[5:0]（mt76_connac2_mac.h）
        val = tx.tx_rate_field(tx.BAND_5GHZ)
        self.assertEqual(fld(val, 0, 5), 0x0B)     # MT_TX_RATE_IDX
        self.assertEqual(fld(val, 6, 9), tx.MT_PHY_TYPE_OFDM)   # MT_TX_RATE_MODE

    def test_txd6_encodes_band_rate(self):
        """TXD6 = FIXED_BW | (TX_RATE << 16)；2.4G=0x4，5G=0x004b0004。"""
        frame = data()          # 2.4G 单播 data 本来不 fix；用 mgmt 固定速率
        mgmt_frame = mgmt()
        w24 = words(tx.build_txwi(mgmt_frame, tx.BAND_2GHZ))
        self.assertEqual(w24[6], 0x00000004)
        w5 = words(tx.build_txwi(mgmt_frame, tx.BAND_5GHZ))
        self.assertEqual(w5[6], 0x004B0004)
        self.assertEqual(fld(w5[6], 16, 29), 0x04B)   # MT_TXD6_TX_RATE
        self.assertEqual(w5[6] & 0x4, 0x4)            # MT_TXD6_FIXED_BW
        del frame


# ---------------------------------------------------------------------------
# 2. 帧头工具（ieee80211_hdrlen / seq / duration）
# ---------------------------------------------------------------------------

class TestFrameHelpers(unittest.TestCase):
    def test_hdrlen_mgmt(self):
        self.assertEqual(tx.ieee80211_hdrlen(0x00C0), 24)     # deauth
        self.assertEqual(tx.ieee80211_hdrlen(0x0080), 24)     # beacon

    def test_hdrlen_ctrl(self):
        self.assertEqual(tx.ieee80211_hdrlen(0x00D4), 10)     # ACK
        self.assertEqual(tx.ieee80211_hdrlen(0x00C4), 10)     # CTS
        self.assertEqual(tx.ieee80211_hdrlen(0x00B4), 16)     # RTS

    def test_hdrlen_data_variants(self):
        self.assertEqual(tx.ieee80211_hdrlen(0x0008), 24)                  # 普通 data
        self.assertEqual(tx.ieee80211_hdrlen(0x0088), 26)                  # QoS data
        self.assertEqual(tx.ieee80211_hdrlen(0x0308), 30)                  # 4 地址
        self.assertEqual(tx.ieee80211_hdrlen(0x0388), 32)                  # 4 地址 QoS
        self.assertEqual(tx.ieee80211_hdrlen(0x8088), 30)                  # QoS+Order(HT ctrl)

    def test_frame_type_subtype(self):
        self.assertEqual(tx.frame_type_subtype(mgmt()), (FTYPE_MGMT, 0x0C))
        self.assertEqual(tx.frame_type_subtype(data()), (FTYPE_DATA, 0x00))
        self.assertEqual(tx.frame_type_subtype(ctrl()), (FTYPE_CTL, tx.IEEE80211_STYPE_ACK))

    def test_is_group_frame(self):
        self.assertTrue(tx.is_group_frame(mgmt(a1=BCAST)))
        self.assertTrue(tx.is_group_frame(mgmt(a1=bytes.fromhex("01005e000001"))))   # IPv4 mcast
        self.assertTrue(tx.is_group_frame(mgmt(a1=bytes.fromhex("333300000001"))))   # IPv6 mcast
        self.assertFalse(tx.is_group_frame(mgmt(a1=CLI)))

    def test_frame_seq_number(self):
        self.assertEqual(tx.frame_seq_number(mgmt(seq_ctrl=(123 << 4) | 2)), 123)
        self.assertIsNone(tx.frame_seq_number(ctrl()))      # 控制帧没有 seq_ctrl

    def test_frame_duration(self):
        self.assertEqual(tx.frame_duration(mgmt(dur=0x013A)), 0x013A)

    def test_stamp_sequence_writes_le_and_preserves_frag(self):
        frame = bytearray(mgmt(seq_ctrl=0x0003))            # frag number = 3
        tx.stamp_sequence(frame, 0x123)
        self.assertEqual(bytes(frame[22:24]), struct.pack("<H", (0x123 << 4) | 3))
        self.assertEqual(tx.frame_seq_number(bytes(frame)), 0x123)

    def test_stamp_sequence_validation(self):
        frame = bytearray(mgmt())
        with self.assertRaises(tx.TxFrameError):
            tx.stamp_sequence(frame, 0x1000)                # 超出 12 位 SN
        with self.assertRaises(tx.TxFrameError):
            tx.stamp_sequence(frame, -1)
        with self.assertRaises(TypeError):
            tx.stamp_sequence(b"\x00" * 24, 1)              # 不可变 bytes
        with self.assertRaises(tx.TxFrameError):
            tx.stamp_sequence(bytearray(ctrl()), 1)         # 控制帧无 seq_ctrl

    def test_stamp_duration(self):
        frame = bytearray(mgmt())
        tx.stamp_duration(frame, 0x013A)
        self.assertEqual(bytes(frame[2:4]), b"\x3a\x01")
        with self.assertRaises(tx.TxFrameError):
            tx.stamp_duration(frame, 0x10000)
        with self.assertRaises(TypeError):
            tx.stamp_duration(b"\x00" * 24, 1)

    def test_nav_duration(self):
        self.assertEqual(tx.nav_duration(mgmt(a1=CLI)), 0x013A)
        self.assertEqual(tx.nav_duration(mgmt(a1=BCAST)), 0)

    def test_frag_bits_whole_frame(self):
        """整帧（morefrags=0, frag=0）→ TXD2.FRAG = NONE(0)。"""
        w = words(tx.build_txwi(mgmt(seq_ctrl=0), tx.BAND_2GHZ))
        self.assertEqual(fld(w[2], 14, 15), 0)
        self.assertEqual(w[2] & tx.MT_TXD2_MULTICAST, 0)

    def test_frag_bits_last_fragment(self):
        """morefrags=0 且 frag!=0 → MT_TX_FRAG_LAST(3)。"""
        frame = bytearray(mgmt())
        tx.stamp_sequence(frame, 5)
        frame[22] = (frame[22] & 0xF0) | 0x02      # frag number = 2
        w = words(tx.build_txwi(bytes(frame), tx.BAND_2GHZ))
        self.assertEqual(fld(w[2], 14, 15), 3)

    def test_frag_bits_first_and_mid(self):
        frame = bytearray(mgmt())
        tx.stamp_sequence(frame, 5)
        frame[22] = (frame[22] & 0xF0) | 0x01
        frame[0] = frame[0]                          # 保持 mgmt
        fc = frame[0] | (frame[1] << 8) | tx.IEEE80211_FCTL_MOREFRAGS
        struct.pack_into("<H", frame, 0, fc)         # morefrags + frag!=0
        w = words(tx.build_txwi(bytes(frame), tx.BAND_2GHZ))
        self.assertEqual(fld(w[2], 14, 15), 2)       # MID
        struct.pack_into("<H", frame, 0, fc & ~tx.IEEE80211_FCTL_MOREFRAGS)
        frame[22] = (frame[22] & 0xF0) | 0x00        # morefrags + frag==0
        struct.pack_into("<H", frame, 0, fc)
        w = words(tx.build_txwi(bytes(frame), tx.BAND_2GHZ))
        self.assertEqual(fld(w[2], 14, 15), 1)       # FIRST


# ---------------------------------------------------------------------------
# 3. FIX_RATE 触发（六项差异 #2）
# ---------------------------------------------------------------------------

class TestFixRate(unittest.TestCase):
    def _fix(self, frame, band):
        return tx.fix_rate_required(frame, band)

    def test_fix_rate_mgmt_unicast_2g(self):
        self.assertTrue(self._fix(mgmt(), tx.BAND_2GHZ))    # 非 data → 恒 fix

    def test_fix_rate_data_unicast_2g_not_required(self):
        """2.4GHz 单播 data：内核不置 FIX_RATE（可用速率表）。"""
        self.assertFalse(self._fix(data(), tx.BAND_2GHZ))

    def test_fix_rate_data_multicast_2g(self):
        self.assertTrue(self._fix(data(a1=BCAST), tx.BAND_2GHZ))   # 组播 → fix

    def test_fix_rate_data_unicast_5g(self):
        """5GHz 单播 data 也必须 fix（否则 HW 回落 CCK1，5GHz 非法）。"""
        self.assertTrue(self._fix(data(), tx.BAND_5GHZ))

    def test_fix_rate_ctrl_frame(self):
        self.assertTrue(self._fix(ctrl(), tx.BAND_2GHZ))

    def test_txd_bits_follow_fix_rate(self):
        """TXD2.FIX_RATE ↔ HTC_VLD ↔ TXD3.BA_DISABLE ↔ TXD6 非零 必须同生同灭。"""
        cases = [
            (mgmt(), tx.BAND_2GHZ, True),
            (data(), tx.BAND_2GHZ, False),
            (data(a1=BCAST), tx.BAND_2GHZ, True),
            (data(), tx.BAND_5GHZ, True),
        ]
        for frame, band, expected in cases:
            w = words(tx.build_txwi(frame, band))
            fix_bit = bool(w[2] & tx.MT_TXD2_FIX_RATE)
            self.assertEqual(fix_bit, expected, (band, w[2]))
            self.assertEqual(bool(w[2] & tx.MT_TXD2_HTC_VLD), expected)
            self.assertEqual(bool(w[3] & tx.MT_TXD3_BA_DISABLE), expected)
            self.assertEqual(w[6] != 0, expected)

    def test_unfixed_2g_data_has_no_rate_fields(self):
        w = words(tx.build_txwi(data(), tx.BAND_2GHZ))
        self.assertEqual(w[6], 0)
        self.assertFalse(w[2] & tx.MT_TXD2_HTC_VLD)
        self.assertFalse(w[3] & tx.MT_TXD3_BA_DISABLE)


# ---------------------------------------------------------------------------
# 4. 端点纪律（六项差异 #3）
# ---------------------------------------------------------------------------

class TestEndpoint(unittest.TestCase):
    def test_mgmt_endpoint_hcca(self):
        self.assertEqual(tx.tx_endpoint(mgmt()), 0x09)
        self.assertEqual(tx.tx_endpoint(mgmt(subtype=0x00)), 0x09)   # assoc req

    def test_ctrl_endpoint_hcca(self):
        self.assertEqual(tx.tx_endpoint(ctrl()), 0x09)

    def test_ext_endpoint_hcca(self):
        self.assertEqual(tx.tx_endpoint(ext_frame()), 0x09)

    def test_data_endpoint_ac_be(self):
        self.assertEqual(tx.tx_endpoint(data()), 0x04)
        self.assertEqual(tx.tx_endpoint(data(qos=True)), 0x04)

    def test_queue_mapping_mgmt(self):
        self.assertEqual(tx.tx_queue(mgmt()), (0x10, 7))    # LMAC_ALTX0 / TID7

    def test_queue_mapping_data(self):
        self.assertEqual(tx.tx_queue(data()), (1, 0))       # wmm0 + lmac_mapping(AC_BE)

    def test_txd0_qidx_and_txd1_tid(self):
        for frame, band, q_idx, tid in (
            (mgmt(), tx.BAND_2GHZ, 0x10, 7),
            (data(), tx.BAND_2GHZ, 1, 0),
        ):
            w = words(tx.build_txwi(frame, band))
            self.assertEqual(fld(w[0], 25, 31), q_idx)
            self.assertEqual(fld(w[1], 20, 22), tid)


# ---------------------------------------------------------------------------
# 5. ACK 策略（六项差异 #5）
# ---------------------------------------------------------------------------

class TestAckPolicy(unittest.TestCase):
    def test_unicast_requests_ack(self):
        """单播：NO_ACK=0（硬件等 ACK）+ REM_TX_COUNT=15（硬件重传上限）。"""
        w = words(tx.build_txwi(mgmt(a1=CLI), tx.BAND_2GHZ))
        self.assertEqual(w[3] & tx.MT_TXD3_NO_ACK, 0)
        self.assertEqual(fld(w[3], 11, 15), 15)

    def test_group_uses_no_ack(self):
        """组播/广播：NO_ACK=1（无人会回 ACK），但 REM_TX_COUNT 仍是 15。"""
        for a1 in (BCAST, bytes.fromhex("01005e000001")):
            w = words(tx.build_txwi(mgmt(a1=a1), tx.BAND_2GHZ))
            self.assertTrue(w[3] & tx.MT_TXD3_NO_ACK)
            self.assertEqual(fld(w[3], 11, 15), 15)

    def test_group_data_no_ack(self):
        w = words(tx.build_txwi(data(a1=BCAST), tx.BAND_2GHZ))
        self.assertTrue(w[3] & tx.MT_TXD3_NO_ACK)

    def test_unicast_data_requests_ack(self):
        w = words(tx.build_txwi(data(a1=CLI), tx.BAND_5GHZ))
        self.assertEqual(w[3] & tx.MT_TXD3_NO_ACK, 0)

    def test_rem_tx_count_constant(self):
        """REM_TX_COUNT 在所有注入帧上恒为内核字面量 15。"""
        for frame in (mgmt(), mgmt(a1=BCAST), data(), data(a1=BCAST)):
            for band in tx.SUPPORTED_BANDS:
                w = words(tx.build_txwi(frame, band))
                self.assertEqual(fld(w[3], 11, 15), 15)


# ---------------------------------------------------------------------------
# 6. NAV/duration（六项差异 #6）与 wire 格式
# ---------------------------------------------------------------------------

class TestNavAndWire(unittest.TestCase):
    def test_auto_nav_unicast(self):
        for frame in (mgmt(), data()):
            wire, _ = tx.build_wire(frame, tx.BAND_2GHZ)
            self.assertEqual(tx.frame_duration(wire_frame(wire)), 0x013A)

    def test_auto_nav_group(self):
        for a1 in (BCAST, bytes.fromhex("333300000001")):
            wire, _ = tx.build_wire(mgmt(a1=a1), tx.BAND_2GHZ)
            self.assertEqual(tx.frame_duration(wire_frame(wire)), 0)

    def test_explicit_nav(self):
        wire, _ = tx.build_wire(mgmt(), tx.BAND_2GHZ, nav=0)
        self.assertEqual(tx.frame_duration(wire_frame(wire)), 0)
        wire, _ = tx.build_wire(mgmt(), tx.BAND_2GHZ, nav=0x1234)
        self.assertEqual(tx.frame_duration(wire_frame(wire)), 0x1234)

    def test_nav_none_preserves_caller_duration(self):
        wire, _ = tx.build_wire(mgmt(dur=0xABCD), tx.BAND_2GHZ, nav=None)
        self.assertEqual(tx.frame_duration(wire_frame(wire)), 0xABCD)

    def test_auto_nav_leaves_ctrl_frame_duration(self):
        """控制帧 duration 语义特殊（ACK=0/CTS 预留介质），auto 不猜。"""
        wire, _ = tx.build_wire(ctrl(dur=0), tx.BAND_2GHZ)
        self.assertEqual(tx.frame_duration(wire_frame(wire)), 0)

    def test_nav_invalid(self):
        with self.assertRaises(tx.TxFrameError):
            tx.build_wire(mgmt(), tx.BAND_2GHZ, nav="sometimes")
        with self.assertRaises(tx.TxFrameError):
            tx.build_wire(mgmt(), tx.BAND_2GHZ, nav=0x10000)

    def test_wire_header_tx_bytes(self):
        for body_len in (0, 1, 5):
            frame = mgmt(body=b"\x07\x00" + b"\x00" * body_len)
            wire, _ = tx.build_wire(frame, tx.BAND_5GHZ, nav=None)
            hdr = struct.unpack_from("<I", wire, 0)[0]
            self.assertEqual(fld(hdr, 0, 15), tx.TXWI_LEN + len(frame))
            self.assertEqual(fld(hdr, 16, 17), 0)       # PKT_TYPE = 0
            self.assertEqual(hdr >> 16, 0)

    def test_wire_total_length_formula(self):
        """total = round_up(4+64+len(MPDU),4) + 4（USB 尾部 pad）。"""
        for pad_len in range(4):
            frame = mgmt(body=b"\x07\x00" + b"\x00" * pad_len)
            wire, _ = tx.build_wire(frame, tx.BAND_2GHZ, nav=None)
            base = 4 + tx.TXWI_LEN + len(frame)
            expected = ((base + 3) & ~3) + 4
            self.assertEqual(len(wire), expected)
            self.assertEqual(wire[4 + tx.TXWI_LEN:4 + tx.TXWI_LEN + len(frame)], frame)

    def test_wire_tail_is_zero_padded(self):
        wire, _ = tx.build_wire(mgmt(), tx.BAND_2GHZ, nav=None)
        self.assertGreaterEqual(len(wire) - (4 + tx.TXWI_LEN + len(mgmt())), 4)
        self.assertEqual(wire[4 + tx.TXWI_LEN + len(mgmt()):], b"\x00" * (
            len(wire) - 4 - tx.TXWI_LEN - len(mgmt())))

    def test_wire_endpoint_and_txd_at_offset(self):
        frame = data()
        wire, ep = tx.build_wire(frame, tx.BAND_2GHZ, nav=None)
        self.assertEqual(ep, 0x04)
        self.assertEqual(wire[4:4 + tx.TXWI_LEN], tx.build_txwi(frame, tx.BAND_2GHZ))


# ---------------------------------------------------------------------------
# 7. 64B TXD 逐字节黄金样本 + 字段布局
# ---------------------------------------------------------------------------

class TestTxdGolden(unittest.TestCase):
    def test_txd_is_64_bytes(self):
        self.assertEqual(len(tx.build_txwi(mgmt(), tx.BAND_2GHZ)), 64)

    def test_golden_5g_unicast_deauth(self):
        """5GHz 单播 deauth（sn=7）：64B TXD 逐字节黄金样本。

        word0=0x2080005A TXD0(TX_BYTES=90,SF,ALTX0) / word1=0x80726000 /
        word2=0x8000200C(FIX_RATE,HTC,deauth subtype 0xC) /
        word3=0x90077800(SN_VALID,BA_DISABLE,SEQ=7,REM=15) /
        word6=0x004B0004(FIXED_BW,OFDM6 rate val 0x4b) / word8=0x0C
        """
        wire, ep = tx.build_wire(mgmt(), tx.BAND_5GHZ, sn=7)
        expected_txd = bytes.fromhex(
            "5a008020" "00607280" "0c200080" "00780790"
            "00000000" "00000000" "04004b00" "00000000"
            "0c000000" + "00" * 28
        )
        expected_frame = bytes.fromhex(
            "c0003a01" "020000000001" "020000000002" "020000000002" "7000" "0700"
        )
        expected = (struct.pack("<I", 64 + len(expected_frame)) + expected_txd
                    + expected_frame + b"\x00" * 6)
        self.assertEqual(len(expected_txd), 64)
        self.assertEqual(ep, 0x09)
        self.assertEqual(wire[:4], struct.pack("<I", 90))
        self.assertEqual(wire[4:68], expected_txd)
        self.assertEqual(wire[68:], expected_frame + b"\x00" * 6)
        self.assertEqual(wire, expected)

    def test_golden_2g_unicast_data(self):
        """2.4GHz 单播 data（不 fix 速率）：TXD 黄金样本，EP=0x04。"""
        wire, ep = tx.build_wire(data(), tx.BAND_2GHZ)
        expected_txd = bytes.fromhex(
            "58008002" "00600280" "20000000" "00780080"
            "00000000" "00000000" "00000000" "00000000"
            "20000000" + "00" * 28
        )
        expected_frame = bytes.fromhex(
            "08003a01" "020000000001" "020000000002" "020000000002" "0000"
        )
        self.assertEqual(ep, 0x04)
        self.assertEqual(wire[4:68], expected_txd)
        self.assertEqual(wire[68:], expected_frame + b"\x00" * 4)

    def test_golden_group_deauth_2g(self):
        """2.4GHz 广播 deauth（sn=1）：NO_ACK + duration=0 + CCK1。"""
        w = words(tx.build_txwi(bytearray_from_hex(
            "c0000000" "ffffffffffff" "020000000002" "020000000002" "1000" "0700"
        ), tx.BAND_2GHZ))
        self.assertEqual(w[0], 0x2080005A)
        self.assertEqual(w[1], 0x80726000)
        self.assertEqual(w[2], 0x8000240C)     # FIX|HTC|MULTICAST|subtype 0xC
        self.assertEqual(w[3], 0x90017801)     # SN_VALID|BA|SEQ1|REM15|NO_ACK
        self.assertEqual(w[6], 0x00000004)
        self.assertEqual(w[8], 0x0000000C)

    def test_txd0_fields(self):
        frame = mgmt()
        w = words(tx.build_txwi(frame, tx.BAND_2GHZ))
        self.assertEqual(fld(w[0], 0, 15), 64 + len(frame))   # MT_TXD0_TX_BYTES
        self.assertEqual(fld(w[0], 23, 24), 1)                 # MT_TX_TYPE_SF
        self.assertEqual(fld(w[0], 25, 31), 0x10)              # MT_LMAC_ALTX0

    def test_txd1_fields(self):
        w = words(tx.build_txwi(mgmt(), tx.BAND_2GHZ))
        self.assertTrue(w[1] & tx.MT_TXD1_LONG_FORMAT)
        self.assertEqual(fld(w[1], 0, 9), tx.WCID_GLOBAL)      # WLAN_IDX
        self.assertEqual(fld(w[1], 24, 29), 0)                 # OWN_MAC=0
        self.assertEqual(fld(w[1], 16, 17), 2)                 # MT_HDR_FORMAT_802_11
        self.assertEqual(fld(w[1], 11, 15), 12)                # hdrlen 24 / 2
        self.assertEqual(fld(w[1], 20, 22), 7)                 # TID(PSD)

    def test_txd1_wcid_override(self):
        w = words(tx.build_txwi(mgmt(), tx.BAND_2GHZ, wcid_idx=tx.WTBL_RESERVED))
        self.assertEqual(fld(w[1], 0, 9), 19)                  # MT792x_WTBL_RESERVED

    def test_txd2_frame_type_subtype(self):
        w = words(tx.build_txwi(mgmt(subtype=0x04), tx.BAND_2GHZ))   # probe req
        self.assertEqual(fld(w[2], 4, 5), FTYPE_MGMT)
        self.assertEqual(fld(w[2], 0, 3), 0x04)
        wd = words(tx.build_txwi(data(subtype=0x08, qos=True), tx.BAND_5GHZ))   # QoS data
        self.assertEqual(fld(wd[2], 4, 5), FTYPE_DATA)
        self.assertEqual(fld(wd[2], 0, 3), 0x08)

    def test_txd3_seq_and_sn_valid(self):
        frame = mgmt(seq_ctrl=(0x123 << 4) | 2)     # SN=0x123 frag=2
        w = words(tx.build_txwi(frame, tx.BAND_2GHZ))
        self.assertTrue(w[3] & tx.MT_TXD3_SN_VALID)
        self.assertEqual(fld(w[3], 16, 27), 0x123)  # IEEE80211_SEQ_TO_SN(seq_ctrl)

    def test_txd5_pid(self):
        w0 = words(tx.build_txwi(mgmt(), tx.BAND_2GHZ))
        self.assertEqual(w0[5], 0)                  # pid 0 = MT_PACKET_ID_NO_ACK
        w3 = words(tx.build_txwi(mgmt(), tx.BAND_2GHZ, pid=3))
        self.assertEqual(fld(w3[5], 0, 7), 3)
        self.assertTrue(w3[5] & tx.MT_TXD5_TX_STATUS_HOST)

    def test_txd8_type_subtype(self):
        w = words(tx.build_txwi(mgmt(subtype=0x0B), tx.BAND_2GHZ))   # auth
        self.assertEqual(fld(w[8], 4, 5), FTYPE_MGMT)
        self.assertEqual(fld(w[8], 0, 3), 0x0B)
        wd = words(tx.build_txwi(data(subtype=0x08, qos=True), tx.BAND_2GHZ))
        self.assertEqual(fld(wd[8], 4, 5), FTYPE_DATA)
        self.assertEqual(fld(wd[8], 0, 3), 0x08)

    def test_txd_spare_words_zero(self):
        w = words(tx.build_txwi(mgmt(), tx.BAND_5GHZ))
        for idx in (4, 7, 9, 10, 11, 12, 13, 14, 15):
            self.assertEqual(w[idx], 0, f"txwi[{idx}] 应为 0")

    def test_build_txwi_deterministic(self):
        frame = mgmt()
        self.assertEqual(tx.build_txwi(frame, tx.BAND_5GHZ),
                         tx.build_txwi(frame, tx.BAND_5GHZ))


def bytearray_from_hex(text):
    """十六进制串 → bytearray（stamp 类测试用）。"""
    return bytearray(bytes.fromhex(text))


# ---------------------------------------------------------------------------
# 8. 序列号盖戳（六项差异 #4）与 send 的 seq 行为
# ---------------------------------------------------------------------------

class TestSequenceStamping(unittest.TestCase):
    def setUp(self):
        tx.reset_tx_stats()
        tx.set_tx_limits(**tx.DEFAULT_TX_LIMITS)

    def tearDown(self):
        tx.reset_tx_stats()
        tx.set_tx_limits(**tx.DEFAULT_TX_LIMITS)

    def test_build_wire_sn_stamps_frame_and_txd(self):
        frame = mgmt()
        wire, _ = tx.build_wire(frame, tx.BAND_2GHZ, sn=42)
        body = wire_frame(wire)
        self.assertEqual(tx.frame_seq_number(body), 42)
        w = words(wire[4:68])
        self.assertTrue(w[3] & tx.MT_TXD3_SN_VALID)
        self.assertEqual(fld(w[3], 16, 27), 42)

    def test_build_wire_sn_rejects_ctrl(self):
        with self.assertRaises(tx.TxFrameError):
            tx.build_wire(ctrl(), tx.BAND_2GHZ, sn=1)

    def test_send_auto_increments_seq(self):
        dev = FakeDev("radio-a")
        clock = FakeClock()
        for expected in (0, 1, 2):
            sent, acked, err = tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                                       clock=clock, sleep=clock.sleep)
            self.assertEqual((sent, acked, err), (1, 0, None))
            self.assertEqual(tx.frame_seq_number(wire_frame(dev.calls[-1][1])), expected)

    def test_send_explicit_seq_then_auto_continues(self):
        dev = FakeDev("radio-a")
        clock = FakeClock()
        tx.send(dev, mgmt(), tx.BAND_2GHZ, seq=100, confirm=True,
                clock=clock, sleep=clock.sleep)
        tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True, clock=clock, sleep=clock.sleep)
        self.assertEqual(tx.frame_seq_number(wire_frame(dev.calls[0][1])), 100)
        self.assertEqual(tx.frame_seq_number(wire_frame(dev.calls[1][1])), 101)

    def test_seq_counter_is_per_device(self):
        a, b = FakeDev("radio-a"), FakeDev("radio-b")
        clock = FakeClock()
        tx.send(a, mgmt(), tx.BAND_2GHZ, confirm=True, clock=clock, sleep=clock.sleep)
        tx.send(b, mgmt(), tx.BAND_2GHZ, confirm=True, clock=clock, sleep=clock.sleep)
        tx.send(a, mgmt(), tx.BAND_2GHZ, confirm=True, clock=clock, sleep=clock.sleep)
        self.assertEqual(tx.frame_seq_number(wire_frame(a.calls[0][1])), 0)
        self.assertEqual(tx.frame_seq_number(wire_frame(b.calls[0][1])), 0)
        self.assertEqual(tx.frame_seq_number(wire_frame(a.calls[1][1])), 1)

    def test_send_ctrl_frame_no_sn_valid(self):
        """控制帧不盖 seq、TXD3 不置 SN_VALID，也不消耗 seq 计数。"""
        dev = FakeDev("radio-a")
        clock = FakeClock()
        tx.send(dev, ctrl(), tx.BAND_2GHZ, confirm=True, clock=clock, sleep=clock.sleep)
        w = words(dev.calls[-1][1][4:68])
        self.assertFalse(w[3] & tx.MT_TXD3_SN_VALID)
        tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True, clock=clock, sleep=clock.sleep)
        self.assertEqual(tx.frame_seq_number(wire_frame(dev.calls[-1][1])), 0)

    def test_send_seq_out_of_range(self):
        dev = FakeDev("radio-a")
        with self.assertRaises(tx.TxFrameError):
            tx.send(dev, mgmt(), tx.BAND_2GHZ, seq=4096, confirm=True)
        self.assertEqual(dev.calls, [])


# ---------------------------------------------------------------------------
# 9. send：确认闸门 / 传输结果 / ack_probe
# ---------------------------------------------------------------------------

class TestSend(unittest.TestCase):
    def setUp(self):
        tx.reset_tx_stats()
        tx.set_tx_limits(**tx.DEFAULT_TX_LIMITS)

    def tearDown(self):
        tx.reset_tx_stats()
        tx.set_tx_limits(**tx.DEFAULT_TX_LIMITS)

    def test_send_basic(self):
        dev = FakeDev("radio-a")
        clock = FakeClock()
        frame = mgmt()
        sent, acked, err = tx.send(dev, frame, tx.BAND_2GHZ, confirm=True,
                                   clock=clock, sleep=clock.sleep)
        self.assertEqual((sent, acked, err), (1, 0, None))
        self.assertEqual(len(dev.calls), 1)
        ep, wire = dev.calls[0]
        self.assertEqual(ep, 0x09)
        self.assertEqual(wire, tx.build_wire(frame, tx.BAND_2GHZ, sn=0)[0])

    def test_send_data_uses_ac_be_endpoint(self):
        dev = FakeDev("radio-a")
        tx.send(dev, data(), tx.BAND_5GHZ, confirm=True,
                clock=FakeClock(), sleep=lambda dt: None)
        self.assertEqual(dev.calls[0][0], 0x04)

    def test_send_requires_confirm(self):
        dev = FakeDev("radio-a")
        with self.assertRaises(tx.TransmitNotAcknowledged):
            tx.send(dev, mgmt(), tx.BAND_2GHZ)
        self.assertEqual(dev.calls, [])
        self.assertEqual(tx.tx_stats()["global"]["sent"], 0)
        self.assertEqual(tx.tx_stats()["per_dev"], {})

    def test_send_transport_failure_is_observable(self):
        dev = FakeDev("radio-a", fail_times=1)
        sent, acked, err = tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                                   clock=FakeClock(), sleep=lambda dt: None)
        self.assertEqual((sent, acked), (0, 0))
        self.assertIn("OSError", err)
        self.assertIn("bus boom", err)
        stats = tx.tx_stats()
        self.assertEqual(stats["global"]["failed"], 1)
        self.assertIn("bus boom", stats["global"]["last_err"])
        self.assertEqual(stats["per_dev"]["key:radio-a"]["failed"], 1)

    def test_send_short_write_counts_as_failure(self):
        dev = FakeDev("radio-a", short_by=3)
        sent, acked, err = tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                                   clock=FakeClock(), sleep=lambda dt: None)
        self.assertEqual(sent, 0)
        self.assertIn("短写", err)
        self.assertEqual(tx.tx_stats()["global"]["failed"], 1)

    def test_send_null_write_return_is_success(self):
        dev = NullReturnDev()
        sent, acked, err = tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                                   clock=FakeClock(), sleep=lambda dt: None)
        self.assertEqual((sent, acked, err), (1, 0, None))
        self.assertEqual(len(dev.calls), 1)

    def test_send_ack_probe_true(self):
        dev = FakeDev("radio-a")
        sent, acked, err = tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                                   ack_probe=lambda: True,
                                   clock=FakeClock(), sleep=lambda dt: None)
        self.assertEqual((sent, acked, err), (1, 1, None))
        self.assertEqual(tx.tx_stats()["global"]["acked"], 1)

    def test_send_ack_probe_false(self):
        dev = FakeDev("radio-a")
        sent, acked, err = tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                                   ack_probe=lambda: False,
                                   clock=FakeClock(), sleep=lambda dt: None)
        self.assertEqual((sent, acked, err), (1, 0, None))
        self.assertEqual(tx.tx_stats()["global"]["acked"], 0)

    def test_send_ack_probe_error(self):
        def boom():
            raise RuntimeError("no rx")
        dev = FakeDev("radio-a")
        sent, acked, err = tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                                   ack_probe=boom,
                                   clock=FakeClock(), sleep=lambda dt: None)
        self.assertEqual(sent, 1)
        self.assertEqual(acked, 0)
        self.assertIn("ack_probe", err)

    def test_send_does_not_mutate_input(self):
        dev = FakeDev("radio-a")
        frame = bytearray(mgmt())
        before = bytes(frame)
        tx.send(dev, frame, tx.BAND_2GHZ, confirm=True,
                clock=FakeClock(), sleep=lambda dt: None)
        self.assertEqual(bytes(frame), before)

    def test_send_rejects_bad_band_before_touching_dev(self):
        dev = FakeDev("radio-a")
        with self.assertRaises(tx.TxFrameError):
            tx.send(dev, mgmt(), "6GHz", confirm=True)
        self.assertEqual(dev.calls, [])

    def test_send_rejects_short_frame(self):
        dev = FakeDev("radio-a")
        with self.assertRaises(tx.TxFrameError):
            tx.send(dev, b"\xc0\x00", tx.BAND_2GHZ, confirm=True)
        self.assertEqual(dev.calls, [])

    def test_send_pid_and_wcid_passthrough(self):
        dev = FakeDev("radio-a")
        tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True, pid=3,
                wcid_idx=tx.WTBL_RESERVED, clock=FakeClock(), sleep=lambda dt: None)
        w = words(dev.calls[0][1][4:68])
        self.assertEqual(fld(w[1], 0, 9), tx.WTBL_RESERVED)
        self.assertEqual(fld(w[5], 0, 7), 3)

    def test_send_5g_unicast_data_rate(self):
        dev = FakeDev("radio-a")
        tx.send(dev, data(), tx.BAND_5GHZ, confirm=True,
                clock=FakeClock(), sleep=lambda dt: None)
        w = words(dev.calls[0][1][4:68])
        self.assertEqual(fld(w[6], 16, 29), 0x04B)    # OFDM6 rate val
        self.assertTrue(w[2] & tx.MT_TXD2_FIX_RATE)


# ---------------------------------------------------------------------------
# 10. 限速 / 熔断 / 按 dev 分组统计
# ---------------------------------------------------------------------------

class TestLimitsAndStats(unittest.TestCase):
    def setUp(self):
        tx.reset_tx_stats()
        tx.set_tx_limits(**tx.DEFAULT_TX_LIMITS)

    def tearDown(self):
        tx.reset_tx_stats()
        tx.set_tx_limits(**tx.DEFAULT_TX_LIMITS)

    def test_default_limits_shape(self):
        self.assertEqual(set(tx.DEFAULT_TX_LIMITS),
                         {"min_interval_s", "max_frames", "max_duration_s",
                          "max_consecutive_errors", "enforce"})
        self.assertTrue(tx.DEFAULT_TX_LIMITS["enforce"])

    def test_rate_limit_spaces_sends(self):
        dev = FakeDev("radio-a")
        clock = FakeClock()
        for _ in range(3):
            tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                    clock=clock, sleep=clock.sleep)
        self.assertEqual(len(clock.sleeps), 2)                  # 第 1 帧不等
        for dt in clock.sleeps:
            self.assertAlmostEqual(dt, tx.DEFAULT_TX_LIMITS["min_interval_s"], places=9)

    def test_rate_limit_disabled(self):
        dev = FakeDev("radio-a")
        clock = FakeClock()
        tx.set_tx_limits(min_interval_s=0)
        for _ in range(2):
            tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                    clock=clock, sleep=clock.sleep)
        self.assertEqual(clock.sleeps, [])

    def test_max_frames_budget(self):
        dev = FakeDev("radio-a")
        clock = FakeClock()
        tx.set_tx_limits(min_interval_s=0, max_frames=2)
        for _ in range(2):
            sent, _, _ = tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                                 clock=clock, sleep=clock.sleep)
            self.assertEqual(sent, 1)
        with self.assertRaises(tx.TxBudgetExceeded):
            tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                    clock=clock, sleep=clock.sleep)
        self.assertEqual(len(dev.calls), 2)

    def test_max_duration_budget(self):
        dev = FakeDev("radio-a")
        clock = FakeClock()
        tx.set_tx_limits(min_interval_s=0, max_duration_s=1.0)
        tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                clock=clock, sleep=clock.sleep)
        clock.t = 0.5
        tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                clock=clock, sleep=clock.sleep)
        clock.t = 1.5
        with self.assertRaises(tx.TxBudgetExceeded):
            tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                    clock=clock, sleep=clock.sleep)

    def test_circuit_breaker_opens_after_consecutive_errors(self):
        dev = FakeDev("radio-a", fail_times=10)
        clock = FakeClock()
        tx.set_tx_limits(min_interval_s=0, max_consecutive_errors=3)
        for _ in range(3):
            sent, _, err = tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                                   clock=clock, sleep=clock.sleep)
            self.assertEqual(sent, 0)
            self.assertIsNotNone(err)
        self.assertTrue(tx.tx_stats()["per_dev"]["key:radio-a"]["circuit_open"])
        with self.assertRaises(tx.TxCircuitOpen):
            tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                    clock=clock, sleep=clock.sleep)
        self.assertEqual(len(dev.calls), 0)

    def test_success_resets_consecutive_errors(self):
        dev = FakeDev("radio-a", fail_times=2)
        clock = FakeClock()
        tx.set_tx_limits(min_interval_s=0, max_consecutive_errors=3)
        for _ in range(2):
            self.assertEqual(tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                                     clock=clock, sleep=clock.sleep)[0], 0)
        self.assertEqual(tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                                 clock=clock, sleep=clock.sleep)[0], 1)
        state = tx.tx_stats()["per_dev"]["key:radio-a"]
        self.assertEqual(state["consecutive_errors"], 0)
        self.assertFalse(state["circuit_open"])
        # 再失败 2 次仍不应熔断（阈值 3，计数已归零）
        dev.fail_times = 2
        for _ in range(2):
            tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                    clock=clock, sleep=clock.sleep)
        self.assertEqual(tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                                 clock=clock, sleep=clock.sleep)[0], 1)

    def test_reset_clears_circuit(self):
        dev = FakeDev("radio-a", fail_times=5)
        clock = FakeClock()
        tx.set_tx_limits(min_interval_s=0, max_consecutive_errors=1)
        tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True, clock=clock, sleep=clock.sleep)
        with self.assertRaises(tx.TxCircuitOpen):
            tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True, clock=clock, sleep=clock.sleep)
        tx.reset_tx_stats()
        dev.fail_times = 0
        sent, _, _ = tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                             clock=FakeClock(), sleep=lambda dt: None)
        self.assertEqual(sent, 1)

    def test_enforce_false_disables_limits(self):
        dev = FakeDev("radio-a", fail_times=5)
        clock = FakeClock()
        tx.set_tx_limits(min_interval_s=10, max_frames=1, max_consecutive_errors=1,
                         enforce=False)
        # 不限速：不应 sleep
        tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True, clock=clock, sleep=clock.sleep)
        self.assertEqual(clock.sleeps, [])
        # 不熔断：连续失败后仍继续尝试
        for _ in range(3):
            sent, _, _ = tx.send(dev, mgmt(), tx.BAND_2GHZ, confirm=True,
                                 clock=clock, sleep=clock.sleep)
            self.assertEqual(sent, 0)

    def test_stats_grouped_per_dev(self):
        a, b = FakeDev("radio-a"), FakeDev("radio-b")
        clock = FakeClock()
        tx.set_tx_limits(min_interval_s=0)
        tx.send(a, mgmt(), tx.BAND_2GHZ, confirm=True, clock=clock, sleep=clock.sleep)
        tx.send(a, data(), tx.BAND_5GHZ, confirm=True, clock=clock, sleep=clock.sleep)
        tx.send(b, mgmt(), tx.BAND_2GHZ, confirm=True, clock=clock, sleep=clock.sleep)
        stats = tx.tx_stats()
        self.assertEqual(stats["global"]["sent"], 3)
        self.assertEqual(stats["global"]["devices"], 2)
        self.assertEqual(stats["per_dev"]["key:radio-a"]["sent"], 2)
        self.assertEqual(stats["per_dev"]["key:radio-b"]["sent"], 1)
        self.assertEqual(stats["per_dev"]["key:radio-a"]["per_band"],
                         {tx.BAND_2GHZ: 1, tx.BAND_5GHZ: 1})
        self.assertEqual(stats["per_dev"]["key:radio-b"]["per_band"],
                         {tx.BAND_2GHZ: 1, tx.BAND_5GHZ: 0})
        for state in stats["per_dev"].values():
            self.assertEqual(state["retries"], 0)       # P0 无 TXS 回读

    def test_reset_single_dev(self):
        a, b = FakeDev("radio-a"), FakeDev("radio-b")
        clock = FakeClock()
        tx.set_tx_limits(min_interval_s=0)
        tx.send(a, mgmt(), tx.BAND_2GHZ, confirm=True, clock=clock, sleep=clock.sleep)
        tx.send(b, mgmt(), tx.BAND_2GHZ, confirm=True, clock=clock, sleep=clock.sleep)
        tx.reset_tx_stats(a)
        stats = tx.tx_stats()
        self.assertNotIn("key:radio-a", stats["per_dev"])
        self.assertIn("key:radio-b", stats["per_dev"])
        self.assertEqual(stats["global"]["sent"], 2)    # global 是累计口径

    def test_stats_keys_include_limits(self):
        stats = tx.tx_stats()
        self.assertEqual(stats["limits"]["min_interval_s"],
                         tx.DEFAULT_TX_LIMITS["min_interval_s"])
        self.assertEqual(stats["global"]["retries"], 0)

    def test_set_tx_limits_validation(self):
        with self.assertRaises(ValueError):
            tx.set_tx_limits(min_interval_s=-1)
        with self.assertRaises(ValueError):
            tx.set_tx_limits(max_frames=-1)


class TestDevKey(unittest.TestCase):
    def test_tx_stats_key_priority(self):
        dev = FakeDev("radio-a")
        self.assertEqual(tx.dev_key(dev), "key:radio-a")

    def test_usb_serial_number(self):
        class Dev:
            tx_stats_key = None
            dev = type("USB", (), {"serial_number": "ABC123"})()

        self.assertEqual(tx.dev_key(Dev()), "usb:ABC123")

    def test_usb_vid_pid_bus_addr(self):
        usb = type("USB", (), {"idVendor": 0x0E8D, "idProduct": 0x7961,
                               "bus": 1, "address": 2})()

        class Dev:
            dev = usb

        self.assertEqual(tx.dev_key(Dev()), "usb:0e8d:7961:1:2")

    def test_fallback_object_id(self):
        class Dev:
            pass

        dev = Dev()
        self.assertEqual(tx.dev_key(dev), f"obj:{id(dev):x}")

    def test_attribute_errors_are_tolerated(self):
        class WeirdUSB:
            @property
            def serial_number(self):
                raise RuntimeError("usb backend exploded")

        class Dev:
            dev = WeirdUSB()

        self.assertTrue(tx.dev_key(Dev()).startswith("obj:"))


# ---------------------------------------------------------------------------
# 11. 输入校验 / 纯函数卫生
# ---------------------------------------------------------------------------

class TestValidation(unittest.TestCase):
    def test_reject_short_frame(self):
        with self.assertRaises(tx.TxFrameError):
            tx.build_txwi(b"\xc0\x00", tx.BAND_2GHZ)
        with self.assertRaises(tx.TxFrameError):
            tx.build_txwi(b"", tx.BAND_5GHZ)

    def test_reject_truncated_mgmt(self):
        frame = mgmt()[:20]
        with self.assertRaises(tx.TxFrameError):
            tx.build_txwi(frame, tx.BAND_2GHZ)

    def test_reject_truncated_qos_data(self):
        frame = data(subtype=0x08, qos=True)     # QoS 头要 26B
        self.assertEqual(len(frame), 26)
        with self.assertRaises(tx.TxFrameError):
            tx.build_txwi(frame[:24], tx.BAND_2GHZ)

    def test_reject_bad_wcid_pid(self):
        with self.assertRaises(tx.TxFrameError):
            tx.build_txwi(mgmt(), tx.BAND_2GHZ, wcid_idx=1024)
        with self.assertRaises(tx.TxFrameError):
            tx.build_txwi(mgmt(), tx.BAND_2GHZ, pid=256)

    def test_build_wire_does_not_mutate_caller_bytes(self):
        frame = mgmt(seq_ctrl=(7 << 4))
        before = bytes(frame)
        tx.build_wire(frame, tx.BAND_5GHZ, sn=99)
        self.assertEqual(bytes(frame), before)

    def test_build_wire_accepts_bytearray_memoryview(self):
        frame = mgmt()
        self.assertEqual(tx.build_wire(bytearray(frame), tx.BAND_2GHZ)[0],
                         tx.build_wire(memoryview(frame), tx.BAND_2GHZ)[0])

    def test_reject_non_bytes(self):
        with self.assertRaises(tx.TxFrameError):
            tx.build_txwi("c000", tx.BAND_2GHZ)

    def test_4addr_data_hdrlen_enforced(self):
        fc = (FTYPE_DATA << 2) | tx.IEEE80211_FCTL_TODS | tx.IEEE80211_FCTL_FROMDS
        good = (struct.pack("<HH", fc, 0) + CLI + AP + AP + OTHER
                + struct.pack("<H", 0))
        self.assertEqual(len(good), 30)
        tx.build_txwi(good, tx.BAND_2GHZ)                     # 30B 合法
        with self.assertRaises(tx.TxFrameError):
            tx.build_txwi(good[:24], tx.BAND_2GHZ)

    def test_module_is_stdlib_only(self):
        """纯标准库：源码的 import 语句不得出现 pyusb / usb。"""
        path = tx.__file__
        with open(path, "r", encoding="utf-8") as fh:
            source = fh.read()
        imports = [ln.strip() for ln in source.splitlines()
                   if ln.strip().startswith(("import ", "from "))]
        self.assertTrue(imports)
        for line in imports:
            self.assertNotIn("usb", line.lower(), f"第三方 import: {line}")
        self.assertFalse(hasattr(tx, "usb"))

    def test_exception_hierarchy(self):
        self.assertTrue(issubclass(tx.TxFrameError, ValueError))
        self.assertTrue(issubclass(tx.TransmitNotAcknowledged, RuntimeError))
        self.assertTrue(issubclass(tx.TxBudgetExceeded, RuntimeError))
        self.assertTrue(issubclass(tx.TxCircuitOpen, RuntimeError))


if __name__ == "__main__":
    unittest.main(verbosity=2)
