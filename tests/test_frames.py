#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_frames.py — frames.py 无硬件单元测试（逐字节黄金样本 + 往返分类）

运行：``python mmcd/test_frames.py``（纯标准库 unittest，Windows/macOS 均可）

覆盖：
  1. IE 助手逐字节黄金样本（SSID/Rates/DS/HT/VHT/ExtCap/WMM/PowerCap/TIM/CSA/RSN）
  2. TIM/DTIM 位图：按 AID 逐 bit 构造 + 反向解码逐 bit 核对（N1/N2/位图偏移规则）
  3. 全部构造器逐字节黄金样本（固定 MAC / 固定 nonce / 固定 seq）
  4. 往返：构造 → relay_core.classify_link_local() 分类正确（§四 链路本地帧）
  5. 与 lib_probe.frame_kind / addr_roles / mgmt_caps 的解析对称
  6. A3 P3 前提：DFC4 实测 AssocReq IE 逐字节 1:1 注入
  7. 边界与非法参数（值域校验、缺 src_mac、截断 IE 等）

规范依据：IEEE 802.11-2020（各用例注释标注章节）。
"""

import struct
import unittest

from mmcd.protocol import frames as fr
from mmcd.protocol import ieee80211 as lp
from mmcd.protocol import relay_core as rc


# ---------------------------------------------------------------------------
# 固定夹具（与 内部设计文档 指导文件-A3… §2.1 示例一致：真实 AP 02:00:5e:10:00:01，
# 伪 AP 02:00:5e:10:00:02，靶机 MAC 02:00:5e:10:00:03，网关 02:00:5e:10:00:05）
# ---------------------------------------------------------------------------

AP = bytes.fromhex("02005e100002")       # 伪 AP BSSID
PEER = bytes.fromhex("02005e100001")     # 真实 AP BSSID
STA = bytes.fromhex("02005e100003")      # STA / 靶机 MAC
GW = bytes.fromhex("02005e100005")       # 网关 MAC
SSID = "TEST-NET"
ANONCE = bytes(range(32))

# DFC4 实测能力集（GUIDE-A3 §2.3 表的**元素载荷**，不含 ID/Length）
DFC4_RATES_BODY = bytes.fromhex("8c129824b048606c")
DFC4_POWER_CAP_BODY = bytes.fromhex("000e")
# 表中 HT Capabilities 只给了 `a5 09 17 ff ff 00 00 …`：前 6 字节实测，
# 其余按 1SS/20MHz 典型值补 0（缺失字节 → CAL，需实机抓包核对，见交付回报）
DFC4_HT_CAP_BODY = bytes.fromhex("a50917ffff0000") + bytes(19)
DFC4_EXT_CAP_BODY = bytes.fromhex("04008880014000c00000")
DFC4_VHT_CAP_BODY = bytes.fromhex("b2018003f5ff0000f5ff0020")
DFC4_WMM_BODY = bytes.fromhex("0050f202000100")


def dfc4_cap_ies():
    """DFC4 AssocReq 的能力集元素（顺序与 §2.3 表一致，含严格 TLV 头）。"""
    return (fr.ie_rates([(6, True), 9, (12, True), 18, (24, True), 36, 48, 54])
            + fr.ie_power_cap(0, 14)
            + fr.ie_ht(DFC4_HT_CAP_BODY)
            + fr.ie_extcap(DFC4_EXT_CAP_BODY)
            + fr.ie_vht(DFC4_VHT_CAP_BODY)
            + fr.ie_wmm())


def dfc4_full_assoc_ies(ssid=SSID):
    """DFC4 AssocReq 的完整 Tagged Parameters（SSID + 能力集）。"""
    return fr.ie_ssid(ssid) + dfc4_cap_ies()


def hx(b):
    return bytes(b).hex()


def fc_of(frame):
    return struct.unpack_from("<H", frame, 0)[0]


def dur_of(frame):
    return struct.unpack_from("<H", frame, 2)[0]


def addr1(frame):
    return frame[4:10]


def addr2(frame):
    return frame[10:16]


def addr3(frame):
    return frame[16:22]


def seq_of(frame):
    return struct.unpack_from("<H", frame, 22)[0] >> 4


def body_of(frame, off=24):
    return frame[off:]


def J(*parts):
    """十六进制黄金样本拼接：bytes 自动转 hex，str 原样（便于逐字节阅读）。"""
    return "".join(p.hex() if isinstance(p, (bytes, bytearray)) else str(p) for p in parts)


def parse_tim(ie):
    """反向解码 TIM 元素 → (dtim_count, dtim_period, aid0, [aid...], pvb)。"""
    assert ie[0] == fr.EID_TIM, f"不是 TIM 元素: {hx(ie)}"
    ln = ie[1]
    assert ln == len(ie) - 2
    body = ie[2:]
    if ln == 2:                                  # S1G 形态（本项目不用）
        return body[0], body[1], 0, [], b""
    dtim_count, dtim_period, ctrl = body[0], body[1], body[2]
    aid0 = ctrl & 0x01
    offset = (ctrl >> 1) & 0x7F
    start_octet = offset * 2
    pvb = body[3:]
    aids = []
    for i, octet in enumerate(pvb):
        for bit in range(8):
            if octet & (1 << bit):
                aids.append((start_octet + i) * 8 + bit)
    return dtim_count, dtim_period, aid0, sorted(aids), pvb


# ---------------------------------------------------------------------------
# 1. 基础工具 / MAC 解析
# ---------------------------------------------------------------------------


class TestUtils(unittest.TestCase):
    def test_parse_mac_bytes_and_str(self):
        self.assertEqual(fr.parse_mac(STA), STA)
        self.assertEqual(fr.parse_mac("02:00:5e:10:00:03"), STA)
        self.assertEqual(fr.parse_mac(bytearray(STA)), STA)
        self.assertEqual(fr.parse_mac(memoryview(STA)), STA)

    def test_parse_mac_invalid(self):
        with self.assertRaises(ValueError):
            fr.parse_mac(b"\x00" * 5)
        with self.assertRaises(ValueError):
            fr.parse_mac("02:00:5e")
        with self.assertRaises(ValueError):
            fr.parse_mac("zz:f9:e4:e2:df:c4")
        with self.assertRaises(TypeError):
            fr.parse_mac(123)

    def test_mac_str(self):
        self.assertEqual(fr.mac_str(STA), "02:00:5e:10:00:03")

    def test_iter_ies_roundtrip(self):
        blob = fr.ie_ssid(SSID) + fr.ie_ds(36) + fr.ie_wmm()
        elems = fr.iter_ies(blob)
        self.assertEqual([eid for eid, _ in elems], [0, 3, 221])
        self.assertEqual(b"".join(bytes((eid, len(b))) + b for eid, b in elems), blob)
        self.assertEqual(fr.find_ie(blob, 3), fr.ie_ds(36))
        self.assertIsNone(fr.find_ie(blob, 99))
        self.assertTrue(fr.has_ie(blob, 221))
        self.assertFalse(fr.has_ie(blob, 48))

    def test_iter_ies_rejects_truncated(self):
        with self.assertRaises(ValueError):
            fr.iter_ies(b"\x00\x05ab")           # 声明 5 字节只有 2
        with self.assertRaises(ValueError):
            fr.iter_ies(b"\x00")                 # 孤立字节


# ---------------------------------------------------------------------------
# 2. IE 助手（逐字节黄金样本）
# ---------------------------------------------------------------------------


class TestIEBuilders(unittest.TestCase):
    def test_ie_ssid(self):
        self.assertEqual(hx(fr.ie_ssid(SSID)), "0008" + SSID.encode().hex())
        self.assertEqual(hx(fr.ie_ssid(b"")), "0000")            # 隐藏 SSID
        self.assertEqual(hx(fr.ie_ssid("")), "0000")
        with self.assertRaises(ValueError):
            fr.ie_ssid("x" * 33)

    def test_ie_rates_5ghz_dfc4(self):
        """5GHz 默认速率集与 DFC4 实测 SupportedRates 逐字节一致（GUIDE §2.3）。"""
        ie = fr.ie_rates([(6, True), 9, (12, True), 18, (24, True), 36, 48, 54])
        self.assertEqual(hx(ie), "0108" + DFC4_RATES_BODY.hex())

    def test_ie_rates_24ghz_split(self):
        """12 个速率：前 8 → Supported Rates(1)，其余 → Extended(50)（802.11-2020 §9.4.2）。"""
        rates = [(1, True), (2, True), (5.5, True), (11, True), 6, 9, 12, 18,
                 24, 36, 48, 54]
        ie = fr.ie_rates(rates)
        self.assertEqual(hx(ie), "0108" + "82848b960c121824" + "3204" + "3048606c")

    def test_ie_rates_basic_bit(self):
        """basic 位 = 0x80；1Mbps = 0x82，6Mbps basic = 0x8c（802.11-2020 §9.4.2）。"""
        self.assertEqual(hx(fr.ie_rates([(1, True)])), "0101" + "82")
        self.assertEqual(hx(fr.ie_rates([6])), "0101" + "0c")
        self.assertEqual(hx(fr.ie_rates([(6, True)])), "0101" + "8c")

    def test_ie_rates_invalid(self):
        with self.assertRaises(ValueError):
            fr.ie_rates([7])                      # 非标准速率
        with self.assertRaises(ValueError):
            fr.ie_rates([1] * 17)                 # 超过 16 个

    def test_ie_ext_rates(self):
        self.assertEqual(hx(fr.ie_ext_rates([24, 36])), "3202" + "3048")
        with self.assertRaises(ValueError):
            fr.ie_ext_rates([])

    def test_ie_ds(self):
        self.assertEqual(hx(fr.ie_ds(36)), "030124")
        self.assertEqual(hx(fr.ie_ds(6)), "030106")
        with self.assertRaises(ValueError):
            fr.ie_ds(0)
        with self.assertRaises(ValueError):
            fr.ie_ds(300)

    def test_ie_ht(self):
        self.assertEqual(hx(fr.ie_ht(DFC4_HT_CAP_BODY)),
                         "2d1a" + DFC4_HT_CAP_BODY.hex())
        with self.assertRaises(ValueError):
            fr.ie_ht(bytes(25))

    def test_ie_vht(self):
        self.assertEqual(hx(fr.ie_vht(DFC4_VHT_CAP_BODY)),
                         "bf0c" + DFC4_VHT_CAP_BODY.hex())
        with self.assertRaises(ValueError):
            fr.ie_vht(bytes(8))

    def test_ie_extcap(self):
        self.assertEqual(hx(fr.ie_extcap(DFC4_EXT_CAP_BODY)),
                         "7f0a" + DFC4_EXT_CAP_BODY.hex())
        with self.assertRaises(ValueError):
            fr.ie_extcap(b"")

    def test_ie_wmm(self):
        self.assertEqual(hx(fr.ie_wmm()), "dd070050f202000100")
        self.assertEqual(hx(fr.ie_wmm(qos_info=0x80)), "dd070050f202000180")

    def test_ie_power_cap(self):
        self.assertEqual(hx(fr.ie_power_cap(0, 14)), "2102" + "000e")
        # int8 有符号：-10 dBm = 0xf6
        self.assertEqual(hx(fr.ie_power_cap(-10, 20)), "2102" + "f614")
        with self.assertRaises(ValueError):
            fr.ie_power_cap(-200, 10)
        with self.assertRaises(ValueError):
            fr.ie_power_cap(0, 200)

    def test_ie_csa(self):
        self.assertEqual(hx(fr.ie_csa(1, 11, 5)), "2503" + "010b05")
        self.assertEqual(hx(fr.ie_csa(0, 36, 0)), "2503" + "002400")
        with self.assertRaises(ValueError):
            fr.ie_csa(2, 36, 1)

    def test_ie_rsn_default_psk_ccmp(self):
        """WPA2-PSK/CCMP 最小 RSNE（EID 48，802.11-2020 §9.4.2）。"""
        ie = fr.ie_rsn()
        self.assertEqual(hx(ie), "3014"
                         "0100"                    # version 1
                         "000fac04"                # group: CCMP
                         "0100" "000fac04"         # pairwise count 1 + CCMP
                         "0100" "000fac02"         # AKM count 1 + PSK
                         "0000")                   # RSN capabilities

    def test_ie_rsn_mfp_and_pmkid(self):
        ie = fr.ie_rsn(pairwise_ciphers=(4,), akm_suites=(8,), capabilities=0x00C0,
                       pmkids=[bytes(16)])
        self.assertEqual(ie[0], fr.EID_RSN)
        # body = version2 + group4 + paircount2+4 + akmcount2+4 + caps2 + pmkidcount2+16 = 36
        self.assertEqual(ie[1], 36 + 2)
        self.assertEqual(ie[-16:], bytes(16))
        # IE 偏移：eid(0) len(1) body 从 2 起 → caps@20、PMKID Count@22
        self.assertEqual(struct.unpack_from("<H", ie, 20)[0], 0x00C0)   # RSN Capabilities
        self.assertEqual(struct.unpack_from("<H", ie, 22)[0], 1)        # PMKID Count

    def test_ie_vendor(self):
        self.assertEqual(hx(fr.ie_vendor(b"\x00\x50\xf2", b"\x02\x01")),
                         "dd050050f20201")
        with self.assertRaises(ValueError):
            fr.ie_vendor(b"\x00\x50", b"")

    def test_ie_ht_op(self):
        ie = fr.ie_ht_op(36, secondary_offset=1, sta_width=1)
        self.assertEqual(ie[0], fr.EID_HT_OP)
        self.assertEqual(ie[1], 22)
        self.assertEqual(hx(ie[2:8]), "2405000000" + "00")
        self.assertEqual(ie[8:], b"\xff\x00" + bytes(14))

    def test_ie_vht_op(self):
        ie = fr.ie_vht_op(width=1, center_seg0=42, center_seg1=0, basic_mcs_nss=0xFFFC)
        self.assertEqual(hx(ie), "c005" + "012a00" + "fcff")

    def test_ie_length_overflow_rejected(self):
        with self.assertRaises(ValueError):
            fr.ie_extcap(bytes(256))


# ---------------------------------------------------------------------------
# 3. TIM / DTIM 位图（逐 bit 验证）
# ---------------------------------------------------------------------------


class TestTim(unittest.TestCase):
    def test_empty_tim(self):
        self.assertEqual(hx(fr.ie_tim()), "0504" + "00010000")

    def test_single_aid_golden(self):
        """AID 1 → 虚拟位图 octet0 bit1 = 0x02（位号 N = AID N，802.11-2020 §9.4.2.5.1）。"""
        self.assertEqual(hx(fr.ie_tim((1,))), "0504" + "00010002")

    def test_aid17_offset_rule(self):
        """AID 17 在 octet2 → N1 = 2（向下取偶）→ Bitmap Offset = 1。"""
        self.assertEqual(hx(fr.ie_tim((17,))), "0504" + "00010202")

    def test_aid2007_max(self):
        """最大 AID 2007 → octet250 bit7 = 0x80，offset = 125（N1=250 偶数）。"""
        self.assertEqual(hx(fr.ie_tim((2007,))), "0504" + "0001fa80")

    def test_multi_aid_span(self):
        """AID 1 与 64 → N1=0、N2=8、PVB 9 字节（中间补 0）。"""
        ie = fr.ie_tim((1, 64))
        self.assertEqual(ie[1], 12)              # 3 + 9
        self.assertEqual(ie[2:4], bytes((0, 1)))   # DTIM Count/Period
        self.assertEqual(ie[4], 0x00)              # Bitmap Control：offset 0
        self.assertEqual(ie[5], 0x02)              # AID 1 = octet0 bit1
        self.assertEqual(ie[5:14], b"\x02" + bytes(7) + b"\x01")  # AID 64 = octet8 bit0

    def test_minimal_span_n2(self):
        """(1, 9)：N1=0、N2=1 → PVB 2 字节，不得多带 octet2。"""
        ie = fr.ie_tim((1, 9))
        self.assertEqual(ie[1], 5)
        self.assertEqual(ie[3:], bytes((1, 0x00, 0x02, 0x02)))

    def test_bitmap_decode_all_aids(self):
        """构造 → 反向解码：AID 1-40 与若干大 AID 逐 bit 一致（往返）。"""
        cases = [tuple(range(1, 41)), (1, 64, 2007), (17, 33, 65), (777,), (2, 4, 8, 16)]
        for aids in cases:
            ie = fr.ie_tim(aids)
            dtim_count, dtim_period, aid0, decoded, pvb = parse_tim(ie)
            self.assertEqual(decoded, sorted(set(aids)), f"aids={aids} ie={hx(ie)}")
            self.assertEqual((dtim_count, dtim_period, aid0), (0, 1, 0))
            self.assertEqual(len(pvb), ie[1] - 3)

    def test_bitmap_offset_always_even(self):
        """Bitmap Control 的 Bitmap Offset 由 N1/2 得来 ⇒ ctrl 低 8 位（除 AID0）必为偶数。"""
        for aids in [(9,), (10,), (16,), (25,), (26,), (100,), (2007,)]:
            ie = fr.ie_tim(aids)
            ctrl = ie[4]
            self.assertEqual(ctrl & 0x01, 0)
            self.assertEqual(ctrl & 0xFE, (ctrl >> 1) << 1)

    def test_dtim_count_period(self):
        ie = fr.ie_tim((1,), dtim_count=2, dtim_period=3)
        self.assertEqual(ie[2], 2)
        self.assertEqual(ie[3], 3)
        self.assertEqual(parse_tim(ie)[:2], (2, 3))
        with self.assertRaises(ValueError):
            fr.ie_tim((1,), dtim_count=3, dtim_period=3)   # count 必须 < period
        with self.assertRaises(ValueError):
            fr.ie_tim((1,), dtim_period=0)

    def test_aid0_multicast_indication(self):
        """AID0 位只在 DTIM（count=0）且 aid0=True 时置位。"""
        self.assertEqual(fr.ie_tim((1,), 0, 1, aid0=True)[4] & 0x01, 1)
        self.assertEqual(fr.ie_tim((1,), 1, 2, aid0=True)[4] & 0x01, 0)   # 非 DTIM
        self.assertEqual(fr.ie_tim((1,), 0, 1, aid0=False)[4] & 0x01, 0)

    def test_aid_range_validation(self):
        with self.assertRaises(ValueError):
            fr.ie_tim((0,))                        # AID 0 只能走 aid0 参数
        with self.assertRaises(ValueError):
            fr.ie_tim((2008,))

    def test_aids_duplicates_and_order(self):
        self.assertEqual(hx(fr.ie_tim((9, 1, 1))), hx(fr.ie_tim((1, 9))))


# ---------------------------------------------------------------------------
# 4. beacon / csa_beacon
# ---------------------------------------------------------------------------


class TestBeacon(unittest.TestCase):
    def test_beacon_5ghz_golden(self):
        """[黄金样本] 5GHz 最小合法信标（规范字段位置见 802.11-2020 §9.3.3.2）。"""
        f = fr.beacon(SSID, AP, 36)
        expected = (
            "80000000"                          # FC=0x0080, Duration=0
            + "ffffffffffff"                    # A1 广播
            + AP.hex() + AP.hex()               # A2/A3 = BSSID
            + "0000"                            # SeqCtl
            + "0000000000000000"                # Timestamp
            + "6400"                            # Beacon Interval = 100 TU
            + "0101"                            # Capability: ESS+频谱管理
            + "0008" + SSID.encode().hex()      # SSID
            + "0108" + DFC4_RATES_BODY.hex()    # 5GHz 速率集
            + "030124"                          # DS = ch36
            + "050400010000")                   # TIM 空
        self.assertEqual(hx(f), expected)
        self.assertEqual(len(f), 65)

    def test_beacon_24ghz_golden(self):
        """2.4GHz：Capability 无频谱管理位，速率集带 Extended Rates IE。"""
        f = fr.beacon(SSID, AP, 6)
        expected = (
            "80000000ffffffffffff" + AP.hex() + AP.hex() + "0000"
            + "0000000000000000" + "6400" + "0100"
            + "0008" + SSID.encode().hex()
            + "0108" + "82848b960c121824"
            + "3204" + "3048606c"
            + "030106"
            + "050400010000")
        self.assertEqual(hx(f), expected)

    def test_beacon_fixed_field_offsets(self):
        f = fr.beacon(SSID, AP, 149, interval_tu=200, tsf=0x0102030405060708)
        self.assertEqual(fc_of(f), 0x0080)
        self.assertEqual(dur_of(f), 0)                        # 广播
        self.assertEqual(addr1(f), b"\xff" * 6)
        self.assertEqual(addr2(f), AP)
        self.assertEqual(addr3(f), AP)
        self.assertEqual(struct.unpack_from("<Q", f, 24)[0], 0x0102030405060708)
        self.assertEqual(struct.unpack_from("<H", f, 32)[0], 200)
        self.assertEqual(struct.unpack_from("<H", f, 34)[0], 0x0101)

    def test_beacon_ie_order_and_parse(self):
        """信标 IE 顺序 SSID/Rates/DS/TIM 且可被通用 IE 遍历器解析。"""
        f = fr.beacon(SSID, AP, 36)
        elems = fr.iter_ies(f[36:])
        self.assertEqual([eid for eid, _ in elems], [0, 1, 3, 5])
        self.assertEqual(elems[0][1], SSID.encode())
        self.assertEqual(elems[2][1], b"\x24")

    def test_beacon_tim_aids_bitmap(self):
        """tim_aids=(1,) ⇒ TIM 位图 bit1 置位；逐 bit 反解。"""
        f = fr.beacon(SSID, AP, 36, tim_aids=(1,))
        tim = fr.find_ie(f[36:], fr.EID_TIM)
        self.assertEqual(parse_tim(tim)[3], [1])
        f = fr.beacon(SSID, AP, 36, tim_aids=(1, 9, 64))
        tim = fr.find_ie(f[36:], fr.EID_TIM)
        self.assertEqual(parse_tim(tim)[3], [1, 9, 64])

    def test_beacon_tim_aid0_extension(self):
        """AID0（组播缓冲）指示位扩展参数：只在 DTIM 帧置位。"""
        f = fr.beacon(SSID, AP, 36, tim_aids=(1,), tim_aid0=True)
        tim = fr.find_ie(f[36:], fr.EID_TIM)
        self.assertEqual(parse_tim(tim)[2], 1)               # aid0 = 1
        f = fr.beacon(SSID, AP, 36, tim_aids=(1,), tim_aid0=True,
                      dtim_period=2, dtim_count=1)
        tim = fr.find_ie(f[36:], fr.EID_TIM)
        self.assertEqual(parse_tim(tim)[2], 0)               # 非 DTIM 不置位

    def test_beacon_rates_override(self):
        """rates 显式覆盖优先级最高（克隆真实 AP 的速率集）。"""
        rates = fr.ie_rates([(6, True), 9, (12, True), 18])
        f = fr.beacon(SSID, AP, 36, rates=rates)
        self.assertEqual(fr.find_ie(f[36:], fr.EID_SUPP_RATES),
                         fr.ie_rates([(6, True), 9, (12, True), 18]))
        with self.assertRaises(ValueError):
            fr.beacon(SSID, AP, 36, rates=b"")

    def test_beacon_dtim(self):
        f = fr.beacon(SSID, AP, 36, tim_aids=(3,), dtim_period=2, dtim_count=1)
        tim = fr.find_ie(f[36:], fr.EID_TIM)
        self.assertEqual(parse_tim(tim)[:2], (1, 2))

    def test_beacon_ies_injection_verbatim(self):
        """注入的 HT/VHT/ExtCap/WMM 原样追加在强制 IE 之后。"""
        extra = (fr.ie_ht(DFC4_HT_CAP_BODY) + fr.ie_extcap(DFC4_EXT_CAP_BODY)
                 + fr.ie_vht(DFC4_VHT_CAP_BODY) + fr.ie_wmm())
        f = fr.beacon(SSID, AP, 36, ies=extra)
        self.assertTrue(f.endswith(extra))
        eids = [eid for eid, _ in fr.iter_ies(f[36:])]
        self.assertEqual(eids, [0, 1, 3, 5, 45, 127, 191, 221])

    def test_beacon_injected_rates_override(self):
        """注入 Supported Rates 时替换默认速率集（克隆真实 AP 用）。"""
        rates = fr.ie_rates([(1, True), (2, True), 5.5, 11])
        f = fr.beacon(SSID, AP, 36, ies=rates)
        eids = [eid for eid, _ in fr.iter_ies(f[36:])]
        self.assertEqual(eids, [0, 1, 3, 5])
        self.assertEqual(fr.find_ie(f[36:], fr.EID_SUPP_RATES), rates)

    def test_beacon_owned_ies_not_duplicated(self):
        """注入中的 SSID/DS/TIM 被接管，不得产生重复 IE（802.11-2020 §9.4.2 IE 唯一性）。"""
        injected = (fr.ie_ssid("OTHER") + fr.ie_ds(1)
                    + fr.ie_tim((5,)) + fr.ie_ht(DFC4_HT_CAP_BODY))
        f = fr.beacon(SSID, AP, 36, ies=injected)
        elems = fr.iter_ies(f[36:])
        self.assertEqual([eid for eid, _ in elems], [0, 1, 3, 5, 45])
        self.assertEqual(elems[0][1], SSID.encode())     # 参数优先级
        self.assertEqual(elems[2][1], b"\x24")
        self.assertEqual(elems[3][1], bytes((0, 1, 0, 0)))  # 空 TIM（非注入的 (5,)）

    def test_beacon_privacy_auto_from_rsn(self):
        """注入 RSNE ⇒ Capability Privacy 位置 1（802.11-2020 §9.4.1 固定字段）。"""
        rsn = fr.ie_rsn()
        f = fr.beacon(SSID, AP, 36, ies=rsn)
        self.assertEqual(struct.unpack_from("<H", f, 34)[0], 0x0111)
        f = fr.beacon(SSID, AP, 36, ies=rsn, privacy=False)
        self.assertEqual(struct.unpack_from("<H", f, 34)[0], 0x0101)

    def test_beacon_capability_override(self):
        f = fr.beacon(SSID, AP, 36, capability=0x0431)
        self.assertEqual(struct.unpack_from("<H", f, 34)[0], 0x0431)

    def test_beacon_param_validation(self):
        for bad in (0, 15, 30, 197):
            with self.assertRaises(ValueError):
                fr.beacon(SSID, AP, bad)
        with self.assertRaises(ValueError):
            fr.beacon(SSID, AP, 36, width=30)
        with self.assertRaises(ValueError):
            fr.beacon(SSID, AP, 36, interval_tu=0)
        with self.assertRaises(ValueError):
            fr.beacon(SSID, AP, 36, tsf=-1)

    def test_beacon_classification_none(self):
        """信标不属于 GUIDE §四 链路本地终止类 → classify 返回 None。"""
        self.assertIsNone(rc.classify_link_local(fr.beacon(SSID, AP, 36)))
        self.assertEqual(rc.kind(fr.beacon(SSID, AP, 36)), (0, 8, False, False))


class TestCsaBeacon(unittest.TestCase):
    def test_csa_beacon_golden(self):
        """[黄金样本] CSA 元素尾附：25 03 <mode> <new_ch> <count>（§9.4.2.18）。"""
        f = fr.csa_beacon(AP, SSID, 6, switch_mode=1, switch_count=5, channel=36)
        self.assertEqual(len(f), 70)
        self.assertEqual(hx(f), hx(fr.beacon(SSID, AP, 36)) + "2503010605")

    def test_csa_ds_kept_on_current_channel(self):
        """CSA 只通告新信道；DS 元素仍必须是**当前**信道。"""
        f = fr.csa_beacon(AP, SSID, 6, channel=36)
        self.assertEqual(fr.find_ie(f[36:], fr.EID_DS), fr.ie_ds(36))
        self.assertEqual(fr.find_ie(f[36:], fr.EID_CSA), fr.ie_csa(1, 6, 1))

    def test_csa_without_channel_omits_ds(self):
        """channel=None → 不生成 DS 元素；速率集按 new_channel 的频段推断。"""
        f = fr.csa_beacon(AP, SSID, 6)                    # 2.4GHz 目标
        elems = fr.iter_ies(f[36:])
        self.assertNotIn(fr.EID_DS, [eid for eid, _ in elems])
        self.assertEqual(fr.find_ie(f[36:], fr.EID_SUPP_RATES),
                         fr.ie_rates([(1, True), (2, True), (5.5, True), (11, True),
                                      6, 9, 12, 18]))
        f = fr.csa_beacon(AP, SSID, 36)                   # 5GHz 目标
        self.assertEqual(fr.find_ie(f[36:], fr.EID_SUPP_RATES),
                         fr.ie_rates([(6, True), 9, (12, True), 18, (24, True),
                                      36, 48, 54]))

    def test_csa_mode0_count0(self):
        f = fr.csa_beacon(AP, SSID, 11, switch_mode=0, switch_count=0, channel=1)
        self.assertEqual(fr.find_ie(f[36:], fr.EID_CSA), fr.ie_csa(0, 11, 0))

    def test_csa_tim_and_ies(self):
        f = fr.csa_beacon(AP, SSID, 6, channel=36, tim_aids=(1,),
                          ies=fr.ie_ht(DFC4_HT_CAP_BODY))
        tim = fr.find_ie(f[36:], fr.EID_TIM)
        self.assertEqual(parse_tim(tim)[3], [1])
        self.assertEqual(fr.find_ie(f[36:], fr.EID_HT_CAP), fr.ie_ht(DFC4_HT_CAP_BODY))

    def test_csa_invalid(self):
        with self.assertRaises(ValueError):
            fr.csa_beacon(AP, SSID, 6, switch_mode=2)
        with self.assertRaises(ValueError):
            fr.csa_beacon(AP, SSID, 999)

    def test_csa_classification_none(self):
        self.assertIsNone(rc.classify_link_local(fr.csa_beacon(AP, SSID, 6)))


# ---------------------------------------------------------------------------
# 5. deauth / disassoc / deauth_pair
# ---------------------------------------------------------------------------


class TestDeauthDisassoc(unittest.TestCase):
    def test_deauth_golden_ap_to_sta(self):
        """[黄金样本] 802.11-2020 §9.3.3：FC=0xC0，A1=ra A2=bssid A3=bssid。"""
        f = fr.deauth(AP, STA, reason=7)
        self.assertEqual(hx(f), J("c000", "3a01", STA, AP, AP, "0000", "0700"))
        self.assertEqual(len(f), 26)

    def test_disassoc_golden(self):
        """[黄金样本] §9.3.3：FC=0xA0，默认原因码 8。"""
        f = fr.disassoc(AP, STA)
        self.assertEqual(hx(f), J("a000", "3a01", STA, AP, AP, "0000", "0800"))

    def test_reason_codes(self):
        for reason in (1, 2, 3, 4, 6, 7, 8, 15, 65535):
            f = fr.deauth(AP, STA, reason=reason)
            self.assertEqual(struct.unpack_from("<H", f, 24)[0], reason)
        with self.assertRaises(ValueError):
            fr.deauth(AP, STA, reason=65536)

    def test_src_mac_forged(self):
        """src_mac 给定 ⇒ a2=src_mac、a1 仍为 ra、a3=BSSID。"""
        forged = bytes.fromhex("001122334455")
        f = fr.deauth(AP, STA, src_mac=forged)
        self.assertEqual(addr1(f), STA)
        self.assertEqual(addr2(f), forged)
        self.assertEqual(addr3(f), AP)

    def test_broadcast_ra_duration_zero(self):
        """组播/广播 ra ⇒ Duration=0（L0-接口规格 §3 "NAV 按目的自动填充"）。"""
        f = fr.deauth(AP, b"\xff" * 6)
        self.assertEqual(dur_of(f), 0)
        self.assertEqual(addr1(f), b"\xff" * 6)
        f = fr.disassoc(AP, b"\x01\x00\x5e\x00\x00\x01")
        self.assertEqual(dur_of(f), 0)

    def test_deauth_pair_both_directions(self):
        """(AP→STA, STA→AP)：地址角色互为镜像；官方口径见 L0 §3。"""
        ap_to_sta, sta_to_ap = fr.deauth_pair(AP, STA, reason=3)
        self.assertEqual((addr1(ap_to_sta), addr2(ap_to_sta), addr3(ap_to_sta)),
                         (STA, AP, AP))
        self.assertEqual((addr1(sta_to_ap), addr2(sta_to_ap), addr3(sta_to_ap)),
                         (AP, STA, AP))
        self.assertEqual(ap_to_sta[24:], b"\x03\x00")
        self.assertEqual(sta_to_ap[24:], b"\x03\x00")
        self.assertEqual(dur_of(sta_to_ap), fr.NAV_UNICAST)

    def test_deauth_pair_rejects_group_ra(self):
        with self.assertRaises(ValueError):
            fr.deauth_pair(AP, b"\xff" * 6)

    def test_classification(self):
        self.assertEqual(rc.classify_link_local(fr.deauth(AP, STA)), "deauth")
        self.assertEqual(rc.classify_link_local(fr.disassoc(AP, STA)), "disassoc")
        for f in fr.deauth_pair(AP, STA):
            self.assertEqual(rc.classify_link_local(f), "deauth")

    def test_addr_roles_symmetry(self):
        """与 lib_probe.addr_roles 的 (ta, ra, addr3) 约定对称。"""
        ta, ra, a3 = lp.addr_roles(fr.deauth(AP, STA))
        self.assertEqual((ta, ra, a3),
                         (fr.mac_str(AP), fr.mac_str(STA), fr.mac_str(AP)))


# ---------------------------------------------------------------------------
# 6. auth_resp / auth_req / assoc_resp / reassoc_resp
# ---------------------------------------------------------------------------


class TestAuth(unittest.TestCase):
    def test_auth_resp_golden(self):
        """[黄金样本] §9.3.3：算法 0 / 事务序号 2 / 状态 0。"""
        f = fr.auth_resp(AP, STA)
        self.assertEqual(hx(f), J("b000", "3a01", STA, AP, AP, "0000", "000002000000"))

    def test_auth_resp_params(self):
        f = fr.auth_resp(AP, STA, seq=2, status=1, algo=fr.AUTH_ALGO_SHARED_KEY)
        self.assertEqual(struct.unpack_from("<HHH", f, 24), (1, 2, 1))

    def test_auth_resp_challenge(self):
        """共享密钥认证：Challenge Text IE（EID 16）追加在帧体尾。"""
        challenge = bytes.fromhex("11223344556677889900aabbccddeeff")
        f = fr.auth_resp(AP, STA, algo=fr.AUTH_ALGO_SHARED_KEY, challenge=challenge)
        self.assertEqual(body_of(f), struct.pack("<HHH", 1, 2, 0)
                         + bytes((fr.EID_CHALLENGE, len(challenge))) + challenge)

    def test_auth_req_golden(self):
        """[黄金样本] STA→AP：a1=BSSID, a2=src_mac, a3=BSSID，事务序号 1。"""
        f = fr.auth_req(PEER, SSID, src_mac=STA)
        self.assertEqual(hx(f), J("b000", "3a01", PEER, STA, PEER, "0000", "000001000000"))

    def test_auth_req_requires_src_mac(self):
        with self.assertRaises(ValueError):
            fr.auth_req(PEER, SSID)

    def test_auth_req_ssid_not_in_frame(self):
        """开放系统认证帧不含 SSID（ssid 参数只为调用形式对称）。"""
        self.assertEqual(fr.auth_req(PEER, "AAA", src_mac=STA),
                         fr.auth_req(PEER, "BBB", src_mac=STA))
        self.assertNotIn(b"AAA", fr.auth_req(PEER, "AAA", src_mac=STA))

    def test_auth_classification(self):
        self.assertEqual(rc.classify_link_local(fr.auth_resp(AP, STA)), "auth")
        self.assertEqual(rc.classify_link_local(fr.auth_req(PEER, SSID, src_mac=STA)), "auth")


class TestAssocResp(unittest.TestCase):
    def test_assoc_resp_golden(self):
        """[黄金样本] §9.3.3：Capability/Status/AID(bit14-15=1) + 最小速率集。"""
        f = fr.assoc_resp(AP, STA)
        self.assertEqual(hx(f), J("1000", "3a01", STA, AP, AP, "0000",
                                  "0101",        # Capability: ESS+频谱管理
                                  "0000",        # Status: success
                                  "01c0",        # AID=1 | 0xC000
                                  "0108", DFC4_RATES_BODY))

    def test_aid_encoding(self):
        """AID 字段 bit14-15 必须置 1（802.11-2020 §9.4.1.8）。"""
        for aid in (1, 2, 100, 2007):
            f = fr.assoc_resp(AP, STA, aid=aid)
            raw = struct.unpack_from("<H", f, 28)[0]
            self.assertEqual(raw & 0xC000, 0xC000)
            self.assertEqual(raw & 0x3FFF, aid)
        with self.assertRaises(ValueError):
            fr.assoc_resp(AP, STA, aid=0)
        with self.assertRaises(ValueError):
            fr.assoc_resp(AP, STA, aid=2008)

    def test_status_and_capability(self):
        f = fr.assoc_resp(AP, STA, status=17, capability=0x0431)
        self.assertEqual(struct.unpack_from("<HH", f, 24), (0x0431, 17))

    def test_assoc_resp_ies_full_injection(self):
        """ies 非 None ⇒ 完整 IE 集原样使用（回放真实 AP 应答能力集）。"""
        ies = dfc4_cap_ies()
        f = fr.assoc_resp(AP, STA, ies=ies)
        self.assertTrue(f.endswith(ies))
        self.assertEqual(body_of(f), struct.pack("<HHH", 0x0101, 0, 0xC001) + ies)

    def test_assoc_resp_privacy_auto(self):
        f = fr.assoc_resp(AP, STA, ies=fr.ie_rsn() + fr.ie_rates([(6, True), 9]))
        self.assertEqual(struct.unpack_from("<H", f, 24)[0], 0x0111)
        f = fr.assoc_resp(AP, STA, ies=fr.ie_rsn(), capability=0x0001)
        self.assertEqual(struct.unpack_from("<H", f, 24)[0], 0x0001)

    def test_assoc_resp_minimal_band(self):
        f5 = fr.assoc_resp(AP, STA)                     # 默认 5GHz
        f24 = fr.assoc_resp(AP, STA, band="2.4GHz")
        self.assertEqual(struct.unpack_from("<H", f5, 24)[0], 0x0101)
        self.assertEqual(struct.unpack_from("<H", f24, 24)[0], 0x0001)
        self.assertEqual(f5[-10:], fr.ie_rates([(6, True), 9, (12, True), 18,
                                                (24, True), 36, 48, 54]))
        self.assertEqual(f24[-16:], fr.ie_rates([(1, True), (2, True), (5.5, True),
                                                 (11, True), 6, 9, 12, 18, 24, 36, 48, 54]))
        with self.assertRaises(ValueError):
            fr.assoc_resp(AP, STA, band="6GHz")

    def test_reassoc_resp_golden_and_isomorphism(self):
        """[黄金样本] ReassocResp（子类型 3）与 AssocResp 逐字节同构，仅 FC 不同。"""
        ar = fr.assoc_resp(AP, STA)
        rr = fr.reassoc_resp(AP, STA)
        self.assertEqual(fc_of(rr), 0x0030)
        self.assertEqual(rr[2:], ar[2:])
        self.assertEqual(hx(rr), J("3000", "3a01", STA, AP, AP, "0000",
                                   "0101", "0000", "01c0", "0108", DFC4_RATES_BODY))

    def test_assoc_resp_classification(self):
        self.assertEqual(rc.classify_link_local(fr.assoc_resp(AP, STA)), "assoc")
        self.assertEqual(rc.classify_link_local(fr.reassoc_resp(AP, STA)), "reassoc")


# ---------------------------------------------------------------------------
# 7. A3 P3 前提：STA 侧 AssocReq 与 DFC4 能力集 1:1 注入
# ---------------------------------------------------------------------------


class TestAssocReqDfc4(unittest.TestCase):
    def test_assoc_req_minimal_golden(self):
        """[黄金样本] 802.11-2020 §9.3.3：Capability + Listen Interval + SSID/Rates。"""
        f = fr.assoc_req(PEER, SSID, src_mac=STA)
        self.assertEqual(hx(f), J("0000", "3a01", PEER, STA, PEER, "0000",
                                  "0101",        # Capability（5GHz 默认）
                                  "0a00",        # Listen Interval = 10
                                  "0008", SSID.encode(),
                                  "0108", DFC4_RATES_BODY))
        self.assertEqual(len(f), 48)

    def test_assoc_req_requires_src_mac(self):
        with self.assertRaises(ValueError):
            fr.assoc_req(PEER, SSID)

    def test_assoc_req_dfc4_full_injection(self):
        """A3 P3 核心：DFC4 的 AssocReq Tagged Parameters 逐字节 1:1 复制。

        依据 GUIDE-A3 §2.3 实测表：
          Supported Rates `8c 12 98 24 b0 48 60 6c`
          Power Capability(33) `00 0e`
          HT Capabilities(45) `a5 09 17 ff ff 00 00 …`
          Extended Capabilities `04 00 88 80 01 40 00 c0 00 00`
          VHT Capabilities(191) `b2 01 80 03 f5 ff 00 00 f5 ff 00 20`
          Vendor(WMM) `00 50 f2 02 00 01 00`
          RSN：无（开放网络）
        """
        blob = dfc4_full_assoc_ies()
        f = fr.assoc_req(PEER, SSID, src_mac=STA, ies=blob)
        # 1) 帧尾与注入字节完全一致（逐字节）
        self.assertTrue(f.endswith(blob))
        self.assertEqual(f[28:], blob)
        # 2) 帧头固定字段
        self.assertEqual(fc_of(f), 0x0000)
        self.assertEqual((addr1(f), addr2(f), addr3(f)), (PEER, STA, PEER))
        self.assertEqual(len(f), 24 + 4 + len(blob))
        # 3) 注入 IE 与 §2.3 表逐值比对
        self.assertEqual(fr.find_ie(blob, fr.EID_SUPP_RATES)[2:], DFC4_RATES_BODY)
        self.assertEqual(fr.find_ie(blob, fr.EID_POWER_CAP)[2:], DFC4_POWER_CAP_BODY)
        self.assertEqual(fr.find_ie(blob, fr.EID_HT_CAP)[2:], DFC4_HT_CAP_BODY)
        self.assertEqual(fr.find_ie(blob, fr.EID_EXT_CAP)[2:], DFC4_EXT_CAP_BODY)
        self.assertEqual(fr.find_ie(blob, fr.EID_VHT_CAP)[2:], DFC4_VHT_CAP_BODY)
        self.assertEqual(fr.find_ie(blob, fr.EID_VENDOR)[2:], DFC4_WMM_BODY)
        self.assertIsNone(fr.find_ie(blob, fr.EID_RSN))       # 开放网络，无 RSN
        # 4) 没有能力集之外的 IE 混入
        self.assertEqual([eid for eid, _ in fr.iter_ies(blob)],
                         [0, 1, 33, 45, 127, 191, 221])

    def test_assoc_req_dfc4_mgmt_caps_symmetry(self):
        """与 lib_probe.mgmt_caps 的 S5 解析约定对称（IE 起点 offset 28）。"""
        f = fr.assoc_req(PEER, SSID, src_mac=STA, ies=dfc4_full_assoc_ies())
        caps = lp.mgmt_caps(f)
        self.assertTrue(caps["ht"])
        self.assertTrue(caps["vht"])
        self.assertFalse(caps["he"])
        # 2026-11-23 lib_probe 修正后：VHT Cap Info B0-B1 = 2 → 160MHz 支持
        self.assertTrue(caps["vht_160"])
        self.assertEqual(lp.classify_phy(caps), "vht160_no_he (AC9560-class)")
        self.assertEqual(lp.frame_kind(f)[:2], (0, 0))
        # VHT Cap Info 第一 u32 = 0x038001b2（Supported Channel Width Set = B0-B1 = 2 = 160MHz）
        self.assertEqual(struct.unpack_from("<I", DFC4_VHT_CAP_BODY, 0)[0], 0x038001B2)

    def test_assoc_req_ies_must_be_complete(self):
        """ies 非 None 时视为完整 IE 集：调用方必须自带 SSID（构造器不再补）。"""
        only_caps = dfc4_cap_ies()
        f = fr.assoc_req(PEER, SSID, src_mac=STA, ies=only_caps)
        self.assertIsNone(fr.find_ie(f[28:], fr.EID_SSID))
        with self.assertRaises(ValueError):
            fr.assoc_req(PEER, SSID, src_mac=STA, ies=b"\x00\x05ab")   # 截断 IE

    def test_assoc_req_classification(self):
        f = fr.assoc_req(PEER, SSID, src_mac=STA, ies=dfc4_full_assoc_ies())
        self.assertEqual(rc.classify_link_local(f), "assoc")
        self.assertEqual(rc.kind(f), (0, 0, False, False))


# ---------------------------------------------------------------------------
# 8. Block Ack（Action Category 3）
# ---------------------------------------------------------------------------


def parse_ba_params(params):
    return {
        "amsdu": params & 0x1,
        "policy": (params >> 1) & 0x1,
        "tid": (params >> 2) & 0xF,
        "win_size": (params >> 6) & 0x3FF,
    }


class TestBlockAck(unittest.TestCase):
    def test_addba_req_golden(self):
        """[黄金样本] §9.6：ParamSet=(64<<6)|(0<<2)|(1<<1)=0x1002。"""
        f = fr.addba_req(AP, STA)
        self.assertEqual(hx(f), J("d000", "3a01", STA, AP, AP, "0000",
                                  "03", "00", "01", "0210", "0000", "0000"))

    def test_addba_req_params_fields(self):
        for tid, win, policy, amsdu in ((0, 64, 1, 0), (5, 16, 1, 0), (15, 256, 0, 1)):
            f = fr.addba_req(AP, STA, tid=tid, win_size=win,
                             policy=policy, amsdu=amsdu)
            params = struct.unpack_from("<H", f, 27)[0]
            self.assertEqual(parse_ba_params(params),
                             {"amsdu": amsdu, "policy": policy,
                              "tid": tid, "win_size": win})

    def test_addba_req_ssn_encoding(self):
        """StartSeqCtrl = SSN << 4（fragment=0，802.11-2020 §9.6）。"""
        for ssn in (0, 1, 100, 4095):
            f = fr.addba_req(AP, STA, ssn=ssn)
            raw = struct.unpack_from("<H", f, 31)[0]
            self.assertEqual(raw >> 4, ssn)
            self.assertEqual(raw & 0xF, 0)
        with self.assertRaises(ValueError):
            fr.addba_req(AP, STA, ssn=4096)

    def test_addba_req_sta_to_ap_layout(self):
        """src_mac 给定 ⇒ STA→AP：a1=BSSID, a2=src_mac, a3=BSSID（SPEC R4）。"""
        f = fr.addba_req(PEER, PEER, 7, 64, ssn=9, src_mac=STA)
        self.assertEqual((addr1(f), addr2(f), addr3(f)), (PEER, STA, PEER))
        self.assertEqual(parse_ba_params(struct.unpack_from("<H", f, 27)[0])["tid"], 7)

    def test_addba_resp_golden(self):
        """[黄金样本] §9.6：Dialog/Status/ParamSet/Timeout，无 SSN 字段。"""
        f = fr.addba_resp(AP, STA, status=0)
        self.assertEqual(hx(f), J("d000", "3a01", STA, AP, AP, "0000",
                                  "03", "01", "01", "0000", "0210", "0000"))

    def test_addba_resp_refused(self):
        """addba_policy="refuse" 默认路径：status=37 = REFUSED（802.11-2020 状态码定义）。"""
        f = fr.addba_resp(AP, STA, status=fr.STATUS_REFUSED)
        self.assertEqual(struct.unpack_from("<H", f, 27)[0], 37)
        self.assertEqual(len(f), 33)
        self.assertEqual(fr.STATUS_REFUSED, 37)

    def test_addba_resp_ssn_ignored(self):
        """ADDBA Response 没有 SSN 字段：ssn 参数为调用形式对称保留、不写入帧。"""
        self.assertEqual(fr.addba_resp(AP, STA, ssn=0), fr.addba_resp(AP, STA, ssn=999))

    def test_addba_resp_sta_to_ap_layout(self):
        """真实 AP 主动发 ADDBA-Req 时，我们以 STA 身份应答（a1=BSSID, a2=src_mac）。"""
        f = fr.addba_resp(PEER, PEER, 3, 37, src_mac=STA)
        self.assertEqual((addr1(f), addr2(f), addr3(f)), (PEER, STA, PEER))
        self.assertEqual(fc_of(f), 0x00D0)

    def test_delba_golden(self):
        """[黄金样本] §9.6：DELBA ParamSet bit11=initiator、bits12-15=TID。"""
        f = fr.delba(AP, STA)
        self.assertEqual(hx(f), J("d000", "3a01", STA, AP, AP, "0000",
                                  "03", "02", "0008", "0000"))
        self.assertEqual(len(f), 30)

    def test_delba_param_fields(self):
        for tid, initiator in ((0, 1), (3, 0), (15, 1)):
            f = fr.delba(AP, STA, tid=tid, reason=5, initiator=initiator)
            params = struct.unpack_from("<H", f, 26)[0]
            self.assertEqual(params & 0xF, 0)                    # bits0-3 保留
            self.assertEqual((params >> 12) & 0xF, tid)
            self.assertEqual((params >> 11) & 0x1, initiator)
            self.assertEqual(struct.unpack_from("<H", f, 28)[0], 5)

    def test_ba_param_validation(self):
        with self.assertRaises(ValueError):
            fr.addba_req(AP, STA, tid=16)
        with self.assertRaises(ValueError):
            fr.addba_req(AP, STA, win_size=0)
        with self.assertRaises(ValueError):
            fr.addba_req(AP, STA, win_size=1024)
        with self.assertRaises(ValueError):
            fr.delba(AP, STA, initiator=2)

    def test_ba_classification(self):
        """GUIDE §四：ADDBA/DELBA 是链路本地帧，必须被正确分类。"""
        self.assertEqual(rc.classify_link_local(fr.addba_req(AP, STA)), "action_addba")
        self.assertEqual(rc.classify_link_local(fr.addba_resp(AP, STA)), "action_addba")
        self.assertEqual(rc.classify_link_local(fr.delba(AP, STA)), "action_delba")
        # 分类器要求 category 在字节 24、action 在 25（relay_core §四 约定）
        f = fr.addba_req(AP, STA)
        self.assertEqual(f[24], 3)
        self.assertEqual(f[25], 0)

    def test_addba_barely_above_classifier_min_length(self):
        """分类器门槛 len>=25 且 frame[24]/[25] 可读：ADDBA/DELBA 都满足。"""
        self.assertGreaterEqual(len(fr.delba(AP, STA)), 25)


# ---------------------------------------------------------------------------
# 9. EAPOL M1
# ---------------------------------------------------------------------------


class TestEapolM1(unittest.TestCase):
    def _expected(self, frame):
        """按规范拼期望字节（802.11-2020 §12.7 密钥管理 + 802.1X-2010 §11.9 EAPOL-Key）。"""
        eapol_body = (b"\x02"                                   # Key Descriptor Type RSN
                      + struct.pack(">H", 0x008A)               # Key Info: ver2+pairwise+ACK
                      + struct.pack(">H", 16)                   # Key Length (CCMP TK 16)
                      + struct.pack(">Q", 1)                    # Replay Counter
                      + ANONCE                                   # ANonce
                      + bytes(16)                               # IV
                      + bytes(8)                                # RSC
                      + bytes(8)                                # Key ID
                      + bytes(16)                               # MIC（M1 无 MIC）
                      + struct.pack(">H", 0))                   # Key Data Length
        eapol = bytes((2, 3)) + struct.pack(">H", len(eapol_body)) + eapol_body
        hdr = (struct.pack("<HH", 0x0208, fr.NAV_UNICAST) + STA + AP + AP + b"\x00\x00")
        return hdr + fr.LLC_SNAP_EAPOL + eapol

    def test_eapol_m1_golden(self):
        f = fr.eapol_m1(AP, STA, anonce=ANONCE)
        self.assertEqual(f, self._expected(f))
        self.assertEqual(len(f), 131)

    def test_eapol_m1_layout_offsets(self):
        f = fr.eapol_m1(AP, STA, anonce=ANONCE)
        self.assertEqual(fc_of(f), 0x0208)                     # Data + FromDS
        self.assertEqual(rc.kind(f), (2, 0, False, True))
        self.assertEqual((addr1(f), addr2(f), addr3(f)), (STA, AP, AP))
        self.assertEqual(f[24:32], fr.LLC_SNAP_EAPOL)
        self.assertEqual(f[32], 2)                              # EAPOL version
        self.assertEqual(f[33], 3)                              # EAPOL type = Key
        self.assertEqual(struct.unpack_from(">H", f, 34)[0], 95)   # EAPOL length
        self.assertEqual(f[36], 2)                              # descriptor type RSN
        self.assertEqual(struct.unpack_from(">H", f, 37)[0], 0x008A)
        self.assertEqual(struct.unpack_from(">H", f, 39)[0], 16)
        self.assertEqual(struct.unpack_from(">Q", f, 41)[0], 1)
        self.assertEqual(f[49:81], ANONCE)                      # ANonce
        self.assertEqual(f[113:129], bytes(16))                 # MIC 全 0
        self.assertEqual(struct.unpack_from(">H", f, 129)[0], 0)   # Key Data Len

    def test_eapol_m1_random_nonce(self):
        a = fr.eapol_m1(AP, STA)
        b = fr.eapol_m1(AP, STA)
        self.assertEqual(len(a), len(b))
        self.assertNotEqual(a[49:81], b[49:81])                 # 随机且 32 字节
        self.assertNotEqual(a[49:81], bytes(32))

    def test_eapol_m1_anonce_validation(self):
        with self.assertRaises(ValueError):
            fr.eapol_m1(AP, STA, anonce=bytes(16))
        with self.assertRaises(ValueError):
            fr.eapol_m1(AP, STA, anonce=ANONCE, replay=-1)

    def test_eapol_m1_classification_forwardable(self):
        """EAPOL 是数据帧（可转发载荷），不属 §四 链路本地终止类。"""
        self.assertIsNone(rc.classify_link_local(fr.eapol_m1(AP, STA, anonce=ANONCE)))


# ---------------------------------------------------------------------------
# 10. QoS Data / QoS Null
# ---------------------------------------------------------------------------


class TestQos(unittest.TestCase):
    def test_qos_data_uplink_golden(self):
        """[黄金样本] ToDS=1 上行：FC=0x0188，A1=BSSID A2=STA A3=DA(网关)。"""
        f = fr.qos_data(AP, STA, GW, b"\xaa\xbb")
        self.assertEqual(hx(f), J("8801", "3a01", AP, STA, GW, "0000",
                                  "0000",        # QoS Control
                                  "aabb"))

    def test_qos_data_downlink(self):
        f = fr.qos_data(STA, AP, GW, b"\x01", to_ds=False, from_ds=True)
        self.assertEqual(fc_of(f), 0x0288)
        self.assertEqual((addr1(f), addr2(f), addr3(f)), (STA, AP, GW))

    def test_qos_data_flags(self):
        f = fr.qos_data(AP, STA, GW, b"", pm=1, retry=1, more_data=1)
        self.assertEqual(fc_of(f), 0x0188 | 0x10 << 8 | 0x08 << 8 | 0x20 << 8)
        # PM = FC bit12（802.11-2020 Figure 9-4）；bit10 是 More Fragments。
        # 本模块写 bit12，且 relay_core.pm_state（已按 bit12 修正）能正确读回。
        self.assertEqual(fc_of(f) & 0x1000, 0x1000)
        self.assertEqual(fc_of(f) & 0x0400, 0)                    # MoreFrag 未置位
        self.assertEqual(rc.pm_state(f), 1)                        # 跨模块：睡
        self.assertEqual(rc.pm_state(fr.qos_data(AP, STA, GW, b"")), 0)   # 跨模块：醒

    def test_qos_control_fields(self):
        for tid in (0, 3, 15):
            for ack in (0, 1, 2, 3):
                f = fr.qos_data(AP, STA, GW, b"", tid=tid, ack_policy=ack)
                qc = struct.unpack_from("<H", f, 24)[0]
                self.assertEqual(qc & 0xF, tid)
                self.assertEqual((qc >> 5) & 0x3, ack)
        f = fr.qos_data(AP, STA, GW, b"", a_msdu=1)
        self.assertEqual(struct.unpack_from("<H", f, 24)[0] & 0x80, 0x80)

    def test_qos_data_seq(self):
        f = fr.qos_data(AP, STA, GW, b"", seq=4095)
        self.assertEqual(seq_of(f), 4095)
        with self.assertRaises(ValueError):
            fr.qos_data(AP, STA, GW, b"", seq=4096)

    def test_qos_data_rejects_4addr(self):
        with self.assertRaises(ValueError):
            fr.qos_data(AP, STA, GW, b"", to_ds=True, from_ds=True)

    def test_qos_null_golden(self):
        """[黄金样本] QoS Null（子类型 12，无载荷），PM=1。"""
        f = fr.qos_null(AP, STA, GW, pm=1)
        self.assertEqual(hx(f), J("c811", "3a01", AP, STA, GW, "0000", "0000"))
        self.assertEqual(len(f), 26)

    def test_qos_null_downlink_extension(self):
        """from_ds=True 扩展：下行 QoS Null（AP→STA）。"""
        f = fr.qos_null(STA, AP, GW, from_ds=True, to_ds=False)
        self.assertEqual(fc_of(f), 0x00C8 | 0x02 << 8)
        self.assertEqual(rc.pm_state(f), 0)

    def test_qos_classification_forwardable(self):
        self.assertIsNone(rc.classify_link_local(fr.qos_data(AP, STA, GW, b"")))
        self.assertIsNone(rc.classify_link_local(fr.qos_null(AP, STA, GW)))

    def test_qos_relay_core_roundtrip_uplink(self):
        """构造的上行 QoS Data 能被 relay_core.relay_uplink 只改 A1（GUIDE §3.1）。"""
        up = fr.qos_data(AP, STA, GW, b"\x08\x00", seq=7)
        out = rc.relay_uplink(up, PEER)
        self.assertIsNotNone(out)
        self.assertEqual(addr1(out), PEER)                  # 只改 A1
        self.assertEqual(out[10:22], up[10:22])             # A2/A3 原样
        self.assertEqual(out[24:], up[24:])
        self.assertEqual(rc.seq_of(out), 7)

    def test_qos_relay_core_roundtrip_downlink(self):
        dn = fr.qos_data(STA, PEER, GW, b"\x08\x00", to_ds=False, from_ds=True)
        out = rc.relay_downlink(dn, AP)
        self.assertIsNotNone(out)
        self.assertEqual(addr2(out), AP)                    # 只改 A2
        self.assertEqual(addr1(out), STA)
        self.assertEqual(addr3(out), GW)

    def test_qos_relay_core_rejects_wrong_direction(self):
        up = fr.qos_data(AP, STA, GW, b"")
        self.assertIsNone(rc.relay_downlink(up, AP))        # 上行帧不能走下行变换
        dn = fr.qos_data(STA, PEER, GW, b"", to_ds=False, from_ds=True)
        self.assertIsNone(rc.relay_uplink(dn, PEER))

    def test_lib_probe_symmetry(self):
        """与 lib_probe.frame_kind / addr_roles / pm_state 的解析约定对称。"""
        up = fr.qos_data(AP, STA, GW, b"", pm=1)
        self.assertEqual(lp.frame_kind(up), (2, 8, True, False))
        ta, ra, a3 = lp.addr_roles(up)
        self.assertEqual((ta, ra, a3), (fr.mac_str(STA), fr.mac_str(AP), fr.mac_str(GW)))
        # 省电位按规范写在 FC bit12；relay_core.pm_state 已修正为 bit12，双向一致
        self.assertEqual(fc_of(up) & 0x1000, 0x1000)
        self.assertEqual(rc.pm_state(up), 1)


# ---------------------------------------------------------------------------
# 11. 全构造器往返分类（GUIDE-A3 §四 链路本地帧白名单）
# ---------------------------------------------------------------------------


class TestRoundTripClassification(unittest.TestCase):
    def test_all_constructors_classification(self):
        """构造 → relay_core.classify_link_local() → 分类标签逐项正确。"""
        cases = {
            "beacon": (fr.beacon(SSID, AP, 36), None),
            "csa_beacon": (fr.csa_beacon(AP, SSID, 6, channel=36), None),
            "deauth": (fr.deauth(AP, STA), "deauth"),
            "disassoc": (fr.disassoc(AP, STA), "disassoc"),
            "auth_resp": (fr.auth_resp(AP, STA), "auth"),
            "assoc_resp": (fr.assoc_resp(AP, STA), "assoc"),
            "reassoc_resp": (fr.reassoc_resp(AP, STA), "reassoc"),
            "auth_req": (fr.auth_req(PEER, SSID, src_mac=STA), "auth"),
            "assoc_req": (fr.assoc_req(PEER, SSID, src_mac=STA), "assoc"),
            "addba_req": (fr.addba_req(AP, STA), "action_addba"),
            "addba_resp": (fr.addba_resp(AP, STA, status=37), "action_addba"),
            "delba": (fr.delba(AP, STA), "action_delba"),
            "eapol_m1": (fr.eapol_m1(AP, STA, anonce=ANONCE), None),
            "qos_data": (fr.qos_data(AP, STA, GW, b"\x00"), None),
            "qos_null": (fr.qos_null(AP, STA, GW, pm=1), None),
        }
        for name, (frame, expected) in cases.items():
            with self.subTest(name=name):
                self.assertEqual(rc.classify_link_local(frame), expected)
                self.assertGreaterEqual(len(frame), 10)
                self.assertIsNotNone(rc.kind(frame))

    def test_all_constructors_parse_with_lib_probe(self):
        """全部帧可被 lib_probe 地址解析器消化（不抛异常、地址角色可解释）。"""
        frames = [
            fr.beacon(SSID, AP, 36),
            fr.csa_beacon(AP, SSID, 6, channel=36),
            fr.deauth(AP, STA),
            fr.disassoc(AP, STA),
            fr.auth_resp(AP, STA),
            fr.assoc_resp(AP, STA),
            fr.reassoc_resp(AP, STA),
            fr.auth_req(PEER, SSID, src_mac=STA),
            fr.assoc_req(PEER, SSID, src_mac=STA),
            fr.addba_req(AP, STA),
            fr.addba_resp(AP, STA),
            fr.delba(AP, STA),
            fr.eapol_m1(AP, STA, anonce=ANONCE),
            fr.qos_data(AP, STA, GW, b""),
            fr.qos_null(AP, STA, GW),
        ]
        for f in frames:
            self.assertIsNotNone(lp.frame_kind(f))
            self.assertIsNotNone(lp.addr_roles(f))
            self.assertEqual(len(lp.addr_roles(f)), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
