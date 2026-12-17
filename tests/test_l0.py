#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_l0.py — L0 装配层（mmcd/l0.py）离线单元测试

无硬件：用桩设备（FakeDev + fake bulk_out）验证
  ① 参数校验与频段归一
  ② **角色默认路由**（AP 原语 → route="ap"；STA 原语 → route="sta"）
  ③ 确认闸门（confirm=False 必须拒发）
  ④ 异常归一（tx_frame 抛异常 → 返回 (0,0,err)）
  ⑤ 信标定时 / pump 心跳
  ⑥ set_rxfilter 的置位与恢复
  ⑦ **R8**：relay_start 解除限速、relay_stop 恢复缺省
  ⑧ **R9**：ssid/assoc_ies 透传给 RelayLink
  ⑨ 上下文管理器收尾

运行： python mmcd/test_l0.py
"""

import unittest

from mmcd.protocol import frames
from mmcd.radio import l0, relay_link, tx_frame


FAKE_BSSID = bytes.fromhex("02005e100002")   # 伪 AP（相邻 BSSID，GUIDE §2.1 P1）
REAL_BSSID = bytes.fromhex("02005e100001")   # 真实 AP
TARGET_MAC = bytes.fromhex("02005e100003")   # 靶机
GW_MAC = bytes.fromhex("02005e100005")


class FakeDev:
    """最小设备桩：记录 bulk_out，模拟 set_rxfilter。"""

    def __init__(self):
        self.writes = []          # [(ep, bytes)]
        self.rxfilter = []        # [(fif, bit_op, bit_map)]

    def bulk_out(self, ep, data):
        self.writes.append((ep, bytes(data)))

    def set_rxfilter(self, fif, bit_op=0, bit_map=0):
        self.rxfilter.append((fif, bit_op, bit_map))

    # ---- 断言辅助 ----
    def eps(self):
        return {ep for ep, _ in self.writes}

    def frames_sent(self):
        """.bulk_out 收到的 wire 剥出 MPDU。

        wire = [4B USB/SDIO hdr][64B connac2 TXD][MPDU][pad]
        ⇒ MPDU 起始偏移 = 68（不是 64，别把 TXD 尾部 pad 当帧头）
        """
        out = []
        for _ep, wire in self.writes:
            out.append(wire[68:])
        return out


def make(**kw):
    a, b = FakeDev(), FakeDev()
    x = l0.L0(radios={"a": (a, "5GHz"), "b": (b, "5GHz")},
              route_map={"ap": "a", "sta": "b"}, confirm=True, **kw)
    return x, a, b


class TestConstruction(unittest.TestCase):
    def test_empty_radios_rejected(self):
        with self.assertRaises(l0.L0Error):
            l0.L0(radios={}, confirm=True)

    def test_bad_radio_tuple_rejected(self):
        with self.assertRaises(l0.L0Error):
            l0.L0(radios={"a": FakeDev()}, confirm=True)

    def test_unknown_route_radio_rejected(self):
        with self.assertRaises(l0.L0Error):
            l0.L0(radios={"a": (FakeDev(), "5GHz")},
                  route_map={"ap": "zzz"}, confirm=True)

    def test_band_normalization(self):
        for raw, want in [("5GHz", "5GHz"), ("5g", "5GHz"), (5, "5GHz"),
                          ("2.4GHz", "2.4GHz"), ("2.4G", "2.4GHz"), (2.4, "2.4GHz")]:
            x = l0.L0(radios={"a": (FakeDev(), raw)}, confirm=True)
            self.assertEqual(x.radio("a")[1], want, msg=repr(raw))

    def test_bad_band_rejected(self):
        with self.assertRaises(l0.L0Error):
            l0.L0(radios={"a": (FakeDev(), "6GHz")}, confirm=True)

    def test_single_radio_defaults_both_routes(self):
        x = l0.L0(radios={"a": (FakeDev(), "5GHz")}, confirm=True)
        self.assertEqual(x.route_map[l0.ROUTE_AP], "a")
        self.assertEqual(x.route_map[l0.ROUTE_STA], "a")

    def test_radio_name_injected_to_dev(self):
        x, a, b = make()
        self.assertEqual(a.tx_stats_key, "radio-a")
        self.assertEqual(b.tx_stats_key, "radio-b")


class TestRoleRouting(unittest.TestCase):
    """每个原语有天然归属角色 —— 双射频时必须落到正确的一路。"""

    def test_ap_primitives_go_to_ap_radio(self):
        x, a, b = make()
        x.beacon("ExampleAP", FAKE_BSSID, 36)
        x.deauth(REAL_BSSID, TARGET_MAC)
        x.disassoc(REAL_BSSID, TARGET_MAC)
        x.auth_resp(FAKE_BSSID, TARGET_MAC)
        x.assoc_resp(FAKE_BSSID, TARGET_MAC)
        x.reassoc_resp(FAKE_BSSID, TARGET_MAC)
        x.eapol_m1(FAKE_BSSID, TARGET_MAC)
        x.csa_beacon(FAKE_BSSID, "ExampleAP", 149, channel=36, count=2)
        self.assertGreater(len(a.writes), 0)
        self.assertEqual(len(b.writes), 0, "AP 原语不得落到 STA 射频")

    def test_sta_primitives_go_to_sta_radio(self):
        x, a, b = make()
        x.sta_auth(REAL_BSSID, "ExampleAP", src_mac=TARGET_MAC)
        x.sta_assoc(REAL_BSSID, "ExampleAP", src_mac=TARGET_MAC)
        x.sta_addba(REAL_BSSID, REAL_BSSID, tid=0, src_mac=TARGET_MAC)
        x.sta_delba(REAL_BSSID, REAL_BSSID, tid=0, src_mac=TARGET_MAC)
        x.sta_deauth(REAL_BSSID, src_mac=TARGET_MAC)
        x.sta_set_pm(REAL_BSSID, pm=0, src_mac=TARGET_MAC)
        self.assertGreater(len(b.writes), 0)
        self.assertEqual(len(a.writes), 0, "STA 原语不得落到伪 AP 射频")

    def test_explicit_radio_overrides_role(self):
        x, a, b = make()
        x.deauth(REAL_BSSID, TARGET_MAC, radio="b")
        self.assertEqual(len(a.writes), 0)
        self.assertEqual(len(b.writes), 1)

    def test_endpoint_discipline_by_frame_type(self):
        """mgmt → EP 0x09；data → EP 0x04（QoS Null 是 data，走 STA 射频）。"""
        x, a, b = make()
        x.deauth(REAL_BSSID, TARGET_MAC)                       # mgmt
        x.sta_set_pm(REAL_BSSID, pm=0, src_mac=TARGET_MAC)      # data
        self.assertEqual(a.eps(), {0x09})
        self.assertEqual(b.eps(), {0x04})


class TestConfirmGate(unittest.TestCase):
    def test_confirm_false_blocks_send(self):
        x = l0.L0(radios={"a": (FakeDev(), "5GHz")}, confirm=False)
        dev = x.radio("a")[0]
        res = x.deauth(REAL_BSSID, TARGET_MAC)
        self.assertEqual(len(dev.writes), 0, "未确认时不得发出任何帧")
        self.assertEqual(res[0][0], 0)
        self.assertIn("TransmitNotAcknowledged", res[0][2])

    def test_confirm_true_sends(self):
        x, a, _b = make()
        res = x.deauth(REAL_BSSID, TARGET_MAC)
        self.assertEqual(res[0][0], 1)
        self.assertEqual(len(a.writes), 1)

    def test_errors_counted_in_stats(self):
        x = l0.L0(radios={"a": (FakeDev(), "5GHz")}, confirm=False)
        x.deauth(REAL_BSSID, TARGET_MAC)
        x.deauth(REAL_BSSID, TARGET_MAC)
        self.assertEqual(x.tx_stats()["l0"]["tx_errors"], 2)


class TestExceptionNormalization(unittest.TestCase):
    def test_bulk_out_exception_becomes_return_value(self):
        class Boom(FakeDev):
            def bulk_out(self, ep, data):
                raise OSError("usb pipe stall")

        x = l0.L0(radios={"a": (Boom(), "5GHz")}, confirm=True)
        res = x.deauth(REAL_BSSID, TARGET_MAC)
        self.assertEqual(res[0][0], 0)
        self.assertIn("OSError", res[0][2])
        self.assertEqual(x.tx_stats()["l0"]["tx_errors"], 1)


class TestBeacon(unittest.TestCase):
    def test_single_beacon_sent(self):
        x, a, _b = make()
        x.beacon("ExampleAP", FAKE_BSSID, 36)
        mpdu = a.frames_sent()[0]
        self.assertEqual(mpdu[0] & 0xFC, 0x80, "必须是 Beacon 帧（subtype 8）")
        self.assertEqual(mpdu[10:16], FAKE_BSSID)

    def test_start_beacon_tick_respects_interval(self):
        x, a, _b = make()
        x.start_beacon("ExampleAP", FAKE_BSSID, 36, interval_tu=100)  # 102.4ms
        x._beacon_tick(0.0)               # 首个立即发
        n1 = len(a.writes)
        x._beacon_tick(0.05)              # 未到点
        self.assertEqual(len(a.writes), n1)
        x._beacon_tick(0.103)             # 到点
        self.assertEqual(len(a.writes), n1 + 1)

    def test_stop_beacon(self):
        x, a, _b = make()
        x.start_beacon("ExampleAP", FAKE_BSSID, 36)
        x.stop_beacon()
        x._beacon_tick(10.0)
        self.assertEqual(len(a.writes), 0)

    def test_csa_beacon_count(self):
        x, a, _b = make()
        x.csa_beacon(FAKE_BSSID, "ExampleAP", 149, channel=36, count=5)
        self.assertEqual(len(a.writes), 5)

    def test_csa_beacon_current_channel_passed(self):
        """frame-builders 约定 3：channel 不传则 DS 元素省略。"""
        with_ch = frames.csa_beacon(FAKE_BSSID, "ExampleAP", 149, channel=36)
        without = frames.csa_beacon(FAKE_BSSID, "ExampleAP", 149)
        self.assertNotEqual(with_ch, without)


class TestDeauthLoop(unittest.TestCase):
    def test_pair_sends_two(self):
        x, a, _b = make()
        res = x.deauth(REAL_BSSID, TARGET_MAC, pair=True, interval_ms=0)
        self.assertEqual(len(res), 2)
        self.assertEqual(len(a.writes), 2)

    def test_count_repeats(self):
        x, a, _b = make()
        x.deauth(REAL_BSSID, TARGET_MAC, count=3, interval_ms=0)
        self.assertEqual(len(a.writes), 3)


class TestRxFilter(unittest.TestCase):
    def test_allow_ctl_clears_bit_and_restore_sets(self):
        x, a, _b = make()
        x.set_rxfilter(allow_ctl=True)
        self.assertEqual(a.rxfilter[-1], (0, l0.FIF_BIT_CLR, l0.RFCR_DROP_UNWANTED_CTL))
        x.restore_rxfilter()
        self.assertEqual(a.rxfilter[-1], (0, l0.FIF_BIT_SET, l0.RFCR_DROP_UNWANTED_CTL))

    def test_restore_idempotent(self):
        x, a, _b = make()
        x.restore_rxfilter()          # 未开过，不应报错也不应写寄存器
        self.assertEqual(len(a.rxfilter), 0)

    def test_set_false_restores(self):
        x, a, _b = make()
        x.set_rxfilter(allow_ctl=True)
        x.set_rxfilter(allow_ctl=False)
        self.assertEqual(a.rxfilter[-1], (0, l0.FIF_BIT_SET, l0.RFCR_DROP_UNWANTED_CTL))


class TestRelayR8R9(unittest.TestCase):
    """R8：解除限速；R9：ssid/assoc_ies 透传。"""

    def _limits(self):
        lim = tx_frame.tx_stats()["limits"]
        return lim["min_interval_s"], lim["max_frames"], lim["max_duration_s"]

    def test_relay_start_releases_limits_and_stop_restores(self):
        x, _a, _b = make()
        before = self._limits()
        x.relay_start(ap_bssid=FAKE_BSSID, sta_bssid=REAL_BSSID,
                      sta_mac=TARGET_MAC, ssid="ExampleAP", assoc_ies=b"")
        self.assertEqual(self._limits(), (0, None, None), "R8：中继须解除三重限速")
        x.relay_stop()
        self.assertEqual(self._limits(), before, "R8：stop 须恢复缺省限速")

    def test_relay_double_start_rejected(self):
        x, _a, _b = make()
        x.relay_start(ap_bssid=FAKE_BSSID, sta_bssid=REAL_BSSID, sta_mac=TARGET_MAC)
        with self.assertRaises(l0.L0Error):
            x.relay_start(ap_bssid=FAKE_BSSID, sta_bssid=REAL_BSSID, sta_mac=TARGET_MAC)
        x.relay_stop()

    def test_relay_same_bssid_rejected(self):
        x, _a, _b = make()
        with self.assertRaises(ValueError):
            x.relay_start(ap_bssid=REAL_BSSID, sta_bssid=REAL_BSSID, sta_mac=TARGET_MAC)
        # 启动失败**不得留下限速副作用**（relay_start 先构造后改限速）
        lim = tx_frame.tx_stats()["limits"]
        self.assertEqual((lim["min_interval_s"], lim["max_frames"],
                          lim["max_duration_s"]), (0.01, 200, 60.0))

    def test_ssid_and_ies_passed_to_relay(self):
        """R9：ssid/assoc_ies 必须落到 RelayLink 上（否则 STA 侧关联退化）。"""
        x, _a, _b = make()
        ies = frames.ie_ht(bytes(26))          # 26 字节 HT Capabilities 载荷
        link = x.relay_start(ap_bssid=FAKE_BSSID, sta_bssid=REAL_BSSID,
                             sta_mac=TARGET_MAC, ssid="ExampleAP", assoc_ies=ies)
        self.assertEqual(link.ssid, "ExampleAP")
        self.assertEqual(link.assoc_ies, ies)
        self.assertFalse(link.stats().get("sta_assoc_degraded", False))
        x.relay_stop()

    def test_ssid_missing_sets_degraded(self):
        """R9 降级可观测：ssid=None → STA 发 AssocReq 时置 sta_assoc_degraded。

        标志在 `_assoc_req_frame()` 里置位，故必须把 STA 推过 auth（喂一个
        AuthResp）才会触发 —— 仅 relay_start 时仍为 False。
        """
        x, _a, _b = make()
        link = x.relay_start(ap_bssid=FAKE_BSSID, sta_bssid=REAL_BSSID,
                             sta_mac=TARGET_MAC, ssid=None)
        self.assertFalse(link.stats().get("sta_assoc_degraded"),
                         "relay_start 时尚未构造 AssocReq，标志应为 False")
        link.feed(frames.auth_resp(REAL_BSSID, TARGET_MAC, status=0),
                  relay_link.DIR_DOWNLINK)
        self.assertTrue(link.stats().get("sta_assoc_degraded"),
                        "ssid=None 时构造 AssocReq 必须置降级标志")
        x.relay_stop()

    def test_relay_feed_requires_start(self):
        x, _a, _b = make()
        with self.assertRaises(l0.L0Error):
            x.relay_feed(b"\x00" * 30, "uplink")

    def test_relay_stats_empty_when_off(self):
        x, _a, _b = make()
        self.assertEqual(x.relay_stats(), {})


class TestPump(unittest.TestCase):
    def test_pump_triggers_beacon(self):
        x, a, _b = make()
        x.start_beacon("ExampleAP", FAKE_BSSID, 36, interval_tu=100)
        x.pump(now=0.0)
        n = len(a.writes)
        self.assertEqual(n, 1)
        x.pump(now=0.2)          # 到点
        self.assertEqual(len(a.writes), n + 1)

    def test_pump_without_relay_is_safe(self):
        x, _a, _b = make()
        self.assertEqual(x.pump(now=1.0), [])


class TestContextManager(unittest.TestCase):
    def test_exit_stops_relay_and_restores_filter(self):
        x, a, _b = make()
        with x:
            x.set_rxfilter(allow_ctl=True)
            x.relay_start(ap_bssid=FAKE_BSSID, sta_bssid=REAL_BSSID,
                          sta_mac=TARGET_MAC)
        self.assertIsNone(x._relay)
        self.assertEqual(a.rxfilter[-1], (0, l0.FIF_BIT_SET, l0.RFCR_DROP_UNWANTED_CTL))
        lim = tx_frame.tx_stats()["limits"]
        self.assertEqual(lim["max_frames"], 200, "退出后限速须已恢复")


class TestStats(unittest.TestCase):
    def test_tx_stats_shape(self):
        x, _a, _b = make()
        st = x.tx_stats()
        self.assertIn("global", st)
        self.assertIn("per_dev", st)
        self.assertIn("l0", st)
        self.assertIn("route_map", st["l0"])
        self.assertFalse(st["l0"]["relay_active"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
