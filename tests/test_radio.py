"""Tests for the live device adapter, tune validation, and driver loading."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from mmcd.config import RuntimeConfig
from mmcd.errors import DeviceUnavailableError, DriverUnavailableError, FirmwareError
from mmcd.protocol import frames
from mmcd.radio import device, driver

BSSID = bytes.fromhex("02005e100002")
CLIENT = bytes.fromhex("02005e100003")


class FakeMt:
    CENTER_CHANNELS = {
        ("5GHz", 40): (151,),
        ("5GHz", 80): (155,),
        ("5GHz", 160): (159,),
    }

    @staticmethod
    def center_channel(band, ch, width):
        if width == 20:
            return ch
        if width == 40 and ch == 149:
            return 151
        return None


class FakeRadio:
    CHIP = "mt7921"

    def __init__(self):
        self.tuned = []
        self.brought_up = False
        self.monitor = False
        self.sniffer = False
        self.rxfilter = []
        self.entered = False
        self.exited = False

    def __enter__(self):
        self.entered = True
        return self

    def __exit__(self, exc_type, exc, tb):
        self.exited = True
        return False

    def bringup(self, patch, ram, log=None):
        self.brought_up = (patch, ram)

    def set_monitor_mode(self):
        self.monitor = True

    def set_sniffer(self, value):
        self.sniffer = value

    def set_rxfilter(self, fif, bit_op=0, bit_map=0):
        self.rxfilter.append((fif, bit_op, bit_map))

    def tune(self, band, ch, center, width):
        self.tuned.append((band, ch, center, width))


class FakeUsbDev:
    def __init__(self, fail_times=0):
        self.fail_times = fail_times
        self.calls = 0

    def reset(self):
        self.calls += 1
        if self.calls <= self.fail_times:
            raise OSError("LIBUSB_ERROR_TIMEOUT: re-enumeration")


class FakeResetRadio(FakeRadio):
    """FakeRadio whose bringup really calls pyusb-like ``self.dev.reset()``."""

    def __init__(self, usb_dev):
        super().__init__()
        self.dev = usb_dev

    def bringup(self, patch, ram, log=None):
        super().bringup(patch, ram, log=log)
        self.dev.reset()


class FakeRxRadio:
    def __init__(self, items):
        self.items = list(items)

    def rx_read(self, timeout=200):
        item = self.items.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


class TestBandWidthValidation(unittest.TestCase):
    def test_target_matrix(self):
        device.validate_scan_band_width("2.4GHz", 20)
        for band, width in (("5GHz", 20), ("5GHz", 40), ("5GHz", 80)):
            device.validate_scan_band_width(band, width)

    def test_24ghz_rejects_wide_blocks(self):
        for width in (40, 80):
            with self.assertRaisesRegex(ValueError, "2.4GHz"):
                device.validate_scan_band_width("2.4GHz", width)

    def test_unknown_band_and_width_rejected(self):
        with self.assertRaisesRegex(ValueError, "频段"):
            device.validate_scan_band_width("6GHz", 20)
        with self.assertRaisesRegex(ValueError, "5GHz"):
            device.validate_scan_band_width("5GHz", 160)


class TestTune(unittest.TestCase):
    def test_valid_40mhz_center_and_settle(self):
        dev = FakeRadio()
        bundle = SimpleNamespace(mt7921u=FakeMt)
        with mock.patch.object(device.time, "sleep") as sleep:
            center = device.tune(dev, "5GHz", 149, 40, bundle=bundle)
        self.assertEqual(center, 151)
        self.assertEqual(dev.tuned, [("5GHz", 149, 151, 40)])
        sleep.assert_called_once_with(device.SETTLE_MS / 1000.0)

    def test_invalid_explicit_center_rejected_before_tune(self):
        dev = FakeRadio()
        with self.assertRaises(ValueError):
            device.tune(dev, "5GHz", 149, 40, center=155, bundle=SimpleNamespace(mt7921u=FakeMt))
        self.assertEqual(dev.tuned, [])

    def test_20mhz_default_center_is_channel(self):
        dev = FakeRadio()
        with mock.patch.object(device.time, "sleep"):
            center = device.tune(dev, "2.4GHz", 6, 20, bundle=SimpleNamespace(mt7921u=FakeMt))
        self.assertEqual(center, 6)
        self.assertEqual(dev.tuned, [("2.4GHz", 6, 6, 20)])

    def test_invalid_width(self):
        with self.assertRaises(ValueError):
            device.tune(FakeRadio(), "5GHz", 36, 30, bundle=SimpleNamespace(mt7921u=FakeMt))


class TestIterFrames(unittest.TestCase):
    def setUp(self):
        self.good = frames.deauth(BSSID, CLIENT, reason=7)
        self.good2 = frames.deauth(BSSID, CLIENT, reason=8)

    def test_timeout_is_skipped_and_frame_returned(self):
        dev = FakeRxRadio([TimeoutError("timeout"), self.good])
        decoder = lambda raw: {"frame": raw, "rssi": -40, "fcs_err": False}
        gen = device.iter_frames(dev, duration_s=1, decoder=decoder)
        frame, decoded = next(gen)
        gen.close()
        self.assertEqual(frame, self.good)
        self.assertEqual(decoded["rssi"], -40)

    def test_fcs_error_dropped_by_default(self):
        dev = FakeRxRadio([self.good, self.good2])
        decoder = lambda raw: {"frame": raw, "fcs_err": raw == self.good}
        gen = device.iter_frames(dev, duration_s=1, decoder=decoder)
        frame, _ = next(gen)
        gen.close()
        self.assertEqual(frame, self.good2)

    def test_fcs_error_passed_when_enabled(self):
        dev = FakeRxRadio([self.good])
        decoder = lambda raw: {"frame": raw, "fcs_err": True}
        gen = device.iter_frames(dev, duration_s=1, decoder=decoder, fcs_errors=True)
        frame, decoded = next(gen)
        gen.close()
        self.assertEqual(frame, self.good)
        self.assertTrue(decoded["fcs_err"])

    def test_scaffold_frame_dropped(self):
        scaffold = b"\x08\x00\x00\x00" + BSSID * 3 + b"\x00\x00" + b"\x00" * 10
        dev = FakeRxRadio([scaffold, self.good])
        decoder = lambda raw: {"frame": raw, "fcs_err": False}
        gen = device.iter_frames(dev, duration_s=1, decoder=decoder)
        frame, _ = next(gen)
        gen.close()
        self.assertEqual(frame, self.good)

    def test_three_non_timeout_errors_raise(self):
        dev = FakeRxRadio([RuntimeError("pipe"), RuntimeError("pipe"), RuntimeError("pipe")])
        decoder = lambda raw: {"frame": raw}
        with self.assertRaises(RuntimeError):
            list(device.iter_frames(dev, duration_s=1, decoder=decoder))

    def test_two_errors_then_frame_resets_streak(self):
        dev = FakeRxRadio([RuntimeError("pipe"), RuntimeError("pipe"), self.good])
        decoder = lambda raw: {"frame": raw, "fcs_err": False}
        gen = device.iter_frames(dev, duration_s=1, decoder=decoder)
        frame, _ = next(gen)
        gen.close()
        self.assertEqual(frame, self.good)

    def test_is_timeout_classification(self):
        self.assertTrue(device._is_timeout(TimeoutError(), None, None))
        self.assertFalse(device._is_timeout(RuntimeError("x"), None, None))

        class FakeUSBError(Exception):
            def __init__(self, errno=None):
                super().__init__("usb")
                self.errno = errno

        import errno as errno_mod

        self.assertTrue(device._is_timeout(FakeUSBError(None), FakeUSBError, None))
        self.assertTrue(device._is_timeout(FakeUSBError(errno_mod.ETIMEDOUT), FakeUSBError, None))
        self.assertFalse(device._is_timeout(FakeUSBError(errno_mod.EIO), FakeUSBError, None))


class TestOpenProbe(unittest.TestCase):
    def test_context_sequence_and_fcs_restore(self):
        radio = FakeRadio()
        bundle = SimpleNamespace(mt7921u=FakeMt)
        cfg = RuntimeConfig(
            driver_path=Path("/tmp/driver"),
            firmware_dir=Path("/tmp/firmware"),
            usb_id="0e8d:7961",
        )
        with (
            mock.patch.object(device.driver, "load_driver", return_value=bundle) as load,
            mock.patch.object(device.driver, "open_device", return_value=radio),
            mock.patch.object(device.driver, "load_firmware", return_value=(b"patch", b"ram")),
        ):
            with device.open_probe(config=cfg, fcs_errors=True) as dev:
                self.assertIs(dev, radio)
                self.assertTrue(radio.entered)
                self.assertEqual(radio.brought_up, (b"patch", b"ram"))
                self.assertTrue(radio.monitor)
                self.assertTrue(radio.sniffer)
                self.assertIn((0, device.FIF_BIT_CLR, device.RFCR_DROP_FCSFAIL), radio.rxfilter)
        self.assertTrue(radio.exited)
        self.assertEqual(
            radio.rxfilter[-1],
            (0, device.FIF_BIT_SET, device.RFCR_DROP_FCSFAIL),
        )
        load.assert_called_once_with(cfg.driver_path)

    def test_reset_timeout_aborts_before_monitor_and_reopens_once(self):
        bad = FakeResetRadio(FakeUsbDev(fail_times=1))
        good = FakeResetRadio(FakeUsbDev())
        bundle = SimpleNamespace(mt7921u=FakeMt)
        cfg = RuntimeConfig(Path("/tmp/d"), Path("/tmp/f"), "0e8d:7961")
        with (
            mock.patch.object(device.driver, "load_driver", return_value=bundle),
            mock.patch.object(
                device.driver, "open_device", side_effect=[bad, good]
            ) as open_device,
            mock.patch.object(device.driver, "load_firmware", return_value=(b"p", b"r")),
            mock.patch.object(device.time, "sleep") as sleep,
            mock.patch("sys.stderr"),
        ):
            with device.open_probe(config=cfg) as dev:
                self.assertIs(dev, good)
                self.assertTrue(good.monitor)
                self.assertTrue(good.sniffer)
        self.assertTrue(bad.exited)
        self.assertFalse(bad.monitor)
        self.assertTrue(good.exited)
        self.assertEqual(open_device.call_count, 2)
        sleep.assert_called_once_with(device.RESET_RETRY_DELAY_S)

    def test_reset_timeout_twice_raises_after_two_attempts(self):
        bad1 = FakeResetRadio(FakeUsbDev(fail_times=1))
        bad2 = FakeResetRadio(FakeUsbDev(fail_times=1))
        bundle = SimpleNamespace(mt7921u=FakeMt)
        cfg = RuntimeConfig(Path("/tmp/d"), Path("/tmp/f"), "0e8d:7961")
        with (
            mock.patch.object(device.driver, "load_driver", return_value=bundle),
            mock.patch.object(
                device.driver, "open_device", side_effect=[bad1, bad2]
            ) as open_device,
            mock.patch.object(device.driver, "load_firmware", return_value=(b"p", b"r")),
            mock.patch.object(device.time, "sleep") as sleep,
            mock.patch("sys.stderr"),
        ):
            with self.assertRaises(device.UsbResetError):
                with device.open_probe(config=cfg):
                    pass
        self.assertEqual(open_device.call_count, 2)
        self.assertEqual(bad1.dev.calls, 1)
        self.assertEqual(bad2.dev.calls, 1)
        self.assertTrue(bad1.exited)
        self.assertTrue(bad2.exited)
        sleep.assert_called_once_with(device.RESET_RETRY_DELAY_S)

    def test_fcs_restore_failure_warns_but_does_not_mask(self):
        radio = FakeRadio()
        radio.set_rxfilter = mock.Mock(side_effect=[None, OSError("restore failed")])
        bundle = SimpleNamespace(mt7921u=FakeMt)
        cfg = RuntimeConfig(Path("/tmp/d"), Path("/tmp/f"), "0e8d:7961")
        with (
            mock.patch.object(device.driver, "load_driver", return_value=bundle),
            mock.patch.object(device.driver, "open_device", return_value=radio),
            mock.patch.object(device.driver, "load_firmware", return_value=(b"p", b"r")),
            mock.patch.object(device, "disable_fcs_capture", side_effect=OSError("restore failed")),
            mock.patch("sys.stderr"),
        ):
            with device.open_probe(config=cfg, fcs_errors=True):
                pass


class TestDriverLoader(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mmcd-driver-"))
        (self.tmp / "rxd.py").write_text(
            "def decode(raw):\n    return {'frame': bytes(raw), 'rssi': -42}\n",
            encoding="utf-8",
        )
        (self.tmp / "mt7921u.py").write_text(
            "__version__ = 'test-0.1'\n"
            "CHIP_MT7921 = 'mt7921'\n"
            "def open_device(usb_id=None, verbose=False, address=None):\n"
            "    return {'usb_id': usb_id, 'address': address}\n"
            "def decoder_for(dev):\n"
            "    import rxd\n"
            "    return rxd.decode\n"
            "def find_supported_devices(usb_id=None, address=None):\n"
            "    return []\n"
            "def device_address(dev):\n"
            "    return '1:2'\n"
            "def load_firmware(chip, fw_dir=None, verify=True):\n"
            "    raise FileNotFoundError('firmware missing: test')\n",
            encoding="utf-8",
        )
        self._saved = {k: sys.modules.get(k) for k in ("rxd", "mmcd._ref_mt7921u")}
        for key in ("rxd", "mmcd._ref_mt7921u"):
            sys.modules.pop(key, None)
        driver.load_driver.cache_clear()

    def tearDown(self):
        driver.load_driver.cache_clear()
        for key, value in self._saved.items():
            if value is None:
                sys.modules.pop(key, None)
            else:
                sys.modules[key] = value

    def test_load_fake_driver_and_decode(self):
        bundle = driver.load_driver(self.tmp)
        self.assertEqual(bundle.version, "test-0.1")
        self.assertEqual(bundle.path, self.tmp.resolve())
        self.assertIs(driver.decoder_for(bundle, {}), bundle.rxd.decode)
        self.assertEqual(bundle.rxd.decode(b"abc")["rssi"], -42)
        # The read-only driver tree must not gain __pycache__ from our loader.
        self.assertFalse((self.tmp / "__pycache__").exists())

    def test_open_device_error_is_translated(self):
        bundle = driver.load_driver(self.tmp)
        with mock.patch.object(bundle.mt7921u, "open_device", side_effect=RuntimeError("no device")):
            with self.assertRaises(DeviceUnavailableError):
                driver.open_device(bundle, usb_id="0e8d:7961")

    def test_missing_firmware_is_translated(self):
        bundle = driver.load_driver(self.tmp)
        with self.assertRaises(FirmwareError):
            driver.load_firmware(bundle, "mt7921", self.tmp / "fw")

    def test_missing_driver_path_raises_config_error(self):
        with self.assertRaises(Exception):
            driver.load_driver(self.tmp / "missing")

    def test_driver_module_cached(self):
        first = driver.load_driver(self.tmp)
        second = driver.load_driver(self.tmp)
        self.assertIs(first, second)


if __name__ == "__main__":
    unittest.main()
