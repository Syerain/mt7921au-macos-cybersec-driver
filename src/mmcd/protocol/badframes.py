"""Pcap writer for FCS-error frames (``*.bad`` files).

The scan path uses a separate bad-frame sink so bad frames can be preserved for
offline inspection without entering identity, capability, DHCP or relay tables.
The output is a standard radiotap pcap (DLT_IEEE802_11_RADIO, 127) whose
radiotap Flags field has BADFCS set and whose records contain only FCS-error
frames. The conventional extension is ``.bad``; Wireshark and ``mmcd scan
--pcap`` can read it directly.

This module is pure protocol code: no USB, hardware, or timing side effects
other than filling a timestamp when the caller does not supply one.
"""

from __future__ import annotations

import struct
import time
from pathlib import Path

from .radiotap import channel_to_freq

PCAP_MAGIC = 0xA1B2C3D4
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4
PCAP_SNAPLEN = 65535
PCAP_LINKTYPE_RADIOTAP = 127

#: radiotap present bits: Flags (1), Channel (3), dBm Antenna Signal (5).
_RT_PRESENT = (1 << 1) | (1 << 3) | (1 << 5)
_RT_FLAGS_BADFCS = 0x40


def build_bad_radiotap(rssi=None, channel=None, band=None) -> bytes:
    """Build a 15-byte radiotap header carrying BADFCS, channel and RSSI.

    Layout (aligned): header 8B, Flags@8, pad@9, Channel@10 (freq u16, flags
    u16), dBm signal@14. ``parse_radiotap`` recognizes this as rssi/channel and
    ``radiotap_badfcs`` returns True.
    """
    freq = channel_to_freq(channel, band) or 0
    signal = 0 if rssi is None else (int(rssi) & 0xFF)
    try:
        ch = int(channel) if channel is not None else 0
    except (TypeError, ValueError):
        ch = 0
    ch_flags = 0x0100 if (band == "5GHz" or (band is None and ch > 14)) else 0
    body = struct.pack("<BBHHB", _RT_FLAGS_BADFCS, 0, freq, ch_flags, signal)
    return struct.pack("<BBHI", 0, 0, 8 + len(body), _RT_PRESENT) + body


class BadFrameWriter:
    """Context manager writing FCS-error frames to a radiotap pcap file.

    The global header is written on open, so an output with zero bad frames is
    still a valid empty pcap. Each record is flushed immediately so a later
    device crash does not discard already captured bad frames.
    """

    def __init__(self, path, *, band: str | None = None):
        self.path = Path(path)
        self.band = band
        self.count = 0
        self._fh = None

    def __enter__(self) -> "BadFrameWriter":
        self._fh = open(self.path, "wb")
        self._fh.write(
            struct.pack(
                "<IHHiIII",
                PCAP_MAGIC,
                PCAP_VERSION_MAJOR,
                PCAP_VERSION_MINOR,
                0,
                0,
                PCAP_SNAPLEN,
                PCAP_LINKTYPE_RADIOTAP,
            )
        )
        self._fh.flush()
        return self

    def write(self, frame, meta: dict | None = None) -> None:
        if self._fh is None:
            raise RuntimeError("BadFrameWriter 未打开")
        raw = bytes(frame or b"")
        if not raw:
            return
        meta = meta or {}
        radiotap = build_bad_radiotap(meta.get("rssi"), meta.get("channel"), self.band)
        packet = radiotap + raw
        ts = meta.get("ts")
        ts = time.time() if ts is None else float(ts)
        sec = int(ts)
        usec = int(round((ts - sec) * 1_000_000))
        if usec >= 1_000_000:
            sec += 1
            usec -= 1_000_000
        elif usec < 0:
            usec = 0
        self._fh.write(struct.pack("<IIII", sec, usec, len(packet), len(packet)))
        self._fh.write(packet)
        self._fh.flush()
        self.count += 1

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.close()
        return False


__all__ = [
    "BadFrameWriter",
    "PCAP_LINKTYPE_RADIOTAP",
    "PCAP_MAGIC",
    "build_bad_radiotap",
]
