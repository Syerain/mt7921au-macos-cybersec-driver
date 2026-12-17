"""Streaming radiotap pcap reader used for offline regression and replay."""

from __future__ import annotations

import struct

from .ieee80211 import is_scaffold
from .radiotap import parse_radiotap, radiotap_badfcs

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6),
    b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9),
    b"\xa1\xb2\x3c\x4d": (">", 1e9),
}


def iter_pcap(path: str, fcs_errors: bool = False):
    """Yield ``(frame, meta)`` from a radiotap pcap file.

    ``meta`` contains ``rssi``, ``channel``, ``ts``, ``len`` and ``fcs_err``.
    FCS-error frames are dropped by default. With ``fcs_errors=True`` they are
    passed through and flagged so downstream code can count or gate them. The
    file is streamed; packets are never loaded in bulk.
    """
    with open(path, "rb") as fh:
        gh = fh.read(24)
        if len(gh) < 24 or gh[:4] not in _PCAP_MAGICS:
            raise ValueError(f"{path} 不是可识别的 pcap 文件")
        endian, ticks_per_second = _PCAP_MAGICS[gh[:4]]
        while True:
            ph = fh.read(16)
            if len(ph) < 16:
                break
            ts_s, ts_f, caplen, _origlen = struct.unpack(endian + "IIII", ph)
            pkt = fh.read(caplen)
            if len(pkt) < caplen:
                break
            rssi, channel, it_len = parse_radiotap(pkt)
            frame = pkt[it_len:]
            ts = ts_s + ts_f / ticks_per_second
            bad = radiotap_badfcs(pkt)
            if bad and not fcs_errors:
                continue
            if frame and len(frame) >= 10 and not is_scaffold(frame):
                yield frame, {
                    "rssi": rssi,
                    "channel": channel,
                    "ts": ts,
                    "len": len(frame),
                    "fcs_err": bad,
                }
