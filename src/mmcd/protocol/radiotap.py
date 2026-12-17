"""Radiotap header parsing shared by live RX metadata and pcap replay.

The two-pass layout rule is preserved from the accepted stage-2 hardening:

1. First criterion: the walk end must fall inside ``[it_len - 4, it_len]``
   (up to three trailing padding bytes) and the channel frequency must be in
   the valid range.
2. Second criterion: frequency range alone, used only when an unknown field
   stopped the walk early.
3. Fallback: report RSSI without guessing a channel.

Both aligned and tightly packed radiotap layouts are accepted.
"""

from __future__ import annotations

import struct

#: bit -> (length, alignment) for the classic radiotap fields we need.
_RT_FIELD = {
    0: (8, 8),    # TSFT
    1: (1, 1),    # Flags
    2: (1, 1),    # Rate
    3: (4, 2),    # Channel (freq u16 + flags u16)
    4: (2, 2),    # FHSS
    5: (1, 1),    # dBm Antenna Signal
    6: (1, 1),    # dBm Antenna Noise
    7: (2, 2),    # Lock Quality
    8: (2, 2),    # TX Attenuation
    9: (2, 2),    # dB TX Attenuation
    10: (2, 2),   # dBm TX Attenuation
    11: (1, 1),   # Antenna
    12: (1, 1),   # dB Antenna Signal
    14: (2, 2),   # RX Flags
    15: (2, 2),   # TX Flags
    16: (1, 1),   # MCS (superseded by bit 19)
    19: (3, 1),   # MCS
    20: (8, 1),   # A-MPDU
    21: (12, 2),  # VHT
}

VALID_FREQ_RANGE = (2400, 7125)


def freq_to_channel(freq: int) -> int | None:
    """Map an 802.11 centre frequency in MHz to a channel number."""
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 4910 <= freq <= 4980:
        return (freq - 4000) // 5
    if 5000 <= freq <= 5995:  # 5 GHz and 6 GHz use the same formula here.
        return (freq - 5000) // 5
    return None


def channel_to_freq(channel: int | None, band: str | None = None) -> int | None:
    """Map a channel number back to a centre frequency in MHz."""
    if channel is None:
        return None
    try:
        ch = int(channel)
    except (TypeError, ValueError):
        return None
    if ch <= 0:
        return None
    if band == "2.4GHz" or (band is None and ch <= 14):
        return 2484 if ch == 14 else 2407 + 5 * ch
    if band == "6GHz" or (band is None and ch > 196):
        return 5950 + 5 * ch
    return 5000 + 5 * ch


def parse_radiotap(pkt: bytes | None) -> tuple[int | None, int | None, int]:
    """Return ``(rssi, channel, it_len)`` from a radiotap-prefixed packet.

    ``it_len`` is the declared header length, clamped to the packet length.
    """
    if pkt is None or len(pkt) < 8:
        return None, None, 0
    _ver, _pad, it_len = struct.unpack_from("<BBH", pkt, 0)
    present = struct.unpack_from("<I", pkt, 4)[0]
    it_len = min(it_len, len(pkt))

    candidates: list[tuple[int | None, int | None, int]] = []
    for aligned in (True, False):
        rssi = None
        freq = None
        off = 8
        bit = 0
        while bit < 32 and off < it_len:
            if not (present >> bit) & 1:
                bit += 1
                continue
            spec = _RT_FIELD.get(bit)
            if spec is None:
                break
            size, align = spec
            if aligned:
                off = (off + align - 1) & ~(align - 1)
            if off + size > len(pkt):
                break
            if bit == 3:  # Channel
                freq = struct.unpack_from("<H", pkt, off)[0]
            elif bit == 5:  # dBm Antenna Signal
                byte = pkt[off]
                rssi = byte - 256 if byte > 127 else byte
            off += size
            bit += 1
        candidates.append((rssi, freq, off))

    def freq_ok(freq: int | None) -> bool:
        return freq is not None and VALID_FREQ_RANGE[0] <= freq <= VALID_FREQ_RANGE[1]

    for rssi, freq, walk_end in candidates:
        if rssi is not None and freq_ok(freq) and (it_len - 4) <= walk_end <= it_len:
            return rssi, freq_to_channel(freq), it_len
    for rssi, freq, _walk_end in candidates:
        if rssi is not None and freq_ok(freq):
            return rssi, freq_to_channel(freq), it_len
    for rssi, _freq, _walk_end in candidates:
        if rssi is not None:
            return rssi, None, it_len
    return None, None, it_len


def strip_radiotap(pkt: bytes) -> bytes:
    """Return the 802.11 frame bytes after the radiotap header."""
    _, _, it_len = parse_radiotap(pkt)
    return pkt[it_len:] if it_len else pkt


def radiotap_badfcs(pkt: bytes | None) -> bool:
    """Read the radiotap Flags BADFCS bit (present bit 1, byte 8, mask 0x40)."""
    if pkt is None or len(pkt) < 9:
        return False
    present = struct.unpack_from("<I", pkt, 4)[0]
    if not (present >> 1) & 1:
        return False
    return bool(pkt[8] & 0x40)
