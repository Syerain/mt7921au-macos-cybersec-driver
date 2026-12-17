"""Lenient 802.11 frame parsing used by reconnaissance and relay decisions.

This module contains only pure byte parsing. It has no USB, timing, or OS
dependencies, so the same code serves live captures and offline pcap replay.

Normative references: IEEE 802.11-2020 clauses 9.2 (frame format), 9.4.2
(elements), and 9.4.2.27.2 (VHT Capabilities).
"""

from __future__ import annotations

import struct

FTYPE_MGMT, FTYPE_CTRL, FTYPE_DATA = 0, 1, 2

EID_SSID = 0
EID_DS = 3
EID_HT_CAP = 45
EID_VHT_CAP = 191
EID_EXT = 255
EXT_EID_HE_CAPS = 35

#: Management fixed-parameter lengths for the client-originated frames whose
#: capability IEs we inspect. Indexed by subtype; value is the IE chain offset.
_MGMT_IE_OFFSET = {0: 28, 2: 34, 4: 24}


def mac_str(raw: bytes) -> str:
    """Format six address bytes as lower-case colon-separated text."""
    return ":".join(f"{byte:02x}" for byte in raw[:6])


def is_multicast(mac: str | None) -> bool:
    """Return True for group-addressed MACs (I/G bit set)."""
    if not mac:
        return False
    if mac.startswith(("01:00:5e:", "33:33:")) or mac == "ff:ff:ff:ff:ff:ff":
        return True
    try:
        return bool(int(mac[0:2], 16) & 1)
    except ValueError:
        return False


def frame_kind(frame: bytes | None) -> tuple[int, int, bool, bool] | None:
    """Return ``(ftype, subtype, to_ds, from_ds)`` or None for short frames."""
    if frame is None or len(frame) < 2:
        return None
    fc = struct.unpack_from("<H", frame, 0)[0]
    return (fc >> 2) & 3, (fc >> 4) & 0xF, bool(fc & 0x100), bool(fc & 0x200)


def _fc(frame: bytes) -> int:
    return struct.unpack_from("<H", frame, 0)[0]


def is_scaffold(frame: bytes | None) -> bool:
    """Detect the driver's scaffold pseudo-frame: Data subtype 0, three equal
    addresses, and an all-zero payload. Such frames can dominate captures and
    must not enter identity or evidence tables."""
    if frame is None or len(frame) < 25:
        return False
    return (
        ((frame[0] >> 2) & 3) == FTYPE_DATA
        and ((frame[0] >> 4) & 0xF) == 0
        and frame[4:10] == frame[10:16] == frame[16:22]
        and all(byte == 0 for byte in frame[24:])
    )


def addr_roles(frame: bytes | None) -> tuple[str | None, str | None, str | None] | None:
    """Return ``(ta, ra, addr3)`` for a frame.

    Control frames carry only RA; short frames return None. ``ra`` is address 1
    and ``ta`` is address 2, matching the association criteria used by recon.
    """
    if frame is None or len(frame) < 10:
        return None
    kind = frame_kind(frame)
    if kind is None:
        return None
    ftype, _sub, _to_ds, _from_ds = kind
    ra = mac_str(frame[4:10])
    if ftype == FTYPE_CTRL or len(frame) < 22:
        return (None, ra, None)
    return mac_str(frame[10:16]), ra, mac_str(frame[16:22])


def qos_offset(frame: bytes) -> int:
    """Offset of the QoS Control field (24 B, or 30 B for four-address data)."""
    kind = frame_kind(frame)
    four_address = bool(kind and kind[2] and kind[3])
    return 30 if four_address else 24


def is_amsdu(frame: bytes | None) -> bool:
    """True when a QoS Data frame has QoS Control bit 7 (A-MSDU present) set."""
    kind = frame_kind(frame)
    if not kind or kind[0] != FTYPE_DATA or not (kind[1] & 0x08):
        return False
    off = qos_offset(frame)
    if len(frame) < off + 2:
        return False
    return bool(struct.unpack_from("<H", frame, off)[0] & 0x0080)


def split_amsdu(frame: bytes) -> list[bytes]:
    """Split a QoS A-MSDU frame into 802.11-style subframe byte strings.

    Each subframe is ``DA(6) SA(6) Length(2, big endian) MSDU(padded to 4)``.
    Protected frames return an empty list. The LLC/SNAP header stays inside the
    subframe for the evidence layer to consume.
    """
    kind = frame_kind(frame)
    if not kind or kind[0] != FTYPE_DATA or not (kind[1] & 0x08):
        return [frame] if frame else []
    if _fc(frame) & (1 << 14):
        return []
    off = qos_offset(frame) + 2
    out: list[bytes] = []
    n = len(frame)
    while off + 14 <= n:
        # The A-MSDU subframe Length field is network byte order, unlike the
        # little-endian 802.11 header. Real captures break if read little endian.
        dlen = struct.unpack_from(">H", frame, off + 12)[0]
        if dlen == 0 or off + 14 + dlen > n:
            break
        out.append(frame[off : off + 14 + dlen])
        off += (14 + dlen + 3) & ~3
    return out


def _walk_ies(blob: bytes) -> list[tuple[int, bytes]]:
    """Lenient IE walker: stop at the first truncated tail element.

    Builder-side validation lives in ``frames.iter_ies`` and is strict. Passive
    parsing must not crash on truncated over-the-air frames.
    """
    out: list[tuple[int, bytes]] = []
    off = 0
    n = len(blob)
    while off + 2 <= n:
        eid, elen = blob[off], blob[off + 1]
        off += 2
        if off + elen > n:
            break
        out.append((eid, blob[off : off + elen]))
        off += elen
    return out


def mgmt_caps(frame: bytes | None) -> dict[str, bool]:
    """Extract HT/VHT/VHT-160/HE capability flags from client management frames.

    Only AssocReq/ReassocReq/ProbeReq are used. VHT Capabilities Info bits B0-B1
    encode Supported Channel Width Set (2 = 160 MHz, 3 = 80+80 MHz); bit 2 is
    Rx LDPC and must not be used as the 160 MHz test.
    """
    out = {"ht": False, "vht": False, "vht_160": False, "he": False}
    kind = frame_kind(frame)
    if not kind or kind[0] != FTYPE_MGMT or kind[1] not in _MGMT_IE_OFFSET:
        return {}
    off = _MGMT_IE_OFFSET[kind[1]]
    seen = False
    for eid, val in _walk_ies(frame[off:]):
        if eid == EID_HT_CAP and len(val) >= 2:
            out["ht"] = True
            seen = True
        elif eid == EID_VHT_CAP and len(val) >= 4:
            out["vht"] = True
            out["vht_160"] = (val[0] & 0x03) >= 2
            seen = True
        elif eid == EID_EXT and len(val) >= 1 and val[0] == EXT_EID_HE_CAPS:
            out["he"] = True
            seen = True
    return out if seen else {}


def classify_phy(caps: dict[str, bool] | None) -> str | None:
    """Qualify a client's PHY capability set for S5 reconnect classification."""
    if not caps:
        return None
    if caps.get("he"):
        return "wifi6_or_newer"
    if caps.get("vht_160"):
        return "vht160_no_he (AC9560-class)"
    if caps.get("vht"):
        return "vht_no_160_no_he (RTL8822CE-class)"
    if caps.get("ht"):
        return "ht_only"
    return None


def parse_mgmt_meta(frame: bytes) -> dict:
    """Extract SSID, AID, and DS channel from management frames without rxd.

    This replaces the old optional ``import rxd`` path in chanscan so that pcap
    replay and live captures produce the same metadata. Fields are only present
    when the frame carries them. A hidden SSID is reported as ``"<hidden>"``.
    """
    kind = frame_kind(frame)
    if not kind or kind[0] != FTYPE_MGMT:
        return {}
    subtype = kind[1]
    out: dict = {}
    if subtype in (1, 3):  # AssocResp / ReassocResp
        if len(frame) >= 30:
            _cap, _status, aid = struct.unpack_from("<HHH", frame, 24)
            out["aid"] = aid & 0x3FFF
            _walk_meta_ies(frame[30:], out)
        return out
    if subtype in (0, 2, 4):  # AssocReq / ReassocReq / ProbeReq
        _walk_meta_ies(frame[_MGMT_IE_OFFSET[subtype] :], out)
        return out
    if subtype in (5, 8):  # ProbeResp / Beacon
        if len(frame) >= 36:
            _walk_meta_ies(frame[36:], out)
        return out
    return out


def _walk_meta_ies(blob: bytes, out: dict) -> None:
    for eid, val in _walk_ies(blob):
        if eid == EID_SSID:
            if not val:
                out["ssid"] = "<hidden>"
            else:
                try:
                    out["ssid"] = val.decode("utf-8")
                except UnicodeDecodeError:
                    out["ssid"] = repr(val)
        elif eid == EID_DS and len(val) >= 1:
            out["channel"] = val[0]
