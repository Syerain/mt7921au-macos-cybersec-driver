"""IP-layer evidence extraction from 802.11 Data frames.

Evidence is direction-aware: only uplink (STA to AP) evidence scores for the
Windows fingerprint, because downlink TTLs belong to servers. A-MSDU subframes
are split before LLC/SNAP decoding, and IPv6 Hop Limit is treated like IPv4 TTL.
"""

from __future__ import annotations

import struct

from .ieee80211 import (
    FTYPE_DATA,
    frame_kind,
    is_amsdu,
    qos_offset,
    split_amsdu,
)

_MSFT_DOMAINS = (b"msftncsi", b"msftconnecttest", b"windowsupdate", b"microsoft")

#: Tag weights for the Windows fingerprint. ``sum(weights)`` over a candidate's
#: evidence tags equals the score used by hopsearch; the 4-point threshold lives
#: in the recon policy, not here.
WINDOWS_TAG_WEIGHTS = {
    "ttl128": 3,
    "ms_dns": 3,
    "wsd": 3,
    "nbns": 3,
    "smb": 2,
    "rdp": 2,
    "win_opts": 2,
    "mss1460+df": 1,
}


def score_tags(tags) -> int:
    """Score a set of evidence tags using the frozen Windows fingerprint weights."""
    return sum(WINDOWS_TAG_WEIGHTS.get(tag, 0) for tag in tags)


def _parse_dns(qry: bytes, domains=_MSFT_DOMAINS) -> bool:
    """Minimal DNS question-section match for Microsoft connectivity domains."""
    if len(qry) < 14:
        return False
    low = qry.lower()
    return any(domain in low for domain in domains)


def _llc_payload(sub: bytes):
    """Strip the A-MSDU subframe or 802.11 payload wrapper to (ethertype, L3)."""
    if len(sub) >= 22 and sub[14:20] == b"\xaa\xaa\x03\x00\x00\x00":
        return struct.unpack_from(">H", sub, 20)[0], sub[22:]
    if len(sub) >= 8 and sub[:6] == b"\xaa\xaa\x03\x00\x00\x00":
        return struct.unpack_from(">H", sub, 6)[0], sub[8:]
    return None


def _dhcp_msg_type(udp_payload: bytes):
    """Return the DHCP message type after validating the magic cookie."""
    if len(udp_payload) < 244:
        return None
    if udp_payload[236:240] != b"\x63\x82\x53\x63":
        return None
    names = {1: "discover", 2: "offer", 3: "request", 5: "ack"}
    i = 240
    while i + 2 <= len(udp_payload):
        opt, olen = udp_payload[i], udp_payload[i + 1]
        if opt == 0:
            i += 1
            continue
        if opt == 255:
            break
        if opt == 53 and olen == 1:
            return names.get(udp_payload[i + 2])
        i += 2 + olen
    return None


def _ip_evidence(et: int, l3: bytes, uplink: bool):
    ev: dict = {}
    if et == 0x0800 and len(l3) >= 20 and (l3[0] >> 4) == 4:
        ihl = (l3[0] & 0xF) * 4
        proto = l3[9]
        ev["ttl"] = l3[8]
        ev["df"] = bool(l3[6] & 0x40)
        body = l3[ihl:]
    elif et == 0x86DD and len(l3) >= 40:
        proto = l3[6]
        ev["ttl"] = l3[7]  # Hop Limit; Windows IPv6 uses 128 as well.
        body = l3[40:]
    else:
        return None

    if proto == 17 and len(body) >= 8:  # UDP
        sport, dport, _ulen = struct.unpack_from(">HHH", body, 0)
        srv = dport if uplink else sport
        ev["proto"] = "UDP"
        ev["port"] = srv
        payload = body[8:]
        if srv == 137:
            ev["nbns"] = True
        if srv == 3702:
            ev["wsd"] = True
        if srv in (67, 68):
            msg_type = _dhcp_msg_type(payload)
            if msg_type:
                ev["dhcp_type"] = msg_type
        if srv == 53 and payload:
            ev["ms_dns"] = _parse_dns(payload)
    elif proto == 6 and len(body) >= 20:  # TCP
        sport, dport = struct.unpack_from(">HH", body, 0)
        srv = dport if uplink else sport
        ev["proto"] = "TCP"
        ev["port"] = srv
        if srv == 445:
            ev["smb"] = True
        if srv == 3389:
            ev["rdp"] = True
        doff = (body[12] >> 4) * 4
        opts = body[20:doff]
        # MSS + NOP + WS + NOP + NOP + SACKOK shape.
        if len(opts) >= 18 and opts[0] == 2 and opts[3] == 1 and opts[4] == 3:
            ev["win_opts"] = True
            ev["mss"] = struct.unpack_from(">H", opts, 2)[0]
    return ev or None


def frame_ip_evidence(frame: bytes, ta: str | None = None) -> list[dict]:
    """Return IP evidence dictionaries for one Data frame.

    ``ta`` is accepted for call-site compatibility; direction is derived from
    the ToDS and FromDS bits. A-MSDU frames are split into subframes. Protected
    payloads yield no evidence.
    """
    kind = frame_kind(frame)
    if not kind or kind[0] != FTYPE_DATA:
        return []
    if struct.unpack_from("<H", frame, 0)[0] & (1 << 14):
        return []
    uplink = bool(kind[2]) and not kind[3]
    if is_amsdu(frame):
        subs = split_amsdu(frame)
    else:
        payload_off = qos_offset(frame) + (2 if (kind[1] & 0x08) else 0)
        subs = [frame[payload_off:]]
    out: list[dict] = []
    for sub in subs:
        decoded = _llc_payload(sub)
        if not decoded:
            continue
        ev = _ip_evidence(decoded[0], decoded[1], uplink)
        if ev:
            ev["uplink"] = uplink
            out.append(ev)
    return out


def windows_score(ev: dict) -> int:
    """Score one evidence item for the Windows fingerprint (threshold 4)."""
    if not ev.get("uplink"):
        return 0
    return _windows_score_raw(ev)


def _windows_score_raw(ev: dict) -> int:
    score = 0
    if ev.get("ttl") == 128:
        score += 3
    if ev.get("ms_dns"):
        score += 3
    if ev.get("wsd") or ev.get("nbns"):
        score += 3
    if ev.get("smb") or ev.get("rdp"):
        score += 2
    if ev.get("win_opts"):
        score += 2
    if ev.get("mss") == 1460 and ev.get("df"):
        score += 1
    return score


def windows_evidence_tags(ev: dict) -> list[str]:
    """Return the exact fingerprint tags contributing to an uplink evidence item."""
    if not ev.get("uplink"):
        return []
    tags: list[str] = []
    if ev.get("ttl") == 128:
        tags.append("ttl128")
    if ev.get("ms_dns"):
        tags.append("ms_dns")
    if ev.get("wsd"):
        tags.append("wsd")
    if ev.get("nbns"):
        tags.append("nbns")
    if ev.get("smb"):
        tags.append("smb")
    if ev.get("rdp"):
        tags.append("rdp")
    if ev.get("win_opts"):
        tags.append("win_opts")
    if ev.get("mss") == 1460 and ev.get("df"):
        tags.append("mss1460+df")
    return tags
