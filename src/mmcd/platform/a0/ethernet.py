"""MAC/IP 编解码、以太网/ARP/探针帧构造解析与 token 匹配。"""

from __future__ import annotations

import os
import random
import re
import socket
import struct

from .constants import ETHERTYPE_A0_PROBE, ETHERTYPE_ARP, ETHERTYPE_IPV4, TOKEN_PREFIX


def mac_to_bytes(mac):
    parts = re.split(r"[:\-]", (mac or "").strip())
    if len(parts) != 6:
        raise ValueError("非法 MAC: %r" % (mac,))
    out = bytearray()
    for part in parts:
        if not re.fullmatch(r"[0-9a-fA-F]{1,2}", part):
            raise ValueError("非法 MAC: %r" % (mac,))
        out.append(int(part, 16))
    return bytes(out)


def mac_to_str(raw):
    if raw is None or len(raw) < 6:
        return None
    return ":".join("%02x" % b for b in raw[:6])


def normalize_mac(mac):
    try:
        return mac_to_str(mac_to_bytes(mac))
    except ValueError:
        return None


def is_valid_mac(mac):
    return normalize_mac(mac) is not None


def ip_to_bytes(ip):
    return socket.inet_aton(ip)


def ip_to_str(raw):
    try:
        return socket.inet_ntoa(raw)
    except (OSError, ValueError):
        return None


def is_valid_ipv4(ip):
    try:
        socket.inet_aton(ip)
        return ip.count(".") == 3
    except OSError:
        return False


def _random_locally_administered_mac():
    """随机的本地管理位 MAC（02:xx），不会与真实设备撞车。"""
    body = bytes([0x02]) + bytes(random.randint(0, 255) for _ in range(5))
    return mac_to_str(body)


def eth_frame(dst_mac, src_mac, ethertype, payload, pad_to=60):
    frame = mac_to_bytes(dst_mac) + mac_to_bytes(src_mac) + struct.pack("!H", ethertype) + payload
    if pad_to and len(frame) < pad_to:
        frame += b"\x00" * (pad_to - len(frame))
    return frame


def probe_token(tag, index):
    """唯一 token：tag + 序号 + 4 字节随机，用于在观察侧精确识别我们注入的帧。"""
    tag_b = tag.encode("ascii", "replace")[:8]
    return TOKEN_PREFIX + tag_b + b"-" + struct.pack("!I", index) + os.urandom(4)


def probe_frame(dst_mac, src_mac, token, payload_extra=b""):
    payload = token + payload_extra
    if len(payload) < 32:
        payload += b"\x00" * (32 - len(payload))
    return eth_frame(dst_mac, src_mac, ETHERTYPE_A0_PROBE, payload)


def arp_frame(op, sha_mac, spa_ip, tha_mac, tpa_ip, dst_mac, pad_to=60):
    body = struct.pack("!HHBBH", 1, ETHERTYPE_IPV4, 6, 4, op)
    body += mac_to_bytes(sha_mac) + ip_to_bytes(spa_ip) + mac_to_bytes(tha_mac) + ip_to_bytes(tpa_ip)
    return eth_frame(dst_mac, sha_mac, ETHERTYPE_ARP, body, pad_to=pad_to)


def parse_arp(data):
    if data is None or len(data) < 42:
        return None
    if data[12:14] != struct.pack("!H", ETHERTYPE_ARP):
        return None
    try:
        htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", data[14:22])
    except struct.error:
        return None
    if htype != 1 or ptype != ETHERTYPE_IPV4 or hlen != 6 or plen != 4:
        return None
    return {
        "op": op,
        "sha": mac_to_str(data[22:28]),
        "spa": ip_to_str(data[28:32]),
        "tha": mac_to_str(data[32:38]),
        "tpa": ip_to_str(data[38:42]),
    }


def frame_src_mac(data):
    if data is None or len(data) < 12:
        return None
    return mac_to_str(data[6:12])


def frame_dst_mac(data):
    if data is None or len(data) < 12:
        return None
    return mac_to_str(data[0:6])


def frame_ethertype(data):
    if data is None or len(data) < 14:
        return None
    return struct.unpack("!H", data[12:14])[0]


def match_tokens(packets, tokens):
    """在抓到的包里找 token；返回 {token: [packet, ...]}。"""
    tokens = list(tokens)
    found = {}
    for pkt in packets:
        data = pkt.get("data") or b""
        for tok in tokens:
            if tok in data:
                found.setdefault(tok, []).append(pkt)
    return found


def summarize_matches(found):
    out = []
    for tok, pkts in found.items():
        for pkt in pkts:
            out.append(
                {
                    "token": tok.hex(),
                    "src_mac": frame_src_mac(pkt["data"]),
                    "dst_mac": frame_dst_mac(pkt["data"]),
                    "ethertype": "0x%04x" % frame_ethertype(pkt["data"])
                    if frame_ethertype(pkt["data"]) is not None
                    else None,
                    "caplen": pkt.get("caplen"),
                }
            )
    return out
