"""A0-2：utun 是否只支持 L3。

平台事实（XNU bsd/net/if_utun.c）：utun 的 BPF 点是 bpf_tap_in/out(..., DLT_NULL, ...)，
ABI 首 4 字节是地址族，只承载 L3，不能承载以太帧。本检查读取现存 utun 接口与 BPF DLT，
可选地用 --create-probe 临时创建一个未配置 utun 并在关闭 fd 时销毁。
"""

from __future__ import annotations

import ctypes

from . import host
from .bpf import _bpf_preflight, _get_libc, _strerr
from .constants import (
    AF_SYS_CONTROL,
    AF_SYSTEM,
    CTLIOCGINFO,
    DLT_EN10MB,
    DLT_NAMES,
    SYSPROTO_CONTROL,
    UTUN_CONTROL_NAME,
    UTUN_OPT_IFNAME,
)
from .netif import list_interfaces


def _utun_interfaces():
    ifaces, res = list_interfaces()
    names = [name for name in ifaces if name.startswith("utun")]
    return names, ifaces, res


class _CtlInfo(ctypes.Structure):
    _fields_ = [
        ("ctl_id", ctypes.c_uint32),
        ("ctl_name", ctypes.c_char * 96),
    ]


class _SockaddrCtl(ctypes.Structure):
    _fields_ = [
        ("sc_len", ctypes.c_ubyte),
        ("sc_family", ctypes.c_ubyte),
        ("ss_sysaddr", ctypes.c_uint16),
        ("sc_id", ctypes.c_uint32),
        ("sc_unit", ctypes.c_uint32),
        ("sc_reserved", ctypes.c_uint32 * 5),
    ]


def utun_create_probe():
    """尝试创建一个 utun（不做任何配置，关闭 fd 即销毁）。用于证明“可创建但仅 L3”。"""
    libc = _get_libc()
    result = {"ok": False, "ifname": None, "errno": None, "err": None, "stage": None}
    ctypes.set_errno(0)
    try:
        fd = libc.socket(ctypes.c_int(AF_SYSTEM), ctypes.c_int(2), ctypes.c_int(SYSPROTO_CONTROL))
    except (OSError, AttributeError) as exc:
        result["stage"] = "socket"
        result["err"] = str(exc)
        return result
    if fd < 0:
        result["stage"] = "socket"
        result["errno"] = ctypes.get_errno()
        result["err"] = _strerr(result["errno"])
        return result
    try:
        info = _CtlInfo()
        info.ctl_id = 0
        info.ctl_name = UTUN_CONTROL_NAME
        ctypes.set_errno(0)
        rc = libc.ioctl(
            ctypes.c_int(fd), ctypes.c_ulong(CTLIOCGINFO), ctypes.byref(info)
        )
        if rc != 0:
            result["stage"] = "CTLIOCGINFO"
            result["errno"] = ctypes.get_errno()
            result["err"] = _strerr(result["errno"])
            return result
        sac = _SockaddrCtl()
        sac.sc_len = ctypes.sizeof(_SockaddrCtl)
        sac.sc_family = AF_SYSTEM
        sac.ss_sysaddr = AF_SYS_CONTROL
        sac.sc_id = info.ctl_id
        sac.sc_unit = 0  # 0 = 自动分配
        ctypes.set_errno(0)
        rc = libc.connect(ctypes.c_int(fd), ctypes.byref(sac), ctypes.c_int(ctypes.sizeof(sac)))
        if rc != 0:
            result["stage"] = "connect"
            result["errno"] = ctypes.get_errno()
            result["err"] = _strerr(result["errno"])
            return result
        buf = ctypes.create_string_buffer(64)
        buflen = ctypes.c_uint32(64)
        ctypes.set_errno(0)
        rc = libc.getsockopt(
            ctypes.c_int(fd),
            ctypes.c_int(SYSPROTO_CONTROL),
            ctypes.c_int(UTUN_OPT_IFNAME),
            buf,
            ctypes.byref(buflen),
        )
        if rc != 0:
            result["stage"] = "getsockopt(UTUN_OPT_IFNAME)"
            result["errno"] = ctypes.get_errno()
            result["err"] = _strerr(result["errno"])
            return result
        result["ok"] = True
        result["ifname"] = buf.value.decode("utf-8", "replace")
        return result
    finally:
        libc.close(ctypes.c_int(fd))


def check_utun(args):
    env = host._envelope(
        "A0-2",
        "utun-check",
        transmits=False,
        verdict="not_run",
        confidence="none",
    )
    if host._guard_macos(env):
        env["fields"] = {
            "utun_present": None,
            "dlt": None,
            "l2_capable": False,
            "l3_capable": True,
        }
        return env

    names, ifaces, ifconfig_res = _utun_interfaces()
    details = []
    observed_dlts = []
    for name in names[:4]:
        info = ifaces[name]
        detail = {
            "iface": name,
            "flags": info["flags"],
            "is_pointopoint": "POINTOPOINT" in info["flags"],
            "has_ether": info.get("ether") is not None,
            "ipv4": info.get("ipv4"),
            "inet6": info.get("inet6", [])[:4],
            "bpf": None,
        }
        report = _bpf_preflight(name)
        detail["bpf"] = report if isinstance(report, dict) else None
        dlt = report.get("dlt") if isinstance(report, dict) else None
        detail["bpf_dlt"] = dlt
        detail["bpf_dlt_name"] = DLT_NAMES.get(dlt)
        if dlt is not None:
            observed_dlts.append(dlt)
        details.append(detail)

    create = None
    if getattr(args, "create_probe", False):
        create = utun_create_probe()

    # 结论判定
    dlt_known = observed_dlts[0] if observed_dlts else None
    if dlt_known is not None:
        l2_capable = dlt_known == DLT_EN10MB
        basis = "已在 %s 上实测 BPF DLT=%s" % (details[0]["iface"], DLT_NAMES.get(dlt_known))
        confidence = "high"
    else:
        l2_capable = False
        if names:
            # Observed on macOS 14.5/M1: /dev/bpf0 opens as root, but
            # BIOCSETIF on utunN fails with ENXIO ("no_such_interface").
            # Do not claim "no utun exists" or "successful BPF measurement".
            basis = (
                "存在 %d 个 utun 实例，但 BPF 绑定或打开未获得 DLT；"
                "依据 XNU bsd/net/if_utun.c：BPF 点是 bpf_tap_in/out(..., DLT_NULL, ...)，"
                "ABI 首 4 字节为地址族，接口 flags 含 IFF_POINTOPOINT、无 ether 头 → 只承载 L3"
                % len(names)
            )
        else:
            basis = (
                "无现存 utun 实例可供 BPF 实测；依据 XNU bsd/net/if_utun.c："
                "BPF 点是 bpf_tap_in/out(..., DLT_NULL, ...)，ABI 首 4 字节为地址族，"
                "接口 flags 含 IFF_POINTOPOINT、无 ether 头 → 只承载 L3"
            )
        confidence = "medium"

    verdict = "fail" if not l2_capable else "pass"
    fields = {
        "utun_present": len(names) > 0,
        "utun_names": names[:8],
        "dlt": dlt_known,
        "dlt_name": DLT_NAMES.get(dlt_known) if dlt_known is not None else None,
        "l2_capable": bool(l2_capable),
        "l3_capable": True,
        "create_probe_ok": (create or {}).get("ok"),
    }
    evidence = {
        "basis": basis,
        "utun_details": details,
        "create_probe": create,
        "abi_note": (
            "utun 用户态 ABI：read()/write() 的数据是 4 字节地址族（网络字节序）+ IP 包，"
            "没有以太网头；因此无法承载 ARP 之外的 L2 语义（A1 的 D3 组播/D4 ARP 透传需要完整以太帧）。"
        ),
        "expected": "A0-2 预期为“仅 L3”。utun 仍是 A2 NAT 形态的合法承载层。",
    }
    env.update(
        {
            "verdict": verdict,
            "confidence": confidence,
            "fields": fields,
            "evidence": evidence,
        }
    )
    env["notes"].append(
        "本检查只读；--create-probe 会临时创建一个未配置的 utun 并在关闭 fd 时销毁，不影响网络。"
    )
    if verdict == "fail":
        env["next_steps"].append(
            "确认 utun 仅 L3 → 只能用于 A2（NAT，靶机换 IP + 重认证）；A1 的 L2 载体请走 BPF（A0-3/A0-4）。"
        )
    return env
