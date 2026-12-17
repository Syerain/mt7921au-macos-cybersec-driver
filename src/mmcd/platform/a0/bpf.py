"""BPF 设备封装：libc/ioctl 原语、/dev/bpfN 读写、缓冲区解析与只读 preflight。

平台事实（源码级，对应 A0 平台可行性设计文档 第二章）
    * XNU 在 bsd/net/bpf.c 的 bpf_make_dev_t() 里用
      devfs_make_node(..., UID_ROOT, GID_WHEEL, 0600, "bpf%d", i) 创建设备节点，
      因此 /dev/bpf* 只有 root 可读写；节点按需创建，必须按 minor 顺序尝试打开。
    * macOS bpf.h 只有 BIOCGSEESENT / BIOCSSEESENT，没有 FreeBSD 的
      BIOCSDIRECTION / BIOCGDIRECTION。因此“只读入向”的等价做法是
      BIOCSSEESENT=0（=BPF_D_IN）。
    * bpfwrite（XNU bsd/net/bpf.c）：
        BIOCSHDRCMPLT=1 → bpf_movein(hlen=0, sockp=NULL) → dlil_output(RAW)
                          ⇒ 用户给的以太头（含源 MAC）原样发出；
        BIOCSHDRCMPLT=0（默认）→ bpf_movein 把前 14 字节搬进 sockaddr →
                          dlil_output(PF_INET) 由内核重建以太头
                          ⇒ 源 MAC 被换成网卡 MAC。这正是 A0-4 的实验原理。
    * 单包 write(fd, frame_bytes) 不需要 bpf_hdr 前缀（bpf_movein 直接取帧字节；
      libpcap pcap_inject_bpf 同样直接 write）。
"""

from __future__ import annotations

import ctypes
import errno
import glob
import os
import re
import select
import struct
import time

from .constants import (
    BIOCFLUSH,
    BIOCGBLEN,
    BIOCGDLT,
    BIOCGHDRCMPLT,
    BIOCGSEESENT,
    BIOCGSTATS,
    BIOCIMMEDIATE,
    BIOCPROMISC,
    BIOCSBLEN,
    BIOCSETIF,
    BIOCSHDRCMPLT,
    BIOCSSEESENT,
    BIOCVERSION,
    BPF_BUFFER_DEFAULT,
    DLT_NAMES,
    IOCTL_NAMES,
    MAX_BPF_OPEN,
)

# ============================================================================
# 3. libc / ctypes 封装
# ============================================================================

_libc = None


def _get_libc():
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        try:
            _libc.ioctl.restype = ctypes.c_int
        except AttributeError:
            pass
    return _libc


def _ioctl(fd, request, arg=None):
    """调用 ioctl；返回 (rc, errno)。arg 为 ctypes 结构/缓冲区/None。"""
    libc = _get_libc()
    ctypes.set_errno(0)
    try:
        if arg is None:
            rc = libc.ioctl(ctypes.c_int(fd), ctypes.c_ulong(request))
        else:
            rc = libc.ioctl(ctypes.c_int(fd), ctypes.c_ulong(request), arg)
    except (OSError, AttributeError) as exc:  # 理论上不会发生
        return -1, getattr(exc, "errno", errno.EIO)
    return rc, ctypes.get_errno()


def _strerr(err):
    if not err:
        return None
    try:
        return os.strerror(err)
    except (ValueError, OSError):
        return "errno=%d" % err


def _ioctl_name(req):
    return IOCTL_NAMES.get(req, "0x%08x" % req)


# ============================================================================
# 4. BPF 设备封装
# ============================================================================


def _parse_bpf_buffer(buf):
    """把一次 read() 返回的 BPF 缓冲区解析成包头列表。

    macOS LP64 上 struct BPF_TIMEVAL = timeval32（8 字节），因此 bpf_hdr 布局：
        off 0  : int32 tv_sec
        off 4  : int32 tv_usec
        off 8  : uint32 bh_caplen
        off 12 : uint32 bh_datalen
        off 16 : uint16 bh_hdrlen      （以太接口通常 18）
    包与包之间按 4 字节对齐；不要用 sizeof(struct bpf_hdr)（内核里是 18 不是 20）。
    """
    packets = []
    off = 0
    n = len(buf)
    while off + 18 <= n:
        try:
            tv_sec, tv_usec, caplen, datalen, hdrlen = struct.unpack_from("<iiIIH", buf, off)
        except struct.error:
            break
        if hdrlen < 18 or hdrlen > 128:
            break
        if caplen > 262144 or datalen > 262144:
            break
        start = off + hdrlen
        end = start + caplen
        if end > n:
            break
        packets.append(
            {
                "tv_sec": tv_sec,
                "tv_usec": tv_usec,
                "caplen": caplen,
                "datalen": datalen,
                "hdrlen": hdrlen,
                "data": buf[start:end],
            }
        )
        off = (end + 3) & ~3
    return packets


def _bpf_device_candidates():
    """按 XNU bpfopen() 的编程模型枚举 BPF 设备。

    源码依据（bsd/net/bpf.c bpfopen）：/dev/bpf* 的节点是按需创建的，
    “New device nodes are created on demand when opening the last one. The programming
    model is for processes to loop on the minor starting at 0 as long as EBUSY is
    returned.” 因此必须按 minor 顺序一直尝试，而不是只试已存在的节点。
    """
    cands = []
    if os.path.exists("/dev/bpf"):
        cands.append("/dev/bpf")
    found = []
    for path in glob.glob("/dev/bpf*"):
        m = re.fullmatch(r"/dev/bpf(\d+)", path)
        if m:
            found.append((int(m.group(1)), path))
    found.sort()
    cands.extend(path for _, path in found)
    cands.extend("/dev/bpf%d" % i for i in range(MAX_BPF_OPEN))
    seen = set()
    out = []
    for path in cands:
        if path not in seen:
            seen.add(path)
            out.append(path)
    return out


class BPFDevice:
    """一个 /dev/bpfN 句柄（绑定到单个接口）。"""

    def __init__(self, iface):
        self.iface = iface
        self.fd = -1
        self.dev_path = None
        self.blen = 4096
        self.dlt = None
        self.ioctl_log = []
        self.open_error = None
        self.read_error = None

    # ---- 生命周期 ----
    def open(self):
        attempts = []
        for path in _bpf_device_candidates():
            try:
                fd = os.open(path, os.O_RDWR)
            except OSError as exc:
                attempts.append({"path": path, "errno": exc.errno, "err": _strerr(exc.errno)})
                if exc.errno in (errno.EACCES, errno.EPERM):
                    self.open_error = "permission_denied"
                    break
                continue
            self.fd = fd
            self.dev_path = path
            try:
                os.set_blocking(fd, False)
            except OSError:
                pass
            return {"ok": True, "device": path, "attempts": attempts[:6]}
        if self.open_error is None:
            self.open_error = "open_failed"
        return {
            "ok": False,
            "reason": self.open_error,
            "attempts": attempts[:8],
            "hint": "macOS 的 /dev/bpf* 由内核以 root:wheel 0600 创建，需要 sudo 运行本工具。",
        }

    def close(self):
        if self.fd >= 0:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = -1

    # ---- ioctl 原语 ----
    def _raw(self, req, arg=None):
        rc, err = _ioctl(self.fd, req, arg)
        if rc != 0 and err:
            self.ioctl_log.append({"ioctl": _ioctl_name(req), "errno": err, "err": _strerr(err)})
        return rc, err

    def _get_uint(self, req):
        val = ctypes.c_uint(0)
        rc, err = self._raw(req, ctypes.byref(val))
        if rc != 0:
            return None, err
        return val.value, 0

    def _set_uint(self, req, value):
        val = ctypes.c_uint(int(value) & 0xFFFFFFFF)
        rc, err = self._raw(req, ctypes.byref(val))
        return rc == 0, err

    def set_blen(self, size):
        return self._set_uint(BIOCSBLEN, size)

    def get_blen(self):
        val, err = self._get_uint(BIOCGBLEN)
        if val is None:
            return None
        self.blen = val
        return val

    def get_dlt(self):
        val, err = self._get_uint(BIOCGDLT)
        if val is None:
            return None
        self.dlt = val
        return val

    def get_version(self):
        buf = ctypes.create_string_buffer(4)
        rc, err = self._raw(BIOCVERSION, buf)
        if rc != 0:
            return None
        major, minor = struct.unpack("<HH", buf.raw[:4])
        return {"major": major, "minor": minor}

    def set_immediate(self, on=1):
        log = None
        ok, err = self._set_uint(BIOCIMMEDIATE, 1 if on else 0)
        if not ok:
            log = err
        return {"ok": ok, "errno": log, "err": _strerr(log)}

    def set_promisc(self):
        rc, err = self._raw(BIOCPROMISC)
        return {"ok": rc == 0, "errno": err, "err": _strerr(err)}

    def set_hdrcmplt(self, on):
        ok, err = self._set_uint(BIOCSHDRCMPLT, 1 if on else 0)
        return {"ok": ok, "errno": err, "err": _strerr(err)}

    def get_hdrcmplt(self):
        val, _ = self._get_uint(BIOCGHDRCMPLT)
        return val

    def set_seesent(self, on):
        ok, err = self._set_uint(BIOCSSEESENT, 1 if on else 0)
        return {"ok": ok, "errno": err, "err": _strerr(err)}

    def get_seesent(self):
        val, _ = self._get_uint(BIOCGSEESENT)
        return val

    def flush(self):
        rc, err = self._raw(BIOCFLUSH)
        return rc == 0

    def stats(self):
        buf = ctypes.create_string_buffer(8)
        rc, err = self._raw(BIOCGSTATS, buf)
        if rc != 0:
            return {"ok": False, "errno": err, "err": _strerr(err)}
        recv, drop = struct.unpack("<II", buf.raw[:8])
        return {"ok": True, "recv": recv, "drop": drop}

    def bind(self):
        name = (self.iface or "").encode("ascii", "replace")
        if not name or len(name) >= 16:
            return {"ok": False, "reason": "invalid_iface_name", "iface": self.iface}
        ifr = ctypes.create_string_buffer(32)  # macOS struct ifreq = 32 字节
        ifr.value = name
        rc, err = self._raw(BIOCSETIF, ifr)
        if rc == 0:
            return {"ok": True}
        reason = "bind_failed"
        if err == errno.ENXIO:
            reason = "no_such_interface"
        elif err == errno.ENETDOWN:
            reason = "interface_down"
        return {"ok": False, "reason": reason, "errno": err, "err": _strerr(err)}

    # ---- 配置 ----
    def setup(self, buffer_bytes=BPF_BUFFER_DEFAULT, immediate=True, promiscuous=False):
        report = {"iface": self.iface}
        opened = self.open()
        report["open"] = opened
        if not opened.get("ok"):
            return report
        size_used = None
        size_errors = []
        for size in (buffer_bytes, 65536, 16384, 4096):
            ok, err = self.set_blen(size)
            if ok:
                size_used = size
                break
            size_errors.append({"size": size, "errno": err, "err": _strerr(err)})
        report["buffer_request"] = {"size": size_used, "errors": size_errors}
        report["bind"] = self.bind()
        if not report["bind"].get("ok"):
            return report
        report["blen"] = self.get_blen()
        dlt = self.get_dlt()
        report["dlt"] = dlt
        report["dlt_name"] = DLT_NAMES.get(dlt)
        report["version"] = self.get_version()
        if immediate:
            report["immediate"] = self.set_immediate(1)
        if promiscuous:
            report["promisc"] = self.set_promisc()
        report["hdrcmplt"] = self.get_hdrcmplt()
        report["seesent"] = self.get_seesent()
        return report

    # ---- 读写 ----
    def write_frame(self, frame):
        try:
            n = os.write(self.fd, frame)
            return {"ok": n == len(frame), "n": n, "errno": 0, "err": None}
        except OSError as exc:
            return {"ok": False, "n": 0, "errno": exc.errno, "err": _strerr(exc.errno)}

    def read_packets(self, duration_s, max_packets=4096):
        packets = []
        deadline = time.monotonic() + duration_s
        while time.monotonic() < deadline and len(packets) < max_packets:
            remain = deadline - time.monotonic()
            if remain <= 0:
                break
            try:
                ready, _, _ = select.select([self.fd], [], [], min(remain, 0.2))
            except (OSError, ValueError) as exc:
                self.read_error = str(exc)
                break
            if not ready:
                continue
            try:
                buf = os.read(self.fd, self.blen)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError as exc:
                self.read_error = _strerr(exc.errno) or str(exc)
                break
            if not buf:
                time.sleep(0.005)
                continue
            packets.extend(_parse_bpf_buffer(buf))
        return packets

    def capability_report(self):
        """只读能力报告（不改变接口/不发帧）。"""
        info = self.setup(buffer_bytes=BPF_BUFFER_DEFAULT, immediate=True, promiscuous=False)
        info["stats"] = self.stats()
        return info


def _bpf_preflight(iface):
    """打开→绑定→取 DLT 等，并立刻关闭（不发送任何帧）。"""
    dev = BPFDevice(iface)
    try:
        report = dev.capability_report()
    finally:
        dev.close()
    return report
