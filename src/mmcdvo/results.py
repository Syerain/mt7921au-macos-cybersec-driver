"""Pure result parsing, classification, and summary helpers for mmcdvo.

This module has no Textual dependency so it can be tested in a base
environment. The TUI calls :func:`parse_stdout_json` in a worker thread and
then feeds the outcome into the summary builders below.
"""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass
from typing import Any

from .commands import CommandPlan
from .runner import (
    STATUS_CANCELLED,
    STATUS_LAUNCH_ERROR,
    STATUS_TIMEOUT,
    JobResult,
)

#: Raw stdout shown in the TUI is capped to keep very large JSON responsive.
#: The runner still captures the complete stdout; --out writes the full report.
RAW_DISPLAY_LIMIT = 120_000
TAIL_LINES = 20
TAIL_CHARS = 4000
MAX_LINES = 2000

STATUS_LABELS = {
    "pass": "通过",
    "fail": "失败",
    "warn": "警告",
    "skip": "跳过",
}


@dataclass(frozen=True)
class ParsedOutput:
    """Result of parsing stdout as one JSON report object."""

    payload: dict | None
    error: str | None


@dataclass(frozen=True)
class ResultVerdict:
    """Classification of a finished job with respect to the frontend action."""

    kind: str
    level: str  # "success" | "warning" | "error"
    title: str
    detail: str = ""

    @property
    def is_error(self) -> bool:
        return self.level == "error"


# ---------------------------------------------------------------------------
# text helpers
# ---------------------------------------------------------------------------


def display_width(text: str) -> int:
    """Approximate terminal cell width (wide East Asian characters count 2)."""
    width = 0
    for char in text:
        width += 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
    return width


def clip_display(text: str, width: int, *, marker: str = "...") -> str:
    """Clip ``text`` to at most ``width`` terminal cells, appending a marker."""
    if width <= 0:
        return ""
    if display_width(text) <= width:
        return text
    budget = max(width - display_width(marker), 0)
    out: list[str] = []
    used = 0
    for char in text:
        char_width = 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
        if used + char_width > budget:
            break
        out.append(char)
        used += char_width
    return "".join(out) + marker


def tail_text(text: str | None, *, max_lines: int = TAIL_LINES, max_chars: int = TAIL_CHARS) -> str:
    """Return the last lines of ``text``; empty input is rendered explicitly."""
    if not text or not text.strip():
        return "（空）"
    normalized = text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
    lines = normalized.split("\n")
    tail = "\n".join(lines[-max_lines:])
    clipped = len(tail) > max_chars
    if clipped:
        tail = tail[-max_chars:]
    if len(lines) > max_lines or clipped:
        return "...（仅显示尾部）...\n" + tail
    return tail


def truncate_for_display(text: str, *, limit: int = RAW_DISPLAY_LIMIT) -> str:
    """Cap text written to the raw output panel; full text stays in JobResult."""
    if len(text) <= limit:
        return text
    return (
        text[:limit]
        + f"\n\n...（显示已截断：原始输出共 {len(text)} 字符，仅显示前 {limit} 字符；"
        "完整内容可用 --out 落盘后查看）...\n"
    )


def format_scalar(value: Any) -> str:
    """Render a JSON scalar (or small container) for display."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float, str)):
        return str(value)
    return compact_json(value)


def compact_json(value: Any, *, limit: int = 140) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        text = repr(value)
    if len(text) > limit:
        text = text[: max(limit - 3, 0)] + "..."
    return text


def _as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _value_or_dash(value: Any) -> str:
    if value is None or value == "":
        return "-"
    return format_scalar(value)


# ---------------------------------------------------------------------------
# parsing and classification
# ---------------------------------------------------------------------------


def parse_stdout_json(stdout: str) -> ParsedOutput:
    """Parse stdout as a single JSON object.

    mmcd commands write one JSON document to stdout; ``written <path>`` notes
    go to stderr. Anything else (empty stdout, argparse text, partial output)
    is reported as a parse error with a readable reason.
    """
    text = (stdout or "").lstrip("\ufeff").strip()
    if not text:
        return ParsedOutput(None, "stdout 为空，没有可解析的 JSON")
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        return ParsedOutput(
            None,
            f"JSON 解析失败：{exc.msg}（第 {exc.lineno} 行第 {exc.colno} 列）",
        )
    except (TypeError, ValueError) as exc:
        return ParsedOutput(None, f"JSON 解析失败：{type(exc).__name__}: {exc}")
    if not isinstance(payload, dict):
        return ParsedOutput(
            None,
            f"stdout 是合法 JSON，但不是预期的报告对象（实际类型 {type(payload).__name__}）",
        )
    return ParsedOutput(payload, None)


def _is_selftest_plan(plan: CommandPlan) -> bool:
    return plan.action == "selftest" or (plan.action == "a0" and plan.mode == "self-test")


def classify_result(
    plan: CommandPlan,
    result: JobResult,
    parsed: ParsedOutput,
) -> ResultVerdict:
    """Decide whether a job succeeded, is not ready, or actually failed.

    Exit code 1 with a valid doctor report (``ok=false``) or self-test report
    (``ok=false``) is a readiness verdict, not an execution failure. Non-JSON
    stdout, spawn errors, timeouts, and cancellations are reported separately.
    """
    if result.status == STATUS_CANCELLED:
        return ResultVerdict(
            "cancelled",
            "warning",
            "作业已取消",
            result.error or "子进程已终止，未产生完整结果。",
        )
    if result.status == STATUS_TIMEOUT:
        return ResultVerdict(
            "timeout",
            "error",
            "作业超时并被终止",
            result.error or "子进程在超时时间内未结束，已被终止。",
        )
    if result.status == STATUS_LAUNCH_ERROR:
        return ResultVerdict(
            "launch_error",
            "error",
            "子进程启动失败",
            result.error or "无法启动 python -m mmcd 子进程。",
        )

    exit_code = result.exit_code
    if parsed.error is not None or parsed.payload is None:
        if exit_code is None:
            title = "未获取到退出码，且 stdout 不是合法 JSON"
        elif exit_code == 0:
            title = "命令退出码 0，但 stdout 不是合法 JSON"
        else:
            title = f"命令退出码 {exit_code}，且 stdout 不是合法 JSON"
        return ResultVerdict(
            "invalid_json",
            "error",
            title,
            parsed.error or "stdout 不是合法 JSON 对象。",
        )

    payload = parsed.payload
    code_text = "无" if exit_code is None else str(exit_code)

    if plan.action == "doctor":
        ready = payload.get("ok")
        if exit_code == 1 and ready is False:
            return ResultVerdict(
                "not_ready",
                "warning",
                "未就绪（退出码 1，非执行失败）",
                "doctor 报告 ok=false：目标基线或依赖未满足，详见检查项与失败项。",
            )
        if exit_code == 0 and ready is not False:
            return ResultVerdict("success", "success", "体检就绪（退出码 0）", "doctor 报告 ok=true。")
        return ResultVerdict(
            "failed",
            "error",
            f"体检执行失败（退出码 {code_text}）",
            str(payload.get("error") or "doctor 报告状态与退出码不一致，请查看原始 JSON 与 stderr。"),
        )

    if _is_selftest_plan(plan):
        ok = payload.get("ok")
        if exit_code in (0, 1) and ok is False:
            suffix = "退出码 1，非执行失败" if exit_code == 1 else "退出码 0"
            return ResultVerdict(
                "checks_failed",
                "warning",
                f"自检存在失败项（{suffix}）",
                "存在 ok=false 的测试项，详见失败项列表；命令本身已正常完成。",
            )
        if exit_code == 0 and ok is True:
            return ResultVerdict("success", "success", "自检全部通过（退出码 0）", "全部测试项 ok=true。")
        return ResultVerdict(
            "failed",
            "error",
            f"自检执行异常（退出码 {code_text}）",
            str(payload.get("error") or "自检报告状态与退出码不一致，请查看原始 JSON 与 stderr。"),
        )

    if plan.action == "a0":
        error_text = payload.get("error")
        verdict_value = payload.get("verdict")
        if error_text or verdict_value == "error":
            return ResultVerdict(
                "failed",
                "error",
                "A0 执行异常",
                str(error_text or "A0 报告 verdict=error，请查看原始 JSON 中的 traceback。"),
            )
        if exit_code != 0:
            return ResultVerdict(
                "failed",
                "error",
                f"A0 命令失败（退出码 {code_text}）",
                "A0 命令返回非零退出码，请查看原始 JSON 与 stderr。",
            )
        return ResultVerdict("success", "success", "A0 检查完成（退出码 0）", f"verdict={format_scalar(verdict_value)}。")

    if plan.action == "scan":
        if exit_code == 0:
            return ResultVerdict("success", "success", "扫描完成（退出码 0）", "扫描报告已解析。")
        return ResultVerdict(
            "failed",
            "error",
            f"扫描执行失败（退出码 {code_text}）",
            "命令返回非零退出码，请查看原始 JSON 与 stderr。",
        )

    if plan.action == "hop":
        if exit_code == 0:
            return ResultVerdict("success", "success", "跳频完成（退出码 0）", "跳频报告已解析。")
        return ResultVerdict(
            "failed",
            "error",
            f"跳频执行失败（退出码 {code_text}）",
            "命令返回非零退出码，请查看原始 JSON 与 stderr。",
        )

    if exit_code == 0:
        return ResultVerdict("success", "success", "命令完成（退出码 0）", "stdout JSON 已解析。")
    return ResultVerdict(
        "failed",
        "error",
        f"命令执行失败（退出码 {code_text}）",
        "命令返回非零退出码，请查看原始 JSON 与 stderr。",
    )


# ---------------------------------------------------------------------------
# failure rendering
# ---------------------------------------------------------------------------


def build_failure_summary(
    plan: CommandPlan,
    verdict: ResultVerdict,
    result: JobResult,
    parsed: ParsedOutput,
) -> str:
    """Readable summary for non-JSON, spawn, timeout, or cancelled outcomes."""
    exit_text = "无" if result.exit_code is None else str(result.exit_code)
    lines = [
        f"判定: {verdict.title}",
        f"动作: {plan.action} · {plan.display()}",
        f"退出码: {exit_text}",
        f"耗时: {result.duration_s:.2f}s",
    ]
    if verdict.detail:
        lines.append(f"说明: {verdict.detail}")
    if parsed.error:
        lines.append(f"解析错误: {parsed.error}")
    lines.append(f"--- stdout 尾部（最近 {TAIL_LINES} 行） ---")
    lines.append(tail_text(result.stdout))
    lines.append(f"--- stderr 尾部（最近 {TAIL_LINES} 行） ---")
    lines.append(tail_text(result.stderr))
    return "\n".join(lines)


def build_error_output(
    verdict: ResultVerdict,
    result: JobResult,
    parsed: ParsedOutput,
    payload: dict | None,
) -> str:
    """Text for the dedicated error output panel."""
    exit_text = "无" if result.exit_code is None else str(result.exit_code)
    if verdict.is_error or result.status in (STATUS_TIMEOUT, STATUS_CANCELLED, STATUS_LAUNCH_ERROR):
        lines = [
            f"判定: {verdict.title}",
            f"退出码: {exit_text}",
            f"耗时: {result.duration_s:.2f}s",
        ]
        if verdict.detail:
            lines.append(f"说明: {verdict.detail}")
        if parsed.error:
            lines.append(f"解析错误: {parsed.error}")
        if isinstance(payload, dict):
            if payload.get("error"):
                lines.append(f"错误: {payload['error']}")
            traceback_text = payload.get("traceback")
            if isinstance(traceback_text, str) and traceback_text.strip():
                lines.append("回溯（尾部）:")
                lines.append(tail_text(traceback_text, max_lines=15, max_chars=3000))
        lines.append("--- stdout 尾部 ---")
        lines.append(tail_text(result.stdout))
        lines.append("--- stderr 尾部 ---")
        lines.append(tail_text(result.stderr))
        return "\n".join(lines)

    if result.stderr.strip():
        return "stderr 输出（命令成功或未就绪时也会显示）:\n" + tail_text(result.stderr)
    return "（无错误输出）"


# ---------------------------------------------------------------------------
# doctor
# ---------------------------------------------------------------------------


def summarize_doctor(payload: dict, verdict: ResultVerdict) -> str:
    target = _as_dict(payload.get("target"))
    host = _as_dict(target.get("host"))
    summary = _as_dict(payload.get("summary"))
    checks = _as_list(payload.get("checks"))
    failed = [c for c in checks if isinstance(c, dict) and c.get("status") == "fail"]

    baseline_parts = []
    if target.get("device"):
        baseline_parts.append(f"设备 {target['device']}")
    if target.get("device_model"):
        baseline_parts.append(f"机型 {target['device_model']}")
    if target.get("macos_min"):
        baseline_parts.append(f"macOS >= {target['macos_min']}")
    if target.get("arch"):
        baseline_parts.append(f"架构 {target['arch']}")
    if target.get("python_min"):
        baseline_parts.append(f"Python >= {target['python_min']}")
    if target.get("usb_id"):
        baseline_parts.append(f"USB {target['usb_id']}")
    baseline = " · ".join(baseline_parts) if baseline_parts else "（报告未提供目标基线）"

    host_parts = []
    if host.get("system"):
        host_parts.append(str(host["system"]))
    if host.get("machine"):
        host_parts.append(str(host["machine"]))
    if host.get("macos_version"):
        host_parts.append(f"macOS {host['macos_version']}")
    if host.get("python_version"):
        host_parts.append(f"Python {host['python_version']}")
    host_text = " / ".join(host_parts) if host_parts else "（报告未提供当前主机）"

    lines = [
        f"判定: {verdict.title}",
        f"hardware_verified: {format_scalar(payload.get('hardware_verified'))}",
        f"目标基线: {baseline}",
        f"当前主机: {host_text}",
    ]
    if summary:
        lines.append(
            "检查统计: "
            f"共 {summary.get('total', len(checks))} 项 · "
            f"通过 {summary.get('passed', '?')} · "
            f"警告 {summary.get('warnings', '?')} · "
            f"失败 {summary.get('failed', len(failed))} · "
            f"跳过 {summary.get('skipped', '?')}"
        )
        failed_ids = _as_list(summary.get("failed_ids"))
        if failed_ids:
            lines.append("失败项 ID: " + ", ".join(str(item) for item in failed_ids))
    if failed:
        lines.append(f"失败项明细 ({len(failed)}):")
        for item in failed:
            expected = _value_or_dash(item.get("expected"))
            actual = _value_or_dash(item.get("actual"))
            detail = str(item.get("detail") or "").strip()
            line = f"  - [{item.get('id', '?')}] {item.get('title', '')}: 期望 {expected}，实际 {actual}"
            if detail:
                line += f"；{detail}"
            lines.append(line)
    else:
        lines.append("失败项明细: 无")
    notes = _as_list(payload.get("notes"))
    if notes:
        lines.append("说明:")
        lines.extend(f"  - {note}" for note in notes)
    return "\n".join(lines)


def doctor_rows(payload: dict) -> list[tuple[str, str, str, str]]:
    """Rows for the doctor checks table: 状态, 检查项, 期望, 实际."""
    rows: list[tuple[str, str, str, str]] = []
    for item in _as_list(payload.get("checks")):
        if not isinstance(item, dict):
            continue
        status = str(item.get("status", "?"))
        label = STATUS_LABELS.get(status, status)
        title = str(item.get("title") or item.get("id") or "?")
        rows.append(
            (
                label,
                clip_display(title, 24),
                clip_display(_value_or_dash(item.get("expected")), 18),
                clip_display(_value_or_dash(item.get("actual")), 14),
            )
        )
    return rows


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------


def summarize_scan(payload: dict) -> str:
    meta = _as_dict(payload.get("meta"))
    aps = _as_list(payload.get("aps"))
    clients = _as_list(payload.get("clients"))
    relay = _as_list(payload.get("relay_only"))
    lines = [
        "meta 摘要: "
        f"信道 {_value_or_dash(meta.get('channel'))} · "
        f"频段 {_value_or_dash(meta.get('band'))} · "
        f"带宽 {_value_or_dash(meta.get('width_mhz'))}MHz · "
        f"时长 {_value_or_dash(meta.get('duration_s'))}s · "
        f"总帧数 {_value_or_dash(meta.get('total_frames'))}"
    ]
    if meta.get("started_at"):
        lines.append(f"开始时间: {meta['started_at']}")
    if meta.get("fcs_err_frames") not in (None, 0):
        lines.append(f"FCS 错误帧: {meta['fcs_err_frames']}")
    lines.append(f"对象统计: AP {len(aps)} 个 · 客户端 {len(clients)} 个 · 仅中继 {len(relay)} 个")
    if not aps:
        lines.append("AP: （无）")
    if not clients:
        lines.append("clients: （无）")
    if not relay:
        lines.append("relay_only: （无）")
    if meta.get("capture_caveat"):
        lines.append(f"采集说明: {meta['capture_caveat']}")
    return "\n".join(lines)


def scan_rows(payload: dict) -> list[tuple[str, str, str]]:
    """Rows for the scan table: 类别, 标识, 摘要."""
    rows: list[tuple[str, str, str]] = []
    for ap in _as_list(payload.get("aps")):
        if not isinstance(ap, dict):
            continue
        bssid = str(ap.get("bssid") or ap.get("mac") or "?")
        ssid = str(ap.get("ssid") or "（隐藏）")
        summary = (
            f"SSID {ssid} · 信标 {_value_or_dash(ap.get('beacons'))} · "
            f"{_value_or_dash(ap.get('rssi'))}dBm · ch{_value_or_dash(ap.get('channel'))}"
        )
        rows.append(("AP", clip_display(bssid, 17), clip_display(summary, 44)))
    for client in _as_list(payload.get("clients")):
        if not isinstance(client, dict):
            continue
        mac = str(client.get("mac") or "?")
        win = "是" if client.get("is_windows") else "否"
        summary = (
            f"下行/上行 {_value_or_dash(client.get('downlink_frames'))}/"
            f"{_value_or_dash(client.get('uplink_frames'))} · "
            f"{_value_or_dash(client.get('rssi_mean'))}dBm · Windows {win}"
        )
        rows.append(("客户端", clip_display(mac, 17), clip_display(summary, 44)))
    for item in _as_list(payload.get("relay_only")):
        if not isinstance(item, dict):
            continue
        mac = str(item.get("mac") or "?")
        note = str(item.get("note") or "")
        summary = f"addr3 帧 {_value_or_dash(item.get('addr3_frames'))}"
        if note:
            summary += f" · {note}"
        rows.append(("仅中继", clip_display(mac, 17), clip_display(summary, 44)))
    return rows


# ---------------------------------------------------------------------------
# hop
# ---------------------------------------------------------------------------


def summarize_hop(payload: dict) -> str:
    meta = _as_dict(payload.get("meta"))
    conclusion = _as_dict(payload.get("conclusion"))
    per_channel = [item for item in _as_list(payload.get("per_channel")) if isinstance(item, dict)]
    if meta.get("mode") == "all":
        summary = _as_dict(payload.get("summary"))
        devices = _as_dict(payload.get("devices"))
        bands = _as_list(meta.get("bands"))
        band_text = "、".join(str(band) for band in bands) if bands else "（无）"
        lines = [
            f"全频带设备扫描: 频段 {band_text} · 信道 {summary.get('channels_scanned', '?')} · "
            f"present {summary.get('channels_present', '?')} · absent {summary.get('channels_absent', '?')} · "
            f"error {summary.get('channels_error', '?')}",
            f"设备: AP {summary.get('aps', '?')} · 客户端 {summary.get('clients', '?')} · "
            f"relay_only {summary.get('relay_only', '?')} · 帧 {summary.get('frames', '?')}",
        ]
        present = [item for item in per_channel if item.get("verdict") == "present"]
        if present:
            lines.append(
                "present 信道: "
                + "; ".join(
                    f"{item.get('band')} ch{item.get('channel')}"
                    f"（AP {len(_as_list(item.get('aps')))}，客户端 {len(_as_list(item.get('clients')))}，"
                    f"relay {len(_as_list(item.get('relay_only')))}）"
                    for item in present[:12]
                )
                + (" ..." if len(present) > 12 else "")
            )
        else:
            lines.append("present 信道: 无")
        errors = [item for item in per_channel if item.get("verdict") == "error"]
        if errors:
            lines.append(
                "error 信道: "
                + ", ".join(f"{item.get('band')} ch{item.get('channel')}" for item in errors)
            )
        aps = [item for item in _as_list(devices.get("aps")) if isinstance(item, dict)]
        if aps:
            lines.append(
                "AP: "
                + "; ".join(
                    f"{item.get('ssid') or '（隐藏）'}@{item.get('band')}:ch{item.get('channel')}"
                    for item in aps[:8]
                )
                + (" ..." if len(aps) > 8 else "")
            )
        if meta.get("generated_at"):
            lines.append(f"生成时间: {meta['generated_at']}")
        return "\n".join(lines)

    channels = _as_list(meta.get("channels"))
    channel_text = ", ".join(str(ch) for ch in channels) if channels else "（无）"
    most_likely = conclusion.get("most_likely_channel")
    lines = [
        f"meta 摘要: 目标 {_value_or_dash(meta.get('target'))} · 轮次 {_value_or_dash(meta.get('rounds'))} · "
        f"驻留 {_value_or_dash(meta.get('dwell_s'))}s · 信道 [{channel_text}]",
        f"结论: 最可能信道 {most_likely if most_likely is not None else '无'} · "
        f"置信度 {_value_or_dash(conclusion.get('confidence'))}",
    ]
    if conclusion.get("note"):
        lines.append(f"说明: {conclusion['note']}")
    present = [item for item in per_channel if item.get("verdict") == "present"]
    relay = [item for item in per_channel if item.get("verdict") == "relay_only"]
    if present:
        lines.append(
            "present 信道: "
            + "; ".join(
                f"ch{item.get('channel')}（命中 {item.get('hits')}，RSSI 峰值 {_value_or_dash(item.get('rssi_max'))}）"
                for item in present
            )
        )
    else:
        lines.append("present 信道: 无")
    if relay:
        lines.append("relay_only 信道: " + ", ".join(f"ch{item.get('channel')}" for item in relay))
    if meta.get("generated_at"):
        lines.append(f"生成时间: {meta['generated_at']}")
    return "\n".join(lines)


def hop_rows(payload: dict) -> list[tuple[str, ...]]:
    """Rows for the per_channel table (target search or full-band device scan)."""
    rows: list[tuple[str, ...]] = []
    is_all = _as_dict(payload.get("meta")).get("mode") == "all"
    for item in _as_list(payload.get("per_channel")):
        if not isinstance(item, dict):
            continue
        if is_all:
            rows.append(
                (
                    clip_display(str(item.get("band", "?")), 7),
                    clip_display(str(item.get("channel", "?")), 4),
                    clip_display(str(item.get("verdict", "?")), 10),
                    clip_display(str(item.get("frames", "?")), 5),
                    clip_display(str(len(_as_list(item.get("aps")))), 4),
                    clip_display(str(len(_as_list(item.get("clients")))), 6),
                    clip_display(str(len(_as_list(item.get("relay_only")))), 5),
                )
            )
            continue
        roles = _as_dict(item.get("roles"))
        role_text = f"{roles.get('ra', 0)}/{roles.get('ta', 0)}/{roles.get('addr3', 0)}"
        mean_text = _value_or_dash(item.get("rssi_mean"))
        max_text = _value_or_dash(item.get("rssi_max"))
        span = f"{_value_or_dash(item.get('first_seen_s'))}/{_value_or_dash(item.get('last_seen_s'))}"
        fingerprint = item.get("fingerprint_max_score")
        if fingerprint is None:
            # Fingerprint-mode reports carry candidates[]; the best score is
            # the first candidate (already sorted descending by the core).
            candidates = _as_list(item.get("candidates"))
            if candidates and isinstance(candidates[0], dict):
                fingerprint = candidates[0].get("score")
        rows.append(
            (
                clip_display(str(item.get("channel", "?")), 4),
                clip_display(str(item.get("verdict", "?")), 10),
                clip_display(str(item.get("hits", "?")), 5),
                clip_display(f"{mean_text} / {max_text}", 12),
                clip_display(role_text, 15),
                clip_display(span, 9),
                clip_display("-" if fingerprint is None else str(fingerprint), 6),
            )
        )
    return rows


def hop_log_lines(payload: dict) -> list[str]:
    """Readable hop_log lines for the hop log panel."""
    entries = [item for item in _as_list(payload.get("hop_log")) if isinstance(item, dict)]
    if not entries:
        return ["（无 hop_log 记录）"]
    lines: list[str] = []
    for entry in entries:
        t_value = entry.get("t_s")
        round_value = entry.get("round")
        channel = entry.get("ch")
        event = entry.get("event", "?")
        band = entry.get("band")
        line = (
            f"[t={_value_or_dash(t_value)}s] 第 {_value_or_dash(round_value)} 轮 · "
            + (f"{band} · " if band else "")
            + f"信道 {_value_or_dash(channel)} · 事件 {event}"
        )
        if event == "tuned" and entry.get("frames") is not None:
            line += f" · 帧 {entry.get('frames')}/{_value_or_dash(entry.get('total_frames'))}"
        if entry.get("err"):
            line += f" · 错误 {entry.get('err')}"
        source = entry.get("src")
        if source:
            line += f" · 来源 {source}"
        note = entry.get("note")
        if note and not source and not entry.get("err"):
            line += f" · {note}"
        lines.append(line)
    return lines


# ---------------------------------------------------------------------------
# selftest
# ---------------------------------------------------------------------------


def summarize_selftest(payload: dict, verdict: ResultVerdict) -> str:
    tests = [item for item in _as_list(payload.get("tests")) if isinstance(item, dict)]
    failed = [item for item in tests if not item.get("ok")]
    lines = [
        f"判定: {verdict.title}",
        f"通过 {payload.get('passed', '?')} / 共 {payload.get('total', len(tests))} 项 · "
        f"hardware_verified: {format_scalar(payload.get('hardware_verified'))}",
    ]
    if payload.get("generated_at"):
        lines.append(f"生成时间: {payload['generated_at']}")
    if failed:
        lines.append(f"失败项 ({len(failed)}):")
        for item in failed[:10]:
            lines.append(f"  - {item.get('test', '?')}: {item.get('error', '')}")
        if len(failed) > 10:
            lines.append(f"  ... 其余 {len(failed) - 10} 项见原始 JSON")
    else:
        lines.append("失败项: 无")
    return "\n".join(lines)


def selftest_rows(payload: dict) -> list[tuple[str, str, str]]:
    """Rows for the selftest table: 状态, 测试项, 错误."""
    rows: list[tuple[str, str, str]] = []
    for item in _as_list(payload.get("tests")):
        if not isinstance(item, dict):
            continue
        ok = bool(item.get("ok"))
        error = "" if ok else str(item.get("error") or "（无错误详情）")
        rows.append(
            (
                "通过" if ok else "失败",
                clip_display(str(item.get("test", "?")), 38),
                clip_display(error or "（无）", 28),
            )
        )
    return rows


# ---------------------------------------------------------------------------
# A0
# ---------------------------------------------------------------------------


def _nested_summary(value: dict) -> str:
    """Compact one-line summary for a nested A0 field value."""
    if "verdict" in value:
        verdict_text = format_scalar(value.get("verdict"))
        source_text = format_scalar(value.get("source"))
        head = f"{verdict_text} / {source_text}"
        title = value.get("title")
        return f"{head} · {title}" if title else head
    return compact_json(value)


def a0_field_rows(payload: dict) -> list[tuple[str, str]]:
    """Flatten A0 ``fields`` (and matrix sub-structures) into 字段 / 值 rows."""
    fields = _as_dict(payload.get("fields"))
    rows: list[tuple[str, str]] = []
    tests = [item for item in _as_list(payload.get("tests")) if isinstance(item, dict)]
    if tests and not fields:
        for index, item in enumerate(tests, 1):
            ok = bool(item.get("ok"))
            text = f"{'通过' if ok else '失败'} · {item.get('test', '?')}"
            if item.get("error"):
                text += f" · {item['error']}"
            rows.append((clip_display(f"tests.{index}", 22), clip_display(text, 48)))
        return rows or [("（无字段）", "-")]
    for key, value in fields.items():
        if key == "summary_lines":
            continue
        if isinstance(value, dict):
            for sub_key, sub_value in value.items():
                row_key = f"{key}.{sub_key}"
                if isinstance(sub_value, dict):
                    text = _nested_summary(sub_value)
                elif isinstance(sub_value, list):
                    text = compact_json(sub_value)
                else:
                    text = format_scalar(sub_value)
                rows.append((clip_display(row_key, 22), clip_display(text, 48)))
        elif isinstance(value, list):
            if all(isinstance(item, (str, int, float, bool)) or item is None for item in value):
                text = ", ".join(format_scalar(item) for item in value) if value else "（空）"
            else:
                text = compact_json(value)
            rows.append((clip_display(key, 22), clip_display(text, 48)))
        else:
            rows.append((clip_display(key, 22), clip_display(format_scalar(value), 48)))
    if not rows:
        rows.append(("（无字段）", "-"))
    return rows


def summarize_a0(payload: dict, verdict: ResultVerdict, *, confirmed: bool = False) -> str:
    """Summary for any A0 subcommand report.

    ``confirmed`` mirrors ``CommandPlan.transmits``: only when the command was
    actually started with ``--i-know-this-transmits`` is the mode shown as
    real transmission.
    """
    title = str(payload.get("title") or "")
    fields = _as_dict(payload.get("fields"))
    is_selftest = payload.get("kind") == "self-test" or (
        payload.get("check_name") is None and payload.get("check") is None and "tests" in payload
    )

    lines = [f"判定: {verdict.title}"]
    if is_selftest:
        lines.append("子命令: self-test（A0 离线自检）")
        lines.append(
            f"结果: 通过 {payload.get('passed', '?')} / 共 {payload.get('total', '?')} 项 · "
            f"ok={format_scalar(payload.get('ok'))}"
        )
        lines.append("发帧标记: 只读离线自检，不发帧")
        lines.append("模式: 只读或离线命令，不发帧")
        tests = [item for item in _as_list(payload.get("tests")) if isinstance(item, dict)]
        failed = [item for item in tests if not item.get("ok")]
        if failed:
            lines.append(f"失败项 ({len(failed)}):")
            for item in failed[:10]:
                lines.append(f"  - {item.get('test', '?')}: {item.get('error', '')}")
            if len(failed) > 10:
                lines.append(f"  ... 其余 {len(failed) - 10} 项见原始 JSON")
        else:
            lines.append("失败项: 无")
        if payload.get("generated_at"):
            lines.append(f"生成时间: {payload['generated_at']}")
        return "\n".join(lines)

    name = _value_or_dash(payload.get("check_name") or payload.get("check"))
    check = _value_or_dash(payload.get("check"))

    lines.append(f"子命令: {name} ({check})" + (f" · {title}" if title else ""))
    lines.append(
        f"结果: verdict={format_scalar(payload.get('verdict'))} · "
        f"confidence={format_scalar(payload.get('confidence'))}"
    )
    lines.append(
        "发帧标记: "
        f"transmitted={format_scalar(payload.get('transmitted'))} · "
        f"transmits_by_design={format_scalar(payload.get('transmits_by_design'))} · "
        f"needs_root={format_scalar(payload.get('needs_root'))}"
    )
    if payload.get("transmits_by_design"):
        if confirmed:
            mode_text = "真发帧已确认（本次命令包含 --i-know-this-transmits）"
        else:
            mode_text = "演练 dry-run（本次命令未追加 --i-know-this-transmits，不发帧）"
    else:
        mode_text = "只读或离线命令，不发帧"
    lines.append(f"模式: {mode_text}")

    if payload.get("error"):
        lines.append(f"错误: {payload['error']}")
    if payload.get("generated_at"):
        lines.append(f"生成时间: {payload['generated_at']}")

    summary_lines = fields.get("summary_lines")
    if isinstance(summary_lines, list) and summary_lines:
        lines.append("决策摘要:")
        for raw_line in summary_lines:
            text = str(raw_line).rstrip()
            if text:
                lines.append(f"  {text}")
    primary = fields.get("primary_recommendation")
    if primary:
        lines.append(f"主推荐: {primary}")
    missing = fields.get("missing_checks")
    if isinstance(missing, list) and missing:
        lines.append("待补测: " + ", ".join(str(item) for item in missing))
    load_errors = fields.get("load_errors")
    if isinstance(load_errors, list) and load_errors:
        lines.append("结果加载错误: " + compact_json(load_errors, limit=300))

    notes = [note for note in _as_list(payload.get("notes")) if str(note).strip()]
    if notes:
        lines.append("说明:")
        lines.extend(f"  - {note}" for note in notes)
    next_steps = [step for step in _as_list(payload.get("next_steps")) if str(step).strip()]
    if next_steps:
        lines.append("下一步:")
        lines.extend(f"  - {step}" for step in next_steps)
    return "\n".join(lines)


__all__ = [
    "MAX_LINES",
    "RAW_DISPLAY_LIMIT",
    "ResultVerdict",
    "ParsedOutput",
    "a0_field_rows",
    "build_error_output",
    "build_failure_summary",
    "classify_result",
    "clip_display",
    "compact_json",
    "display_width",
    "doctor_rows",
    "format_scalar",
    "hop_log_lines",
    "hop_rows",
    "parse_stdout_json",
    "scan_rows",
    "selftest_rows",
    "summarize_a0",
    "summarize_doctor",
    "summarize_hop",
    "summarize_scan",
    "summarize_selftest",
    "tail_text",
    "truncate_for_display",
]
