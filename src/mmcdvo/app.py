"""Textual application for mmcdvo.

The app is a thin, asynchronous frontend over :mod:`mmcdvo.commands`,
:mod:`mmcdvo.runner`, and :mod:`mmcdvo.results`:

* One foreground job at a time. Starting a second job while one is running is
  refused with a visible notice and a job-log entry.
* The child runs on the asyncio event loop, elapsed time is ticked by a
  Textual timer, and stdout JSON is parsed in a worker thread so large reports
  do not freeze the UI.
* Cancel (button or Ctrl+X) cancels the job task; the runner terminates the
  child and returns a ``cancelled`` result with any partial output.
* Leaving the app cancels a still-running job and waits for the child to be
  terminated before the app finishes unmounting.
* The four A0 transmit subcommands only receive ``--i-know-this-transmits``
  when the explicit confirmation switch is on; the switch is off by default,
  disabled for non-transmit subcommands, auto-reset after a confirmed launch,
  and the command preview plus the job bar call out real transmission.
"""

from __future__ import annotations

import asyncio
import time

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Grid, Horizontal, Vertical
from textual.widgets import (
    Button,
    Collapsible,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    RichLog,
    Select,
    Static,
    Switch,
    TabbedContent,
    TabPane,
)

from . import __version__
from .commands import (
    A0_SUBCOMMAND_LABELS,
    A0_SUBCOMMANDS,
    A0_TRANSMIT_SUBCOMMANDS,
    CommandError,
    CommandPlan,
    build_a0_plan,
    build_doctor_plan,
    build_hop_plan,
    build_scan_plan,
    build_selftest_plan,
)
from .results import (
    ResultVerdict,
    a0_field_rows,
    build_error_output,
    build_failure_summary,
    classify_result,
    doctor_rows,
    hop_log_lines,
    hop_rows,
    parse_stdout_json,
    scan_rows,
    selftest_rows,
    summarize_a0,
    summarize_doctor,
    summarize_hop,
    summarize_scan,
    summarize_selftest,
    truncate_for_display,
)
from .runner import (
    STATUS_CANCELLED,
    STATUS_LAUNCH_ERROR,
    JobResult,
    SubprocessRunner,
)

A0_SAFETY_TEXT = (
    "安全提示：bpf-write-probe、bpf-srcmac-check、bpf-loopback-check、hoststack-check "
    "会向物理网卡发送测试帧。4 个发帧子命令默认 dry-run（不追加 --i-know-this-transmits，不发帧）；"
    "仅显式打开“确认发送测试帧”开关才真发帧，且启动后自动复位。真发帧需 root（例如 sudo 启动 mmcdvo）"
    "与独立观察者确认；详见用户手册 A0 安全说明。"
)

TAB_ACTION = {
    "tab-doctor": "doctor",
    "tab-scan": "scan",
    "tab-hop": "hop",
    "tab-a0": "a0",
    "tab-log": "selftest",
}
ACTION_TAB = {action: tab for tab, action in TAB_ACTION.items()}
ACTION_SUMMARY = {
    "doctor": "doctor-summary",
    "scan": "scan-summary",
    "hop": "hop-summary",
    "a0": "a0-summary",
    "selftest": "selftest-summary",
}
ACTION_TABLE = {
    "doctor": "doctor-checks",
    "scan": "scan-table",
    "hop": "hop-table",
    "a0": "a0-table",
    "selftest": "selftest-tests",
}
ACTION_RAW = {
    "doctor": "doctor-raw",
    "scan": "scan-raw",
    "hop": "hop-raw",
    "a0": "a0-raw",
    "selftest": "selftest-raw",
}
RUN_BUTTON_TAB = {
    "doctor-run": "tab-doctor",
    "scan-run": "tab-scan",
    "hop-run": "tab-hop",
    "a0-run": "tab-a0",
    "selftest-run": "tab-log",
}

HOP_DEFAULT_COLUMNS = (
    ("信道", 4),
    ("判定", 10),
    ("命中", 5),
    ("平均/最大", 12),
    ("角色 RA/TA/A3", 15),
    ("首末(s)", 9),
    ("指纹分", 6),
)
HOP_ALL_COLUMNS = (
    ("频段", 7),
    ("信道", 4),
    ("判定", 10),
    ("帧", 5),
    ("AP", 4),
    ("客户端", 6),
    ("relay", 5),
)

TABLE_COLUMNS = {
    "doctor-checks": (("状态", 4), ("检查项", 24), ("期望", 18), ("实际", 14)),
    "scan-table": (("类别", 6), ("标识", 17), ("摘要", 44)),
    "hop-table": HOP_DEFAULT_COLUMNS,
    "a0-table": (("字段", 22), ("值", 48)),
    "selftest-tests": (("状态", 4), ("测试项", 38), ("错误", 28)),
}

CSS = """
Screen {
    layout: vertical;
    overflow: hidden;
    background: $background;
    color: $foreground;
}

Header {
    background: $primary;
    color: $foreground;
}

Footer {
    background: $panel;
}

TabbedContent {
    height: 1fr;
}

TabbedContent > ContentSwitcher {
    height: 1fr;
}

TabPane {
    height: 1fr;
    overflow-y: auto;
    padding: 0 1;
}

Static.intro {
    height: auto;
    color: $text-muted;
    margin: 0 0 1 0;
}

Static.hint {
    height: auto;
    color: $text-muted;
    margin: 0 0 1 0;
}

Static.section {
    height: auto;
    color: $accent;
    text-style: bold;
    margin: 1 0 0 0;
}

Static.summary {
    height: auto;
    padding: 0 1;
    margin: 0 0 1 0;
    background: $surface;
    color: $foreground;
}

Static.raw {
    height: auto;
    padding: 0 1;
    color: $foreground;
    background: $surface;
}

Static.warning {
    height: auto;
    padding: 0 1;
    margin: 0 0 1 0;
    color: $warning;
    background: $surface;
    border: round $warning;
    text-style: bold;
}

Static#a0-plan {
    height: auto;
    padding: 0 1;
    margin: 0 0 1 0;
    background: $surface;
    color: $foreground;
}

Static#a0-plan.danger {
    color: $error;
    border: round $error;
    text-style: bold;
}

Static.error {
    height: auto;
    padding: 0 1;
    margin: 0 0 1 0;
    background: $surface;
    color: $foreground;
}

Grid.form {
    grid-size: 2;
    grid-columns: 14 1fr;
    grid-gutter: 0 1;
    height: auto;
    margin: 0 0 1 0;
}

Grid.form > Label {
    height: 1;
    color: $text-muted;
    padding: 0;
}

Grid.form > Input {
    height: 1;
    border: none;
    padding: 0 1;
    background: $surface;
}

Grid.form > Input:focus {
    background: $boost;
}

Grid.form > Select {
    height: 1;
}

Horizontal.actions {
    height: auto;
    margin: 0 0 1 0;
}

Horizontal.actions Button {
    margin: 0 1 0 0;
    min-width: 16;
}

DataTable {
    height: 9;
    margin: 0 0 1 0;
    background: $surface;
}

Collapsible {
    height: auto;
    margin: 0 0 1 0;
    padding: 0;
}

RichLog#hop-log {
    height: 6;
    margin: 0 0 1 0;
    background: $surface;
    border: round $panel;
}

RichLog#job-log {
    height: 9;
    margin: 0 0 1 0;
    background: $surface;
    border: round $panel;
}

#job-bar {
    height: 4;
    padding: 0 1;
    background: $panel;
}

#job-row {
    height: 3;
}

#job-status {
    width: 1fr;
    height: 3;
    content-align: left middle;
}

#job-status.status-running {
    color: $accent;
    text-style: bold;
}

#job-status.status-success {
    color: $success;
    text-style: bold;
}

#job-status.status-warning {
    color: $warning;
    text-style: bold;
}

#job-status.status-error {
    color: $error;
    text-style: bold;
}

#job-cancel {
    height: 3;
    min-width: 12;
}

#job-command {
    height: 1;
    color: $text-muted;
}
"""


def _cancelled_result(plan: CommandPlan, started: float, error: str | None = None) -> JobResult:
    return JobResult(
        argv=plan.argv,
        exit_code=None,
        stdout="",
        stderr="",
        duration_s=time.monotonic() - started,
        status=STATUS_CANCELLED,
        error=error or "作业被取消，子进程已终止",
    )


class MmcdvoApp(App):
    """mmcdvo Textual application."""

    TITLE = "mmcdvo · MT7921AU 安全研究前端"
    SUB_TITLE = "mmcd 0.4.0 · Textual 前端"
    CSS = CSS
    BINDINGS = [
        Binding("q", "quit", "退出"),
        Binding("1", "show_tab('tab-doctor')", "体检"),
        Binding("2", "show_tab('tab-scan')", "扫描"),
        Binding("3", "show_tab('tab-hop')", "跳频"),
        Binding("4", "show_tab('tab-a0')", "A0"),
        Binding("5", "show_tab('tab-log')", "日志"),
        Binding("f5", "run_active", "运行"),
        Binding("ctrl+x", "cancel_job", "取消"),
    ]

    def __init__(
        self,
        runner=None,
        *,
        job_timeout: float | None = None,
    ) -> None:
        super().__init__()
        self.runner = runner if runner is not None else SubprocessRunner()
        self.job_timeout = job_timeout

        self._job_task: asyncio.Task | None = None
        self._ticker = None
        self._closing = False
        self._accept_cancel = False
        self._current_plan: CommandPlan | None = None
        self._current_tab: str | None = None
        self._job_started = 0.0
        self._hop_target_mode: str | None = None

        #: Public state useful for tests and for the log panel.
        self.last_result: JobResult | None = None
        self.last_plan: CommandPlan | None = None
        self.last_verdict: ResultVerdict | None = None
        self.last_summary_text: str = ""
        self.job_history: list[str] = []

    # ------------------------------------------------------------------
    # composition
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        with TabbedContent(initial="tab-doctor", id="workspace"):
            with TabPane("体检", id="tab-doctor"):
                yield from self._compose_doctor()
            with TabPane("扫描", id="tab-scan"):
                yield from self._compose_scan()
            with TabPane("跳频", id="tab-hop"):
                yield from self._compose_hop()
            with TabPane("A0 平台", id="tab-a0"):
                yield from self._compose_a0()
            with TabPane("自检/日志", id="tab-log"):
                yield from self._compose_log()
        with Vertical(id="job-bar"):
            with Horizontal(id="job-row"):
                yield Static("空闲：选择工作区后点击运行或按 F5", id="job-status", markup=False)
                yield Button("取消作业", id="job-cancel", variant="error", disabled=True)
            yield Static("最近命令: 尚未运行", id="job-command", markup=False)
        yield Footer(compact=True)

    def _compose_doctor(self) -> ComposeResult:
        yield Static(
            "只读体检：运行 mmcd doctor --json，不发送帧、不打开 USB 句柄。"
            "退出码 1 表示目标机未就绪（报告 ok=false），不是执行失败。",
            classes="intro",
            markup=False,
        )
        with Grid(classes="form"):
            yield Label("输出 JSON")
            yield Input(
                placeholder="留空不写 --out（推荐，TUI 直接解析 stdout）",
                id="doctor-out",
            )
        with Horizontal(classes="actions"):
            yield Button("运行体检", id="doctor-run", variant="primary")
        yield Static("尚未运行体检。点击“运行体检”或按 F5。", id="doctor-summary", classes="summary", markup=False)
        yield DataTable(id="doctor-checks", cursor_type="row", zebra_stripes=True, show_row_labels=False)
        with Collapsible(title="原始 JSON 输出（点击展开或收起）", collapsed=True, id="doctor-raw-box"):
            yield Static("（尚未运行）", id="doctor-raw", markup=False, classes="raw")

    def _compose_scan(self) -> ComposeResult:
        yield Static(
            "单信道客户端扫描：默认 live 实时采集；pcap 回放需显式填写文件路径，"
            "artifacts/selftest 下为合成样例，不是真实采集。",
            classes="intro",
            markup=False,
        )
        yield Static("", id="scan-hint", classes="hint", markup=False)
        with Grid(classes="form"):
            yield Label("数据源")
            yield Select(
                [("live 实时采集", "live"), ("pcap 回放", "pcap")],
                value="live",
                allow_blank=False,
                compact=True,
                id="scan-source",
            )
            yield Label("pcap 文件")
            yield Input(
                value="",
                placeholder="仅 pcap 回放时填写；artifacts/selftest 样例为合成数据",
                id="scan-pcap",
            )
            yield Label("信道")
            yield Input(value="157", placeholder="1-165", id="scan-channel")
            yield Label("频段")
            yield Select(
                [("5GHz", "5GHz"), ("2.4GHz", "2.4GHz")],
                value="5GHz",
                allow_blank=False,
                compact=True,
                id="scan-band",
            )
            yield Label("带宽 MHz")
            yield Select(
                [("20", "20"), ("40", "40"), ("80", "80")],
                value="20",
                allow_blank=False,
                compact=True,
                id="scan-width",
            )
            yield Label("center")
            yield Input(placeholder="仅 live；留空由 CLI 推导，width>20 时可显式填写", id="scan-center")
            yield Label("时长 秒")
            yield Input(value="30", placeholder="仅 live；例如 30", id="scan-duration")
            yield Label("最小下行帧")
            yield Input(value="1", placeholder="计入 clients 的最小单播下行帧数", id="scan-min-downlink")
            yield Label("FCS 错误")
            yield Switch(value=False, animate=False, id="scan-fcs-err")
            yield Label("输出 JSON")
            yield Input(placeholder="留空不写 --out（推荐）", id="scan-out")
        with Horizontal(classes="actions"):
            yield Button("运行扫描", id="scan-run", variant="primary")
        yield Static("尚未运行扫描。", id="scan-summary", classes="summary", markup=False)
        yield DataTable(id="scan-table", cursor_type="row", zebra_stripes=True, show_row_labels=False)
        with Collapsible(title="原始 JSON 输出（点击展开或收起）", collapsed=True, id="scan-raw-box"):
            yield Static("（尚未运行）", id="scan-raw", markup=False, classes="raw")

    def _compose_hop(self) -> ComposeResult:
        yield Static(
            "跳频设备搜寻：按 MAC、Windows 指纹，或全频带扫描存在的 AP/客户端/relay；"
            "默认 live 跳频；pcap 映射回放需显式填写，artifacts/selftest 下为合成样例。",
            classes="intro",
            markup=False,
        )
        yield Static("", id="hop-hint", classes="hint", markup=False)
        with Grid(classes="form"):
            yield Label("目标方式")
            yield Select(
                [("MAC 地址", "mac"), ("Windows 指纹", "fingerprint"), ("全频带设备", "all")],
                value="mac",
                allow_blank=False,
                compact=True,
                id="hop-target-mode",
            )
            yield Label("目标 MAC")
            yield Input(
                value="",
                placeholder="例如 ac:3d:cb:5d:d7:25（指纹或全频带模式忽略）",
                id="hop-mac",
            )
            yield Label("数据源")
            yield Select(
                [("live 跳频", "live"), ("pcap 映射回放", "pcap")],
                value="live",
                allow_blank=False,
                compact=True,
                id="hop-source",
            )
            yield Label("pcap 映射")
            yield Input(
                value="",
                placeholder="仅 pcap 回放时填写；ch:path,ch:path（样例为合成数据）",
                id="hop-pcap",
            )
            yield Label("信道列表")
            yield Input(value="36,149,153,157,161,165", placeholder="仅 live；逗号分隔，例如 36,149,157", id="hop-channels")
            yield Label("频段")
            yield Select(
                [("5GHz", "5GHz"), ("2.4GHz", "2.4GHz"), ("双频段（全频带）", "all")],
                value="5GHz",
                allow_blank=False,
                compact=True,
                id="hop-band",
            )
            yield Label("驻留 秒")
            yield Input(value="2", placeholder="仅 live；每信道驻留秒数", id="hop-dwell")
            yield Label("轮数")
            yield Input(value="5", placeholder="仅 live；例如 5", id="hop-rounds")
            yield Label("输出 JSON")
            yield Input(placeholder="留空不写 --out（推荐）", id="hop-out")
        with Horizontal(classes="actions"):
            yield Button("运行跳频", id="hop-run", variant="primary")
        yield Static("尚未运行跳频。", id="hop-summary", classes="summary", markup=False)
        yield DataTable(id="hop-table", cursor_type="row", zebra_stripes=True, show_row_labels=False)
        yield Static("hop_log（回放或跳频事件）", classes="section", markup=False)
        yield RichLog(id="hop-log", max_lines=300, wrap=True, auto_scroll=False, highlight=False, markup=False)
        with Collapsible(title="原始 JSON 输出（点击展开或收起）", collapsed=True, id="hop-raw-box"):
            yield Static("（尚未运行）", id="hop-raw", markup=False, classes="raw")

    def _compose_a0(self) -> ComposeResult:
        yield Static(A0_SAFETY_TEXT, id="a0-warning", classes="warning", markup=False)
        yield Static("", id="a0-plan", markup=False)
        with Grid(classes="form"):
            yield Label("子命令")
            yield Select(
                [(A0_SUBCOMMAND_LABELS[sub], sub) for sub in A0_SUBCOMMANDS],
                value="tuntaposx-check",
                allow_blank=False,
                compact=True,
                id="a0-command",
            )
            yield Label("确认发送")
            yield Switch(value=False, animate=False, id="a0-confirm-transmit", disabled=True)
            yield Label("接口 iface")
            yield Input(placeholder="bpf-* 必填；hoststack-check 可留空；例如 en5", id="a0-iface")
            yield Label("观察者 iface")
            yield Input(placeholder="--witness-iface，例如 en6（可留空）", id="a0-witness-iface")
            yield Label("发送帧数")
            yield Input(placeholder="--count，留空使用 CLI 默认值（8 或 2）", id="a0-count")
            yield Label("USB 统计")
            yield Switch(value=False, animate=False, id="a0-usb")
            yield Label("utun 探针")
            yield Switch(value=False, animate=False, id="a0-create-probe")
            yield Label("伪造源 MAC")
            yield Input(placeholder="--spoof-mac，例如 02:11:22:33:44:55（仅 bpf-srcmac-check）", id="a0-spoof-mac")
            yield Label("观察者源 MAC")
            yield Input(placeholder="--witness-src-mac（仅 bpf-srcmac-check，回填）", id="a0-witness-src-mac")
            yield Label("观察者计数")
            yield Input(placeholder="--witness-count（仅 bpf-write-probe，回填）", id="a0-witness-count")
            yield Label("跳过对照组")
            yield Switch(value=False, animate=False, id="a0-skip-control")
            yield Label("测试 IP")
            yield Input(placeholder="--test-ip（仅 hoststack-check；留空自动挑选）", id="a0-test-ip")
            yield Label("跳过 ARP 探测")
            yield Switch(value=False, animate=False, id="a0-skip-arp-cache-probe")
            yield Label("直连链路")
            yield Switch(value=False, animate=False, id="a0-direct-link")
            yield Label("结果路径列表")
            yield Input(placeholder="--results，逗号或空格分隔多个文件/目录（仅 matrix）", id="a0-results")
            yield Label("附加参数")
            yield Input(placeholder="shlex 拆分，例如 --witness-iface en7；不得含 --i-know-this-transmits", id="a0-extra")
            yield Label("输出 JSON")
            yield Input(placeholder="--out，留空不落盘", id="a0-out")
        yield Static(
            "提示：仅所选子命令相关的字段会进入命令，其余字段忽略。附加参数用 shlex 拆分，不经过 shell；"
            "不得包含 --i-know-this-transmits（或其缩写），只有确认开关会追加该参数。",
            classes="hint",
            markup=False,
        )
        with Horizontal(classes="actions"):
            yield Button("运行 A0 子命令", id="a0-run", variant="primary")
        yield Static("尚未运行 A0 子命令。", id="a0-summary", classes="summary", markup=False)
        yield DataTable(id="a0-table", cursor_type="row", zebra_stripes=True, show_row_labels=False)
        with Collapsible(title="原始 JSON 输出（点击展开或收起）", collapsed=True, id="a0-raw-box"):
            yield Static("（尚未运行）", id="a0-raw", markup=False, classes="raw")

    def _compose_log(self) -> ComposeResult:
        yield Static(
            "离线自检与日志：mmcd selftest 不访问硬件、不发送帧。"
            "作业日志与错误输出记录所有工作区的最近作业。",
            classes="intro",
            markup=False,
        )
        with Grid(classes="form"):
            yield Label("输出 JSON")
            yield Input(placeholder="留空不写 --out（推荐）", id="selftest-out")
        with Horizontal(classes="actions"):
            yield Button("运行离线自检", id="selftest-run", variant="primary")
        yield Static("尚未运行自检。", id="selftest-summary", classes="summary", markup=False)
        yield DataTable(id="selftest-tests", cursor_type="row", zebra_stripes=True, show_row_labels=False)
        with Collapsible(title="原始 JSON 输出（点击展开或收起）", collapsed=True, id="selftest-raw-box"):
            yield Static("（尚未运行）", id="selftest-raw", markup=False, classes="raw")
        yield Static("作业日志", classes="section", markup=False)
        yield RichLog(id="job-log", max_lines=400, wrap=True, auto_scroll=True, highlight=False, markup=False)
        yield Static("错误输出", classes="section", markup=False)
        yield Static("（无错误输出）", id="error-output", classes="error", markup=False)

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        self._init_tables()
        self._sync_scan_controls()
        self._sync_hop_controls()
        self._sync_a0_controls()
        self._log("mmcdvo 已启动；等待选择工作区并运行")
        self.query_one("#hop-log", RichLog).write("（尚未运行跳频作业）")

    async def on_unmount(self) -> None:
        """Terminate a still-running child before the app finishes closing."""
        self._closing = True
        self._stop_ticker()
        task = self._job_task
        if task is not None and not task.done():
            task.cancel()
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=10.0)
            except asyncio.TimeoutError:
                pass
            except asyncio.CancelledError:
                pass
            except Exception:  # noqa: BLE001 - shutdown must not raise
                pass
        self._job_task = None

    # ------------------------------------------------------------------
    # widget helpers
    # ------------------------------------------------------------------

    def _init_tables(self) -> None:
        for table_id, columns in TABLE_COLUMNS.items():
            table = self.query_one(f"#{table_id}", DataTable)
            table.clear(columns=True)
            for label, width in columns:
                table.add_column(label, width=width)

    def _input(self, widget_id: str) -> str:
        return self.query_one(f"#{widget_id}", Input).value

    def _select(self, widget_id: str) -> str:
        return str(self.query_one(f"#{widget_id}", Select).value)

    def _switch(self, widget_id: str) -> bool:
        return bool(self.query_one(f"#{widget_id}", Switch).value)

    def _log(self, message: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        line = f"[{stamp}] {message}"
        self.job_history.append(line)
        try:
            self.query_one("#job-log", RichLog).write(line)
        except Exception:  # noqa: BLE001 - logging must never break a job
            pass

    def _set_summary(self, action: str, text: str) -> None:
        self.last_summary_text = text
        self.query_one(f"#{ACTION_SUMMARY[action]}", Static).update(text)

    def _set_raw(self, action: str, text: str) -> None:
        self.query_one(f"#{ACTION_RAW[action]}", Static).update(text)

    def _fill_table(self, action: str, rows) -> None:
        table = self.query_one(f"#{ACTION_TABLE[action]}", DataTable)
        table.clear()
        if rows:
            table.add_rows([tuple(Text(str(cell)) for cell in row) for row in rows])

    def _set_table_columns(self, table_id: str, columns) -> None:
        table = self.query_one(f"#{table_id}", DataTable)
        table.clear(columns=True)
        for label, width in columns:
            table.add_column(label, width=width)

    def _set_job_status(self, text: str, css_class: str) -> None:
        widget = self.query_one("#job-status", Static)
        widget.update(text)
        widget.set_classes(css_class)

    def _job_short(self, plan: CommandPlan) -> str:
        if plan.action == "a0":
            return f"A0 {plan.mode}"
        if plan.action in ("scan", "hop"):
            return f"{plan.action} ({plan.mode})"
        return plan.action

    def _stop_ticker(self) -> None:
        ticker = self._ticker
        self._ticker = None
        if ticker is not None:
            try:
                ticker.stop()
            except Exception:  # noqa: BLE001 - timer may already be gone
                pass

    def _tick_elapsed(self) -> None:
        plan = self._current_plan
        if plan is None or self._closing:
            return
        if self._job_task is None or self._job_task.done():
            return
        elapsed = time.monotonic() - self._job_started
        text = f"运行中 · {self._job_short(plan)} · 已用时 {elapsed:.1f}s"
        if plan.transmits:
            text += " · 真发帧"
        try:
            self.query_one("#job-status", Static).update(text)
        except Exception:  # noqa: BLE001 - the timer may fire while the app is tearing down
            return

    # ------------------------------------------------------------------
    # dynamic hints and control syncing
    # ------------------------------------------------------------------

    def _sync_scan_controls(self) -> None:
        source = self._select("scan-source")
        is_pcap = source == "pcap"
        self.query_one("#scan-pcap", Input).disabled = not is_pcap
        for widget_id in ("scan-center", "scan-duration", "scan-fcs-err"):
            self.query_one(f"#{widget_id}", Input if widget_id != "scan-fcs-err" else Switch).disabled = is_pcap
        if is_pcap:
            hint = (
                "pcap 回放：--channel 需与抓包信道一致；--center、--duration、--fcs-err 仅 live 生效，"
                "本模式不会传给命令。"
            )
        else:
            hint = (
                "live 采集：使用信道、频段、带宽、时长与最小下行帧；center 可留空由 CLI 推导，"
                "打开 FCS 开关会传 --fcs-err。pcap 文件被忽略。"
            )
        self.query_one("#scan-hint", Static).update(hint)

    def _apply_hop_mode_defaults(self) -> None:
        """Switch hop form defaults when the target mode changes.

        Full-band mode needs both bands, an empty channel list (all channels)
        and one round. Returning to MAC/fingerprint restores the original
        defaults without clobbering user edits (unless they were full-band
        defaults: band=all, empty channels, one round).
        """
        target = self._select("hop-target-mode")
        previous = self._hop_target_mode
        if previous is None or target == previous:
            return
        band = self.query_one("#hop-band", Select)
        channels = self.query_one("#hop-channels", Input)
        rounds = self.query_one("#hop-rounds", Input)
        if target == "all":
            band.value = "all"
            channels.value = ""
            rounds.value = "1"
        else:
            if str(band.value) == "all":
                band.value = "5GHz"
            if not channels.value.strip():
                channels.value = "36,149,153,157,161,165"
            if rounds.value.strip() == "1":
                rounds.value = "5"

    def _sync_hop_controls(self) -> None:
        target_mode = self._select("hop-target-mode")
        source = self._select("hop-source")
        is_mac = target_mode == "mac"
        is_all = target_mode == "all"
        is_pcap = source == "pcap"
        self.query_one("#hop-mac", Input).disabled = not is_mac
        self.query_one("#hop-pcap", Input).disabled = not is_pcap
        channels_input = self.query_one("#hop-channels", Input)
        channels_input.disabled = is_pcap
        channels_input.placeholder = (
            "全频带：留空扫描所选频段全部控制信道；可填 36,149 限制"
            if is_all
            else "仅 live；逗号分隔，例如 36,149,157"
        )
        for widget_id in ("hop-dwell", "hop-rounds"):
            self.query_one(f"#{widget_id}", Input).disabled = is_pcap
        # In full-band pcap mode the band selector still filters pcap channels;
        # for MAC/fingerprint pcap the mapping alone decides channels.
        self.query_one("#hop-band", Select).disabled = is_pcap and not is_all
        if is_mac:
            target_hint = "MAC 模式：使用 --mac 目标地址。"
        elif is_all:
            target_hint = (
                "全频带设备模式：使用 --all，忽略目标 MAC；信道留空扫描所选频段全部"
                "20MHz 控制信道；轮数默认 1；可选 2.4GHz、5GHz 或双频段。"
            )
        else:
            target_hint = "Windows 指纹模式：使用 --fingerprint windows，忽略目标 MAC。"
        if is_pcap and is_all:
            source_hint = (
                "pcap 映射：ch:path,ch:path；忽略信道列表、驻留与轮数；"
                "频段可用于筛选映射中的信道。"
            )
        elif is_pcap:
            source_hint = "pcap 映射：ch:path,ch:path；忽略信道列表、频段、驻留与轮数。"
        elif is_all:
            source_hint = (
                "live 全频带：使用 --all；信道、频段、驻留与轮数生效；忽略 pcap 映射。"
            )
        else:
            source_hint = "live 跳频：使用信道列表、频段、驻留与轮数；忽略 pcap 映射。"
        self.query_one("#hop-hint", Static).update(target_hint + source_hint)
        self._hop_target_mode = target_mode

    def _build_a0_from_ui(self) -> CommandPlan:
        return build_a0_plan(
            subcommand=self._select("a0-command"),
            usb=self._switch("a0-usb"),
            create_probe=self._switch("a0-create-probe"),
            iface=self._input("a0-iface"),
            witness_iface=self._input("a0-witness-iface"),
            count=self._input("a0-count"),
            spoof_mac=self._input("a0-spoof-mac"),
            witness_src_mac=self._input("a0-witness-src-mac"),
            witness_count=self._input("a0-witness-count"),
            skip_control=self._switch("a0-skip-control"),
            test_ip=self._input("a0-test-ip"),
            skip_arp_cache_probe=self._switch("a0-skip-arp-cache-probe"),
            direct_link=self._switch("a0-direct-link"),
            results=self._input("a0-results"),
            extra=self._input("a0-extra"),
            out=self._input("a0-out"),
            confirm_transmit=self._switch("a0-confirm-transmit"),
        )

    def _sync_a0_controls(self) -> None:
        subcommand = self._select("a0-command")
        is_tx = subcommand in A0_TRANSMIT_SUBCOMMANDS
        confirm = self.query_one("#a0-confirm-transmit", Switch)
        if not is_tx:
            if confirm.value:
                confirm.value = False
            confirm.disabled = True
        else:
            confirm.disabled = False
        self._refresh_a0_plan()

    def _refresh_a0_plan(self) -> None:
        plan_widget = self.query_one("#a0-plan", Static)
        try:
            plan = self._build_a0_from_ui()
        except CommandError as exc:
            plan_widget.set_classes("")
            plan_widget.update(f"命令预览: 参数待完善（{exc}）\n模式: 尚未生成可执行命令；不会启动子进程。")
            return
        if plan.transmits:
            plan_widget.set_classes("danger")
            plan_widget.update(
                f"命令预览: {plan.display()}\n"
                "模式: 真发帧已确认（已追加 --i-know-this-transmits）。将向物理网卡发送测试帧，"
                "需要 root（例如 sudo 启动 mmcdvo）与独立观察者确认。"
            )
        elif plan.transmit_capable:
            plan_widget.set_classes("")
            plan_widget.update(
                f"命令预览: {plan.display()}\n"
                "模式: 演练 dry-run（未追加 --i-know-this-transmits，不发帧）。"
            )
        else:
            plan_widget.set_classes("")
            plan_widget.update(f"命令预览: {plan.display()}\n模式: 只读或离线命令，不发帧。")

    # ------------------------------------------------------------------
    # event handlers
    # ------------------------------------------------------------------

    def on_select_changed(self, event: Select.Changed) -> None:
        select_id = event.control.id
        if select_id == "scan-source":
            self._sync_scan_controls()
        elif select_id == "hop-target-mode":
            self._apply_hop_mode_defaults()
            self._sync_hop_controls()
        elif select_id == "hop-source":
            self._sync_hop_controls()
        elif select_id == "hop-band":
            if self._select("hop-target-mode") != "all" and self._select("hop-band") == "all":
                self.query_one("#hop-band", Select).value = "5GHz"
        elif select_id == "a0-command":
            self._sync_a0_controls()

    def on_input_changed(self, event: Input.Changed) -> None:
        widget_id = event.input.id
        if widget_id and widget_id.startswith("a0-"):
            self._refresh_a0_plan()

    def on_switch_changed(self, event: Switch.Changed) -> None:
        switch_id = event.switch.id
        if switch_id == "a0-confirm-transmit":
            self._refresh_a0_plan()
            if event.value:
                self.notify(
                    "已开启“确认发送测试帧”：仅对 4 个发帧子命令生效，启动后自动复位为关闭。",
                    severity="warning",
                    timeout=6,
                )
        elif switch_id and switch_id.startswith("a0-"):
            self._refresh_a0_plan()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id or ""
        if button_id in RUN_BUTTON_TAB:
            self._run_for_tab(RUN_BUTTON_TAB[button_id])
        elif button_id == "job-cancel":
            self._cancel_job()

    def action_show_tab(self, tab_id: str) -> None:
        self.query_one("#workspace", TabbedContent).active = tab_id

    def action_run_active(self) -> None:
        tabbed = self.query_one("#workspace", TabbedContent)
        self._run_for_tab(tabbed.active)

    def action_cancel_job(self) -> None:
        self._cancel_job()

    # ------------------------------------------------------------------
    # job building and launching
    # ------------------------------------------------------------------

    def _run_for_tab(self, tab_id: str) -> None:
        try:
            if tab_id == "tab-doctor":
                plan = build_doctor_plan(out=self._input("doctor-out"))
            elif tab_id == "tab-scan":
                plan = build_scan_plan(
                    source=self._select("scan-source"),
                    pcap=self._input("scan-pcap"),
                    channel=self._input("scan-channel"),
                    band=self._select("scan-band"),
                    width=self._select("scan-width"),
                    center=self._input("scan-center"),
                    duration=self._input("scan-duration"),
                    min_downlink=self._input("scan-min-downlink"),
                    fcs_err=self._switch("scan-fcs-err"),
                    out=self._input("scan-out"),
                )
            elif tab_id == "tab-hop":
                plan = build_hop_plan(
                    target_mode=self._select("hop-target-mode"),
                    mac=self._input("hop-mac"),
                    source=self._select("hop-source"),
                    pcap=self._input("hop-pcap"),
                    channels=self._input("hop-channels"),
                    band=self._select("hop-band"),
                    dwell=self._input("hop-dwell"),
                    rounds=self._input("hop-rounds"),
                    out=self._input("hop-out"),
                )
            elif tab_id == "tab-a0":
                plan = self._build_a0_from_ui()
            elif tab_id == "tab-log":
                plan = build_selftest_plan(out=self._input("selftest-out"))
            else:
                raise CommandError(f"未知工作区：{tab_id}")
        except CommandError as exc:
            self._show_input_error(tab_id, str(exc))
            return
        self._launch(plan, tab_id)

    def _show_input_error(self, tab_id: str, message: str) -> None:
        action = TAB_ACTION[tab_id]
        text = f"参数校验失败：{message}\n未启动任何子进程。"
        self._set_summary(action, text)
        self._set_raw(action, "（参数校验失败，未启动子进程）")
        self._fill_table(action, [])
        self.query_one("#error-output", Static).update(f"参数校验失败：{message}")
        self._log(f"参数校验失败: {message}")
        busy = self._job_task is not None and not self._job_task.done()
        if not busy:
            self._set_job_status("参数错误 · 未启动作业", "status-error")
            self.query_one("#job-command", Static).update("未启动: 参数校验失败")
        self.notify(f"参数校验失败：{message}", severity="error", timeout=6)

    def _launch(self, plan: CommandPlan, tab_id: str) -> None:
        if self._job_task is not None and not self._job_task.done():
            self._notify_busy(plan)
            return

        if plan.transmits:
            # The plan already carries the flag; reset the switch before the
            # next run so a second launch cannot transmit without a new click.
            confirm = self.query_one("#a0-confirm-transmit", Switch)
            if confirm.value:
                confirm.value = False
            self._refresh_a0_plan()

        self._current_plan = plan
        self._current_tab = tab_id
        self._job_started = time.monotonic()
        self._accept_cancel = True
        self.last_plan = plan
        self._set_running_ui(plan, tab_id)
        self._log(f"启动 {plan.label}: {plan.display()}")
        if plan.transmits:
            self._log("安全标记: 本次 A0 作业已显式确认，argv 包含 --i-know-this-transmits")
        self._job_task = asyncio.create_task(self._run_job(plan, tab_id))

    def _notify_busy(self, plan: CommandPlan) -> None:
        current = self._current_plan.label if self._current_plan is not None else "未知作业"
        message = (
            f"已有作业正在运行（{current}）；一次只允许一个前台作业，"
            "请等待完成或按 Ctrl+X 取消。"
        )
        self._log(f"拒绝启动（已有作业运行中）: {plan.display()}")
        self.notify(message, severity="warning", timeout=6)
        self.query_one("#job-command", Static).update(f"未启动（已有作业运行中）: {plan.display()}")

    def _set_running_ui(self, plan: CommandPlan, tab_id: str) -> None:
        action = TAB_ACTION[tab_id]
        self._stop_ticker()
        self.query_one("#job-cancel", Button).disabled = False
        self._set_job_status(f"运行中 · {self._job_short(plan)} · 已用时 0.0s" + (" · 真发帧" if plan.transmits else ""), "status-running")
        self.query_one("#job-command", Static).update(f"当前命令: {plan.display()}")
        self._set_summary(action, f"运行中：{plan.label}\n命令: {plan.display()}\n等待子进程返回 JSON 结果。")
        self._set_raw(action, "（作业运行中，完成后显示原始输出）")
        self._fill_table(action, [])
        if action == "hop":
            log = self.query_one("#hop-log", RichLog)
            log.clear()
            log.write("（作业运行中，完成后显示 hop_log）")
        self.query_one("#error-output", Static).update("（作业运行中，完成后更新）")
        self._ticker = self.set_interval(0.2, self._tick_elapsed)

    def _cancel_job(self) -> None:
        task = self._job_task
        if task is None or task.done():
            self.notify("当前没有正在运行的作业。", severity="information", timeout=3)
            return
        if not self._accept_cancel:
            self.notify("作业已进入结果处理阶段，无法取消；请等待结果返回。", severity="warning", timeout=4)
            return
        self.query_one("#job-cancel", Button).disabled = True
        plan = self._current_plan
        elapsed = time.monotonic() - self._job_started
        short = self._job_short(plan) if plan is not None else "作业"
        self._set_job_status(f"正在取消 · {short} · 已用时 {elapsed:.1f}s", "status-running")
        self._log("请求取消当前作业...")
        task.cancel()

    async def _run_job(self, plan: CommandPlan, tab_id: str) -> None:
        started = time.monotonic()
        result: JobResult | None = None
        try:
            try:
                result = await self.runner.run(plan.argv, timeout=self.job_timeout)
            except asyncio.CancelledError:
                result = _cancelled_result(plan, started)
            except Exception as exc:  # noqa: BLE001 - injected runner failure must not crash the UI
                result = JobResult(
                    argv=plan.argv,
                    exit_code=None,
                    stdout="",
                    stderr="",
                    duration_s=time.monotonic() - started,
                    status=STATUS_LAUNCH_ERROR,
                    error=f"{type(exc).__name__}: {exc}",
                )
            self._accept_cancel = False
            if self._closing:
                self.last_result = result
                return
            await self._finish_job(plan, tab_id, result)
        except asyncio.CancelledError:
            self._accept_cancel = False
            if result is None:
                result = _cancelled_result(plan, started)
            self.last_result = result
            if not self._closing:
                try:
                    await self._finish_job(plan, tab_id, result)
                except asyncio.CancelledError:
                    pass
        finally:
            self._accept_cancel = False
            if self._job_task is asyncio.current_task():
                self._job_task = None

    async def _finish_job(self, plan: CommandPlan, tab_id: str, result: JobResult) -> None:
        action = TAB_ACTION[tab_id]
        # Parsing may be expensive for large reports; keep it off the event loop.
        parsed = await asyncio.to_thread(parse_stdout_json, result.stdout)
        verdict = classify_result(plan, result, parsed)
        payload = parsed.payload

        self._stop_ticker()
        self._accept_cancel = False
        self.last_result = result
        self.last_verdict = verdict
        self.last_plan = plan

        exit_text = "无" if result.exit_code is None else str(result.exit_code)
        status_text = (
            f"{verdict.title} · {self._job_short(plan)} · 退出码 {exit_text} · "
            f"耗时 {result.duration_s:.2f}s"
        )
        self._set_job_status(status_text, f"status-{verdict.level}")
        command_text = f"最近命令: {plan.display()}"
        if plan.transmits:
            command_text += "（真发帧已确认）"
        self.query_one("#job-command", Static).update(command_text)
        self.query_one("#job-cancel", Button).disabled = True

        if payload is not None and parsed.error is None:
            self._render_payload(plan, action, payload, verdict)
        else:
            self._render_failure(plan, action, verdict, result, parsed)

        self._set_raw(action, self._raw_text(result))
        self.query_one("#error-output", Static).update(
            build_error_output(verdict, result, parsed, payload)
        )

        self._log(
            f"完成 {plan.label}: {verdict.title} · 退出码 {exit_text} · 耗时 {result.duration_s:.2f}s"
        )
        if result.stderr.strip():
            for line in result.stderr.rstrip("\n").splitlines()[-10:]:
                self._log(f"  stderr: {line}")

    def _render_payload(
        self,
        plan: CommandPlan,
        action: str,
        payload: dict,
        verdict: ResultVerdict,
    ) -> None:
        if action == "doctor":
            self._set_summary(action, summarize_doctor(payload, verdict))
            self._fill_table(action, doctor_rows(payload))
        elif action == "scan":
            self._set_summary(action, summarize_scan(payload))
            self._fill_table(action, scan_rows(payload))
        elif action == "hop":
            meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
            is_all = meta.get("mode") == "all"
            self._set_table_columns(
                "hop-table", HOP_ALL_COLUMNS if is_all else HOP_DEFAULT_COLUMNS
            )
            self._set_summary(action, summarize_hop(payload))
            self._fill_table(action, hop_rows(payload))
            log = self.query_one("#hop-log", RichLog)
            log.clear()
            for line in hop_log_lines(payload):
                log.write(line)
        elif action == "selftest":
            self._set_summary(action, summarize_selftest(payload, verdict))
            self._fill_table(action, selftest_rows(payload))
        elif action == "a0":
            self._set_summary(action, summarize_a0(payload, verdict, confirmed=plan.transmits))
            self._fill_table(action, a0_field_rows(payload))

    def _render_failure(
        self,
        plan: CommandPlan,
        action: str,
        verdict: ResultVerdict,
        result: JobResult,
        parsed,
    ) -> None:
        self._set_summary(action, build_failure_summary(plan, verdict, result, parsed))
        self._fill_table(action, [])
        if action == "hop":
            log = self.query_one("#hop-log", RichLog)
            log.clear()
            log.write("（作业未产生可用的 hop_log）")

    def _raw_text(self, result: JobResult) -> str:
        parts: list[str] = []
        if result.stdout:
            parts.append(result.stdout.rstrip("\n"))
        if result.stderr.strip():
            parts.append("--- stderr ---\n" + result.stderr.rstrip("\n"))
        if not parts:
            parts.append("（无 stdout/stderr 输出）")
        return truncate_for_display("\n\n".join(parts))


__all__ = ["MmcdvoApp"]
