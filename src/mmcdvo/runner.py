"""Async subprocess runner for mmcdvo.

The runner spawns one foreground child at a time with
``asyncio.create_subprocess_exec`` (never a shell), captures stdout and
stderr completely, and guarantees that the child is terminated when the job
is cancelled, times out, or the owning application shuts down.

Contract for :meth:`SubprocessRunner.run`:

* It returns a :class:`JobResult` instead of raising for expected failures
  (spawn error, timeout, cancellation).
* When the awaiting task is cancelled, the child process is terminated (and
  killed after a grace period), output collected so far is returned, and the
  result has ``status == "cancelled"``. ``CancelledError`` is not re-raised.
"""

from __future__ import annotations

import asyncio
import os
import time
from dataclasses import dataclass
from typing import Mapping, Sequence

#: Status values for JobResult.status.
STATUS_EXITED = "exited"
STATUS_TIMEOUT = "timeout"
STATUS_CANCELLED = "cancelled"
STATUS_LAUNCH_ERROR = "launch_error"


@dataclass(frozen=True)
class JobResult:
    """Outcome of one subprocess job."""

    argv: tuple[str, ...]
    exit_code: int | None
    stdout: str
    stderr: str
    duration_s: float
    status: str = STATUS_EXITED
    error: str | None = None
    timeout_s: float | None = None

    @property
    def ok(self) -> bool:
        return self.status == STATUS_EXITED and self.exit_code == 0

    @property
    def finished(self) -> bool:
        return self.status in (STATUS_EXITED, STATUS_TIMEOUT, STATUS_CANCELLED)


class SubprocessRunner:
    """Default runner: ``asyncio.create_subprocess_exec`` with soft kill.

    Parameters
    ----------
    terminate_grace:
        Seconds to wait after ``terminate()`` before ``kill()`` is sent.
    encoding:
        Text encoding used to decode captured stdout/stderr. ``errors`` is
        always ``"replace"`` so a stray non-UTF-8 byte never crashes the TUI.
    """

    def __init__(self, *, terminate_grace: float = 2.0, encoding: str = "utf-8") -> None:
        self.terminate_grace = terminate_grace
        self.encoding = encoding
        self.active_process: asyncio.subprocess.Process | None = None
        self.last_pid: int | None = None
        self.last_returncode: int | None = None

    async def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | os.PathLike[str] | None = None,
        timeout: float | None = None,
    ) -> JobResult:
        """Run ``argv`` to completion and return a :class:`JobResult`.

        ``env`` defaults to a copy of the current process environment so the
        child inherits ``PYTHONPATH`` and every other variable. ``cwd``
        defaults to ``None`` which inherits the current working directory.
        No shell is involved; each argv item is passed verbatim.
        """
        argv_tuple = tuple(str(part) for part in argv)
        if not argv_tuple:
            raise ValueError("argv 不能为空")

        started = time.monotonic()
        child_env = dict(os.environ) if env is None else dict(env)

        try:
            proc = await asyncio.create_subprocess_exec(
                *argv_tuple,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=None if cwd is None else os.fspath(cwd),
                env=child_env,
            )
        except (OSError, ValueError) as exc:
            return JobResult(
                argv=argv_tuple,
                exit_code=None,
                stdout="",
                stderr="",
                duration_s=time.monotonic() - started,
                status=STATUS_LAUNCH_ERROR,
                error=f"{type(exc).__name__}: {exc}",
            )

        self.active_process = proc
        self.last_pid = proc.pid
        out_task = asyncio.create_task(self._read_stream(proc.stdout))
        err_task = asyncio.create_task(self._read_stream(proc.stderr))

        status = STATUS_EXITED
        error: str | None = None
        timeout_s: float | None = None

        try:
            try:
                if timeout is None:
                    await proc.wait()
                else:
                    timeout_s = timeout
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=timeout)
                    except asyncio.TimeoutError:
                        status = STATUS_TIMEOUT
                        error = f"作业超时：超过 {timeout:g} 秒未完成，已终止子进程"
                        await self._terminate(proc)
            except asyncio.CancelledError:
                status = STATUS_CANCELLED
                error = "作业被取消，子进程已终止"
                # Cleanup must finish even if a second cancellation arrives.
                await asyncio.shield(self._terminate(proc))
        except Exception as exc:  # pragma: no cover - defensive path
            status = STATUS_LAUNCH_ERROR
            error = f"{type(exc).__name__}: {exc}"
            await self._terminate(proc)
        finally:
            stdout_bytes, stderr_bytes = await self._collect(out_task, err_task)
            try:
                exit_code = proc.returncode
            except Exception:  # pragma: no cover - defensive path
                exit_code = None
            if self.active_process is proc:
                self.active_process = None
            self.last_returncode = exit_code

        return JobResult(
            argv=argv_tuple,
            exit_code=exit_code,
            stdout=stdout_bytes.decode(self.encoding, errors="replace"),
            stderr=stderr_bytes.decode(self.encoding, errors="replace"),
            duration_s=time.monotonic() - started,
            status=status,
            error=error,
            timeout_s=timeout_s,
        )

    async def _read_stream(self, stream: asyncio.StreamReader | None) -> bytes:
        if stream is None:
            return b""
        return await stream.read()

    async def _collect(
        self,
        out_task: asyncio.Task[bytes],
        err_task: asyncio.Task[bytes],
    ) -> tuple[bytes, bytes]:
        """Drain both pipes after the child has exited.

        Reading continues after the process is gone so partial output from a
        cancelled or timed-out child is not lost. If a pipe stays open (for
        example because a grandchild inherited it), the wait is bounded and
        the pending reader is cancelled.
        """
        wait_timeout = max(self.terminate_grace, 0.0) + 5.0
        results = await asyncio.gather(
            asyncio.wait_for(out_task, timeout=wait_timeout),
            asyncio.wait_for(err_task, timeout=wait_timeout),
            return_exceptions=True,
        )
        for task in (out_task, err_task):
            if not task.done():
                task.cancel()
        out = results[0] if isinstance(results[0], (bytes, bytearray)) else b""
        err = results[1] if isinstance(results[1], (bytes, bytearray)) else b""
        return bytes(out), bytes(err)

    async def _terminate(self, proc: asyncio.subprocess.Process) -> None:
        """Terminate the child, escalating to kill after the grace period."""
        if proc.returncode is not None:
            return
        try:
            proc.terminate()
        except (ProcessLookupError, OSError):
            return
        try:
            await asyncio.wait_for(proc.wait(), timeout=max(self.terminate_grace, 0.01))
            return
        except asyncio.TimeoutError:
            pass
        except (ProcessLookupError, OSError):
            return
        try:
            proc.kill()
        except (ProcessLookupError, OSError):
            return
        try:
            await asyncio.wait_for(proc.wait(), timeout=5.0)
        except (asyncio.TimeoutError, ProcessLookupError, OSError):
            pass


__all__ = [
    "JobResult",
    "STATUS_CANCELLED",
    "STATUS_EXITED",
    "STATUS_LAUNCH_ERROR",
    "STATUS_TIMEOUT",
    "SubprocessRunner",
]
