"""Package exception hierarchy.

Errors carry actionable messages for the target MacBook Air M1 environment.
Business logic must not depend on driver internals; callers translate these
exceptions into CLI exit codes and JSON diagnostics.
"""

from __future__ import annotations


class MmcdError(Exception):
    """Base class for all expected mmcd failures."""


class ConfigError(MmcdError):
    """Invalid or incomplete runtime configuration."""


class TargetPlatformError(MmcdError):
    """The current host cannot run the requested target-only operation."""


class DriverUnavailableError(MmcdError):
    """The read-only reference driver could not be located or imported."""


class FirmwareError(MmcdError):
    """Firmware is missing, unreadable, or fails checksum verification."""


class DeviceUnavailableError(MmcdError):
    """The MT7921AU USB device could not be opened or is in a bad state."""


class CaptureError(MmcdError):
    """A live capture or offline replay could not be completed."""
