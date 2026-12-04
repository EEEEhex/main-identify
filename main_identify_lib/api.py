"""Shared read-only scan API for plugin, IDAPython and batch callers."""
import time

import ida_auto

from .analyzer import MainAnalyzer
from .backends.ida import IDABackend


def scan(use_names=False, interactive=False, language="auto", wait_for_analysis=False):
    """Return a Report for the open database without opening UI or editing it."""
    if wait_for_analysis:
        ida_auto.auto_wait()
    begin = time.monotonic()
    report = MainAnalyzer(IDABackend(use_names=use_names, interactive=interactive), language).analyze()
    report.timings["scan_seconds"] = round(time.monotonic() - begin, 4)
    if not ida_auto.auto_is_ok():
        report.diagnostics.append("IDA auto-analysis is still running; this scan used the currently available code and may be incomplete.")
    return report
