"""Targeted storage recovery test in the disposable pipeline namespace."""

import contextlib
import importlib.util

spec = importlib.util.spec_from_file_location("pipeline", "/tests/check-pipeline.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
with contextlib.ExitStack() as stack:
    p.central(stack)
    p.check_enospc()
    p.check_offline_closed()
