"""The SARA banner shown when the toolkit starts in a terminal."""

import sys

BANNER = r"""
 ____    _    ____      _
/ ___|  / \  |  _ \    / \
\___ \ / _ \ | |_) |  / _ \
 ___) / ___ \|  _ <  / ___ \
|____/_/   \_\_| \_\/_/   \_\

SARA by SQRTech
Scoped Agentic Reconnaissance Assistant
"""


def show(stream=None) -> None:
    """Print to stderr, so piped or redirected output stays clean."""
    print(BANNER, file=stream or sys.stderr, flush=True)
