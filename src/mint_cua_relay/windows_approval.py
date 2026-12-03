"""Minimal Windows-only native approval helper.

The relay starts this module in a separate process so its hard timeout can
close the native dialog by terminating the helper. It accepts only bounded
display metadata over stdin and performs no relay or driver operation.
"""
from __future__ import annotations

import ctypes
import json
import sys


def main() -> int:
    if sys.platform != "win32":
        return 2
    try:
        raw = sys.stdin.read(4097)
        if len(raw) > 4096:
            return 2
        payload = json.loads(raw)
        if set(payload) != {"identity", "session", "action"}:
            return 2
        if any(not isinstance(payload[key], str) for key in payload):
            return 2
        values = {
            key: "".join(
                char if ord(char) >= 0x20 and ord(char) != 0x7f else "?"
                for char in payload[key]
            )[:120]
            for key in payload
        }
    except (ValueError, TypeError, json.JSONDecodeError):
        return 2

    text = (
        "Allow remote desktop control for this session?\n\n"
        f"Identity: {values['identity']}\n"
        f"Session: {values['session']}\n"
        f"First action: {values['action']}\n\n"
        "Approval is time-limited and can be revoked.\n"
        "Choose No if you did not expect this request."
    )
    # MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST
    flags = 0x00000004 | 0x00000030 | 0x00000100 | 0x00010000 | 0x00040000
    try:
        result = ctypes.windll.user32.MessageBoxW(
            None, text, "Mint CUA Relay approval", flags
        )
    except (AttributeError, OSError):
        return 2
    return 0 if result == 6 else 1  # IDYES


if __name__ == "__main__":
    raise SystemExit(main())