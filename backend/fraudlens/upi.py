"""UPI handle checks.

Since Oct 2025 SEBI-registered intermediaries that collect money from investors
use UPI handles ending in "@valid<bank>", which can be confirmed with SEBI Check.
This module only checks the *format*; a well-formed handle still has to be
confirmed on SEBI's own tool, which FraudLens links to rather than replaces.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

UPI_RE = re.compile(r"\b([a-z0-9._-]{2,256})@([a-z][a-z0-9]{1,64})\b", re.IGNORECASE)
EMAIL_DOMAIN_RE = re.compile(r"\.[a-z]{2,}$", re.IGNORECASE)


@dataclass(frozen=True)
class UpiFinding:
    handle: str
    looks_registered_format: bool
    reason: str


def find_upi_handles(text: str) -> list[str]:
    out = []
    for m in UPI_RE.finditer(text):
        full = m.group(0)
        tail = text[m.end(): m.end() + 5]
        if tail.startswith(".") and EMAIL_DOMAIN_RE.match(tail + "x"):  # looks like an email address
            continue
        out.append(full.lower())
    return out


def check_handle(handle: str) -> UpiFinding:
    provider = handle.split("@", 1)[1].lower()
    if provider.startswith("valid") and len(provider) > len("valid"):
        return UpiFinding(handle, True,
                          "Uses SEBI's '@valid' handle format for registered intermediaries. Confirm it on SEBI Check before paying.")
    return UpiFinding(handle, False,
                      "This is an ordinary UPI handle, not SEBI's '@valid' format. Registered brokers and advisers collect investor money through '@valid' handles.")
