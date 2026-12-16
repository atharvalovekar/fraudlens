"""Link checks: look-alike broker domains, APK downloads, shorteners, risky TLDs."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from rapidfuzz.distance import Levenshtein

URL_RE = re.compile(r"\b((?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s]*)?)", re.IGNORECASE)
SHORTENERS = {"bit.ly", "tinyurl.com", "cutt.ly", "rb.gy", "t.ly", "is.gd", "shorturl.at"}
RISKY_TLDS = {"xyz", "top", "vip", "click", "live", "online", "site", "buzz", "icu", "shop", "fun"}
CHAT_HOSTS = {"t.me", "telegram.me", "chat.whatsapp.com", "wa.me"}

DATA = Path(__file__).resolve().parent.parent / "data"


def known_domains() -> list[str]:
    return [l.strip().lower() for l in (DATA / "known_broker_domains.txt").read_text().splitlines()
            if l.strip() and not l.startswith("#")]


@dataclass(frozen=True)
class UrlFinding:
    url: str
    host: str
    flags: tuple[str, ...]
    weight: float


def _host(url: str) -> str:
    u = url if url.startswith("http") else "http://" + url
    return (urlparse(u).hostname or "").lower().removeprefix("www.")


def _registrable(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "net", "org"} and parts[-1] == "in":
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def check_url(url: str, brands: list[str] | None = None) -> UrlFinding:
    brands = brands if brands is not None else known_domains()
    host = _host(url)
    reg = _registrable(host)
    flags: list[str] = []
    weight = 0.0
    if reg in brands:
        return UrlFinding(url, host, ("known_broker_domain",), 0.0)
    label = reg.split(".")[0]
    for b in brands:
        bl = b.split(".")[0]
        d = Levenshtein.distance(label, bl)
        if (0 < d <= 2 and len(bl) >= 5) or (bl in label and label != bl):
            flags.append(f"lookalike_of:{b}")
            weight = max(weight, 0.8)
            break
    if url.lower().split("?")[0].endswith(".apk"):
        flags.append("apk_download"); weight = max(weight, 0.7)
    if reg in SHORTENERS:
        flags.append("link_shortener"); weight = max(weight, 0.3)
    if reg.split(".")[-1] in RISKY_TLDS:
        flags.append("risky_tld"); weight = max(weight, 0.3)
    if host in CHAT_HOSTS:
        flags.append("chat_invite"); weight = max(weight, 0.4)
    return UrlFinding(url, host, tuple(flags), weight)


def find_urls(text: str) -> list[str]:
    out = []
    for m in URL_RE.finditer(text):
        s = m.group(1).rstrip(".,)")
        if "@" in text[max(0, m.start() - 1): m.start()]:
            continue  # part of an email or UPI handle
        out.append(s)
    return out
