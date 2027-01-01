"""Replace links, phone numbers, email addresses and dates with tags such as <URL>.

The public scam dataset was published with these details replaced by tags, so the model only
learned the tags. The same replacement is used to build the training data and, at check time,
on the message before the model sees it. Rules and link checks still read the original text.
"""
from __future__ import annotations

import re

URL_RE = re.compile(r"(https?://\S+|www\.\S+|\b[\w-]+\.(com|in|net|org|co|ly|me|info|xyz|link|top|site)(/\S*)?)", re.I)
PHONE_RE = re.compile(r"(\+?\d[\d -]{8,}\d)")
TIME_RE = re.compile(r"\b(\d{1,2}:\d{2}\s?(am|pm)?|\d{1,2}\.\d{2}\s?(am|pm)|\d{1,2}\s?(am|pm)|\d{1,2}[/-]\d{1,2}([/-]\d{2,4})?|today|tomorrow|tonight)\b", re.I)
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")
SPACE_RE = re.compile(r"\s+")


def normalise(t: str) -> str:
    t = EMAIL_RE.sub(" <EMAIL_ADDRESS> ", t)
    t = URL_RE.sub(" <URL> ", t)
    t = PHONE_RE.sub(" <PHONE_NUMBER> ", t)
    t = TIME_RE.sub(" <DATE_TIME> ", t)
    return SPACE_RE.sub(" ", t).strip()
