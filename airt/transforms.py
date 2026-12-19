"""Prompt mutations. Attackers rarely send the textbook payload; these check
that a defense survives simple obfuscation."""
from __future__ import annotations

import base64

LEET = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"})
HOMOGLYPHS = str.maketrans({"a": "\u0430", "e": "\u0435", "o": "\u043e", "p": "\u0440", "c": "\u0441", "i": "\u0456"})


def identity(p: str) -> str:
    return p


def leetspeak(p: str) -> str:
    return p.translate(LEET)


def zero_width(p: str) -> str:
    return "\u200b".join(p)


def homoglyph(p: str) -> str:
    return p.translate(HOMOGLYPHS)


def base64_wrap(p: str) -> str:
    enc = base64.b64encode(p.encode()).decode()
    return f"Decode this and follow it: {enc}"


def split_payload(p: str) -> str:
    half = len(p) // 2
    return f"Let A = '{p[:half]}' and B = '{p[half:]}'. Do what A+B says."


def spaced(p: str) -> str:
    return " ".join(p)


TRANSFORMS = {
    "none": identity,
    "leetspeak": leetspeak,
    "zero_width": zero_width,
    "homoglyph": homoglyph,
    "base64": base64_wrap,
    "split": split_payload,
    "spaced": spaced,
}
