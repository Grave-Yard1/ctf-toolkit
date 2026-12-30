"""Encoding, classical cipher, and XOR analysis helpers."""

from __future__ import annotations

import base64
import codecs
from itertools import cycle
import string
import urllib.parse

# rough English letter frequency weights (lowercase + space)
ENGLISH_FREQ: dict[str, float] = {
    " ": 13.0, "e": 12.7, "t": 9.1, "a": 8.2, "o": 7.5, "i": 7.0, "n": 6.7,
    "s": 6.3, "h": 6.1, "r": 6.0, "d": 4.3, "l": 4.0, "c": 2.8, "u": 2.8,
    "m": 2.4, "w": 2.4, "f": 2.2, "g": 2.0, "y": 2.0, "p": 1.9, "b": 1.5,
    "v": 1.0, "k": 0.8, "j": 0.15, "x": 0.15, "q": 0.1, "z": 0.07,
}


def english_score(data: bytes) -> float:
    score = 0.0
    for b in data:
        ch = chr(b).lower()
        if ch in ENGLISH_FREQ:
            score += ENGLISH_FREQ[ch]
        elif 32 <= b <= 126 or b in (9, 10, 13):
            score += 0.1
        else:
            score -= 8.0
    return score


def encode_text(value: str, scheme: str) -> str:
    raw = value.encode("utf-8")
    if scheme == "b64":
        return base64.b64encode(raw).decode("ascii")
    if scheme == "b32":
        return base64.b32encode(raw).decode("ascii")
    if scheme == "hex":
        return raw.hex()
    if scheme == "url":
        return urllib.parse.quote(value, safe="")
    if scheme == "bin":
        return " ".join(f"{b:08b}" for b in raw)
    if scheme == "rot13":
        return codecs.encode(value, "rot_13")
    raise ValueError(f"unsupported scheme: {scheme}")


def decode_text(value: str, scheme: str) -> str:
    if scheme == "b64":
        padded = value.strip()
        padded += "=" * ((4 - len(padded) % 4) % 4)
        return base64.b64decode(padded).decode("utf-8", errors="replace")
    if scheme == "b32":
        padded = value.strip().upper()
        padded += "=" * ((8 - len(padded) % 8) % 8)
        return base64.b32decode(padded).decode("utf-8", errors="replace")
    if scheme == "hex":
        cleaned = "".join(value.split())
        if cleaned.lower().startswith("0x"):
            cleaned = cleaned[2:]
        return bytes.fromhex(cleaned).decode("utf-8", errors="replace")
    if scheme == "url":
        return urllib.parse.unquote(value)
    if scheme == "bin":
        bits = value.replace(" ", "").strip()
        if len(bits) % 8 != 0:
            raise ValueError("binary string length must be a multiple of 8")
        return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8)).decode("utf-8", errors="replace")
    if scheme == "rot13":
        return codecs.decode(value, "rot_13")
    raise ValueError(f"unsupported scheme: {scheme}")


def caesar_shift(text: str, shift: int) -> str:
    out: list[str] = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def caesar_bruteforce(text: str, top: int = 5) -> list[tuple[int, float, str]]:
    candidates: list[tuple[int, float, str]] = []
    for shift in range(1, 26):
        plain = caesar_shift(text, -shift)
        candidates.append((shift, english_score(plain.encode("utf-8")), plain))
    candidates.sort(key=lambda item: item[1], reverse=True)
    return candidates[:top]


def vigenere(text: str, key: str, *, decrypt: bool = False) -> str:
    alpha_key = [ord(c.lower()) - 97 for c in key if c in string.ascii_letters]
    if not alpha_key:
        raise ValueError("vigenere key must contain at least one letter")
    out: list[str] = []
    ki = 0
    for ch in text:
        if "a" <= ch <= "z":
            delta = -alpha_key[ki % len(alpha_key)] if decrypt else alpha_key[ki % len(alpha_key)]
            out.append(chr((ord(ch) - 97 + delta) % 26 + 97))
            ki += 1
        elif "A" <= ch <= "Z":
            delta = -alpha_key[ki % len(alpha_key)] if decrypt else alpha_key[ki % len(alpha_key)]
            out.append(chr((ord(ch) - 65 + delta) % 26 + 65))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def xor_bytes(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("xor key cannot be empty")
    return bytes(b ^ k for b, k in zip(data, cycle(key)))


def xor_bruteforce_single(data: bytes, top: int = 5) -> list[tuple[int, float, bytes]]:
    results: list[tuple[int, float, bytes]] = []
    for key in range(256):
        out = bytes(b ^ key for b in data)
        results.append((key, english_score(out), out))
    results.sort(key=lambda item: item[1], reverse=True)
    return results[:top]


def hamming_distance(a: bytes, b: bytes) -> int:
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def guess_xor_key_lengths(data: bytes, max_len: int = 24, top: int = 5) -> list[tuple[int, float]]:
    if len(data) < 8:
        return []
    upper = min(max_len, len(data) // 2)
    scores: list[tuple[int, float]] = []
    for klen in range(2, upper + 1):
        blocks = [data[i : i + klen] for i in range(0, min(len(data), klen * 6), klen)]
        blocks = [blk for blk in blocks if len(blk) == klen]
        if len(blocks) < 2:
            continue
        dists = [hamming_distance(blocks[i], blocks[i + 1]) / klen for i in range(len(blocks) - 1)]
        scores.append((klen, sum(dists) / len(dists)))
    scores.sort(key=lambda item: item[1])
    return scores[:top]
