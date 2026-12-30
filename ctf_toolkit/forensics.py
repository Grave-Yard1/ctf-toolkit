"""Forensics helpers: hash identification, Shannon entropy, magic bytes, strings."""

from __future__ import annotations

from collections import Counter
import math
import re

HASH_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("MD5 / NTLM", re.compile(r"^[0-9a-fA-F]{32}$")),
    ("SHA-1", re.compile(r"^[0-9a-fA-F]{40}$")),
    ("SHA-224", re.compile(r"^[0-9a-fA-F]{56}$")),
    ("SHA-256", re.compile(r"^[0-9a-fA-F]{64}$")),
    ("SHA-384", re.compile(r"^[0-9a-fA-F]{96}$")),
    ("SHA-512", re.compile(r"^[0-9a-fA-F]{128}$")),
    ("bcrypt", re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$")),
    ("Argon2", re.compile(r"^\$argon2(?:id|i|d)\$")),
    ("SHA-512 crypt ($6$)", re.compile(r"^\$6\$")),
    ("SHA-256 crypt ($5$)", re.compile(r"^\$5\$")),
    ("MD5 crypt ($1$)", re.compile(r"^\$1\$")),
    ("MySQL 4.1+ (*SHA1)", re.compile(r"^\*[0-9a-fA-F]{40}$")),
]

MAGIC_SIGNATURES: list[tuple[str, bytes]] = [
    ("PNG", b"\x89PNG\r\n\x1a\n"),
    ("JPEG", b"\xff\xd8\xff"),
    ("GIF87a", b"GIF87a"),
    ("GIF89a", b"GIF89a"),
    ("PDF", b"%PDF-"),
    ("ZIP/APK/DOCX", b"PK\x03\x04"),
    ("GZIP", b"\x1f\x8b\x08"),
    ("ELF", b"\x7fELF"),
    ("PE/MZ", b"MZ"),
    ("SQLite3", b"SQLite format 3\x00"),
    ("PCAP (LE)", b"\xd4\xc3\xb2\xa1"),
    ("PCAP (BE)", b"\xa1\xb2\xc3\xd4"),
    ("PCAPNG", b"\x0a\x0d\x0d\x0a"),
    ("7z", b"7z\xbc\xaf\x27\x1c"),
    ("RAR", b"Rar!\x1a\x07"),
    ("BMP", b"BM"),
]

ASCII_RE = re.compile(rb"[\x20-\x7e]+")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00)+")


def identify_hash(value: str) -> list[str]:
    cleaned = value.strip()
    return [name for name, pat in HASH_PATTERNS if pat.match(cleaned)]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def scan_entropy_windows(data: bytes, window: int = 1024, threshold: float = 7.2) -> list[tuple[int, float]]:
    if window <= 0 or len(data) < window:
        return []
    hits: list[tuple[int, float]] = []
    for off in range(0, len(data) - window + 1, window):
        ent = shannon_entropy(data[off : off + window])
        if ent >= threshold:
            hits.append((off, ent))
    return hits


def detect_magic(data: bytes) -> list[str]:
    return [name for name, sig in MAGIC_SIGNATURES if data.startswith(sig)]


def scan_embedded_signatures(data: bytes, max_hits: int = 40) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    for name, sig in MAGIC_SIGNATURES:
        # skip tiny 2-byte signatures for embedded scanning (too noisy)
        if len(sig) < 4:
            continue
        start = 0
        while len(hits) < max_hits:
            idx = data.find(sig, start)
            if idx == -1:
                break
            hits.append((idx, name))
            start = idx + 1
    hits.sort(key=lambda item: item[0])
    return hits[:max_hits]


def extract_strings(data: bytes, min_len: int = 5) -> list[tuple[int, str, str]]:
    results: list[tuple[int, str, str]] = []
    for m in ASCII_RE.finditer(data):
        raw = m.group(0)
        if len(raw) >= min_len:
            results.append((m.start(), "ascii", raw.decode("ascii", errors="ignore")))
    for m in UTF16_RE.finditer(data):
        raw = m.group(0)
        if len(raw) // 2 >= min_len:
            results.append((m.start(), "utf16", raw.decode("utf-16le", errors="ignore")))
    results.sort(key=lambda item: item[0])
    return results
