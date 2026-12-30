"""CLI entrypoint for ctf-toolkit."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from ctf_toolkit import __version__
from ctf_toolkit.crypto import (
    caesar_bruteforce,
    decode_text,
    encode_text,
    guess_xor_key_lengths,
    vigenere,
    xor_bruteforce_single,
    xor_bytes,
)
from ctf_toolkit.forensics import (
    detect_magic,
    extract_strings,
    identify_hash,
    scan_embedded_signatures,
    scan_entropy_windows,
    shannon_entropy,
)

SCHEMES = ["b64", "b32", "hex", "url", "bin", "rot13"]


def _load_bytes(value: str | None, file_path: Path | None, is_hex: bool) -> bytes:
    if file_path is not None:
        return file_path.read_bytes()
    if value is None:
        raise ValueError("provide input text or --file")
    if is_hex:
        cleaned = "".join(value.split()).removeprefix("0x")
        return bytes.fromhex(cleaned)
    return value.encode("utf-8")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ctf-toolkit", description="Quick CLI helpers for CTF crypto and forensics.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    enc = sub.add_parser("encode", help="Encode text (b64, b32, hex, url, bin, rot13).")
    enc.add_argument("scheme", choices=SCHEMES)
    enc.add_argument("text")

    dec = sub.add_parser("decode", help="Decode text (b64, b32, hex, url, bin, rot13).")
    dec.add_argument("scheme", choices=SCHEMES)
    dec.add_argument("text")

    cae = sub.add_parser("caesar", help="Rank Caesar shift candidates.")
    cae.add_argument("text")
    cae.add_argument("--top", type=int, default=5)

    vig = sub.add_parser("vigenere", help="Encrypt or decrypt Vigenere text.")
    vig.add_argument("mode", choices=["enc", "dec"])
    vig.add_argument("key")
    vig.add_argument("text")

    xr = sub.add_parser("xor", help="XOR decode, brute-force single byte, or guess repeating key length.")
    xr.add_argument("text", nargs="?")
    xr.add_argument("--file", type=Path)
    xr.add_argument("--hex", action="store_true", help="Treat inline input as hex bytes.")
    xr.add_argument("--key", help="Repeating XOR key string (or hex if --key-hex).")
    xr.add_argument("--key-hex", action="store_true")
    xr.add_argument("--guess-len", action="store_true", help="Estimate repeating XOR key lengths.")
    xr.add_argument("--top", type=int, default=5)

    hid = sub.add_parser("hashid", help="Guess common hash types.")
    hid.add_argument("hash_value")

    ent = sub.add_parser("entropy", help="Measure Shannon entropy for a file.")
    ent.add_argument("file", type=Path)
    ent.add_argument("--window", type=int, default=1024)
    ent.add_argument("--threshold", type=float, default=7.2)

    mg = sub.add_parser("magic", help="Inspect file magic bytes and embedded signatures.")
    mg.add_argument("file", type=Path)
    mg.add_argument("--scan", action="store_true", help="Scan the whole file for embedded headers.")

    st = sub.add_parser("strings", help="Extract ASCII and UTF-16LE strings from a file.")
    st.add_argument("file", type=Path)
    st.add_argument("--min-len", type=int, default=5)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.cmd == "encode":
            print(encode_text(args.text, args.scheme))
        elif args.cmd == "decode":
            print(decode_text(args.text, args.scheme))
        elif args.cmd == "caesar":
            for shift, score, plain in caesar_bruteforce(args.text, top=args.top):
                print(f"[shift={shift:2d} score={score:6.1f}] {plain}")
        elif args.cmd == "vigenere":
            print(vigenere(args.text, args.key, decrypt=(args.mode == "dec")))
        elif args.cmd == "xor":
            data = _load_bytes(args.text, args.file, args.hex)
            if args.guess_len:
                for klen, dist in guess_xor_key_lengths(data, top=args.top):
                    print(f"key_len={klen:2d}  norm_hamming={dist:.3f}")
            elif args.key is not None:
                key = bytes.fromhex(args.key.removeprefix("0x")) if args.key_hex else args.key.encode("utf-8")
                out = xor_bytes(data, key)
                try:
                    print(out.decode("utf-8"))
                except UnicodeDecodeError:
                    print(out.hex())
            else:
                for key_byte, score, out in xor_bruteforce_single(data, top=args.top):
                    preview = out.decode("utf-8", errors="replace").replace("\n", "\\n")
                    print(f"[key=0x{key_byte:02x} score={score:6.1f}] {preview}")
        elif args.cmd == "hashid":
            matches = identify_hash(args.hash_value)
            if not matches:
                print("unknown format")
                return 1
            for m in matches:
                print(m)
        elif args.cmd == "entropy":
            data = args.file.read_bytes()
            print(f"overall: {shannon_entropy(data):.4f} bits/byte ({len(data)} bytes)")
            hits = scan_entropy_windows(data, window=args.window, threshold=args.threshold)
            for off, val in hits[:20]:
                print(f"  0x{off:08x}: {val:.3f}")
        elif args.cmd == "magic":
            data = args.file.read_bytes()
            top_hits = detect_magic(data)
            print(f"header: {', '.join(top_hits) if top_hits else 'unknown'} ({data[:8].hex(' ')})")
            if args.scan:
                for off, name in scan_embedded_signatures(data):
                    print(f"  0x{off:08x}: {name}")
        elif args.cmd == "strings":
            data = args.file.read_bytes()
            for off, enc_name, text in extract_strings(data, min_len=args.min_len):
                print(f"0x{off:08x} [{enc_name}] {text}")
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
