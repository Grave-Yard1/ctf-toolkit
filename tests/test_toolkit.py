"""Unit tests for ctf-toolkit."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from ctf_toolkit.crypto import (
    caesar_bruteforce,
    caesar_shift,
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


class TestCtfToolkit(unittest.TestCase):
    def test_encodings_roundtrip(self) -> None:
        sample = "flag{hello_ctf}"
        for scheme in ("b64", "b32", "hex", "url", "bin", "rot13"):
            with self.subTest(scheme=scheme):
                enc = encode_text(sample, scheme)
                self.assertEqual(decode_text(enc, scheme), sample)

    def test_caesar_and_vigenere(self) -> None:
        pt = "the quick brown fox jumps over the lazy dog"
        ct = caesar_shift(pt, 7)
        best_shift, _score, best_text = caesar_bruteforce(ct, top=1)[0]
        self.assertEqual(best_shift, 7)
        self.assertEqual(best_text, pt)

        vct = vigenere("attack at dawn", "lemon")
        self.assertEqual(vigenere(vct, "lemon", decrypt=True), "attack at dawn")

    def test_xor_single_and_repeating(self) -> None:
        msg = b"this is a simple xor challenge message for testing english scoring"
        ct = xor_bytes(msg, b"\x37")
        key, _score, plain = xor_bruteforce_single(ct, top=1)[0]
        self.assertEqual(key, 0x37)
        self.assertEqual(plain, msg)

        rep_ct = xor_bytes(msg * 2, b"KEY12")
        guessed = [k for k, _d in guess_xor_key_lengths(rep_ct, max_len=12, top=3)]
        self.assertIn(5, guessed)

    def test_hashid(self) -> None:
        self.assertIn("MD5 / NTLM", identify_hash("d41d8cd98f00b204e9800998ecf8427e"))
        self.assertIn("SHA-256", identify_hash("a" * 64))
        self.assertIn("bcrypt", identify_hash("$2b$12$" + "a" * 53))
        self.assertEqual(identify_hash("not-a-hash"), [])

    def test_entropy_magic_and_strings(self) -> None:
        self.assertLess(shannon_entropy(b"A" * 1024), 0.1)
        high = bytes(range(256)) * 4
        self.assertGreater(shannon_entropy(high), 7.9)
        self.assertEqual(len(scan_entropy_windows(high, window=512, threshold=7.5)), 2)

        poly = b"\x89PNG\r\n\x1a\n" + b"junk" + b"PK\x03\x04moredata"
        self.assertEqual(detect_magic(poly), ["PNG"])
        embedded = dict(scan_embedded_signatures(poly))
        self.assertIn("PNG", embedded.values())
        self.assertIn("ZIP/APK/DOCX", embedded.values())

        blob = b"\x00flag{ascii_ok}\x00\x00" + "flag{utf16_ok}".encode("utf-16le")
        found = {t for _o, _e, t in extract_strings(blob, min_len=6)}
        self.assertIn("flag{ascii_ok}", found)
        self.assertIn("flag{utf16_ok}", found)

    def test_cli_smoke(self) -> None:
        from ctf_toolkit.cli import main

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample.bin"
            p.write_bytes(b"\x7fELF\x02\x01\x01\x00hello_world\x00")
            self.assertEqual(main(["magic", str(p)]), 0)
            self.assertEqual(main(["strings", str(p), "--min-len", "6"]), 0)


if __name__ == "__main__":
    unittest.main()
