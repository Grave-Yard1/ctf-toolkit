# ctf-toolkit

small zero-dep python cli for the boring stuff that comes up in almost every ctf crypto or forensics challenge.

## what's in it

- `encode` / `decode`: `b64`, `b32`, `hex`, `url`, `bin`, `rot13`
- `caesar`: ranks all 25 shifts with basic english frequency scoring
- `vigenere`: encrypt / decrypt
- `xor`: single-byte brute force, repeating-key xor, and hamming-distance key length guesser
- `hashid`: md5/ntlm, sha-1/224/256/384/512, bcrypt, argon2, crypt hashes
- `entropy`: whole-file shannon entropy + high-entropy window scan
- `magic`: header magic check + `--scan` for embedded files (zip, png, pdf, elf, etc.)
- `strings`: ascii + utf-16le strings with offsets

## quick start

python 3.10+, no external deps:

```bash
git clone https://github.com/Grave-Yard1/ctf-toolkit.git
cd ctf-toolkit
python3 -m unittest discover -s tests -v
```

examples:

```bash
python3 -m ctf_toolkit decode b64 "ZmxhZ3t0ZXN0fQ=="
python3 -m ctf_toolkit xor --hex --top 3 5a5f5657
python3 -m ctf_toolkit xor --file blob.bin --guess-len
python3 -m ctf_toolkit magic --scan challenge.png
python3 -m ctf_toolkit entropy packed.bin
```

## license

MIT - see [LICENSE](LICENSE)
