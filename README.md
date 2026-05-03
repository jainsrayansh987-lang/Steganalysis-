# STEGANALYZER — Hidden Data Forensics CLI

A comprehensive command-line steganalysis tool for detecting hidden data in image and binary files.

---

## Requirements

```bash
pip install Pillow numpy
# Optional but recommended:
apt install exiftool   # or: brew install exiftool
```

---

## Usage

```bash
python3 steganalyze.py <file> [options]
```

### Run all modules (default):
```bash
python3 steganalyze.py image.png
```

### Run specific modules:
```bash
python3 steganalyze.py image.jpg --lsb --eof
python3 steganalyze.py secret.png --lsb --binary --pixels
python3 steganalyze.py document.pdf --strings --metadata
```

### Save report to file:
```bash
python3 steganalyze.py image.png --output report.txt
```

---

## Modules

| Flag | Module | What it detects |
|------|--------|-----------------|
| `--lsb` | LSB Analysis | Chi-square test on LSB planes, extracts LSB-encoded messages |
| `--binary` | Binary/Hex | File entropy, byte frequency, embedded file signatures, hex dumps |
| `--metadata` | Metadata | EXIF via exiftool, JPEG segment map, PNG chunk analysis |
| `--pixels` | Pixel Analysis | Per-channel stats, bit-plane entropy, palette anomalies |
| `--eof` | EOF Trailer | Data appended after JPEG/PNG/GIF/PDF end markers |
| `--strings` | Strings | Extracts ASCII/Unicode, flags URLs, IPs, passwords, Base64, CTF flags |

### Additional options:
```
--strings-min N    Minimum string length (default: 4)
--no-banner        Suppress the ASCII banner
--output FILE      Save output to file
```

---

## What it detects

- **LSB steganography** — hidden messages encoded in least significant bits
- **Appended data** — content after JPEG `FFD9`, PNG `IEND`, GIF `3B`, PDF `%%EOF`
- **Embedded files** — JPEG/PNG/ZIP/PDF signatures hidden inside other files
- **Metadata secrets** — comments, XMP, GPS coords, author info in EXIF/chunks
- **Suspicious strings** — passwords, tokens, flags, Base64, URLs, emails
- **Polyglot files** — files valid as multiple formats simultaneously
- **Extension mismatches** — files disguised with wrong extension
- **High entropy regions** — indicating encryption or compression hiding data
- **Palette steganography** — near-identical color pairs in indexed images

---

## Example output (LSB detection)

```
[+] LSB (LEAST SIGNIFICANT BIT) ANALYSIS
  Image Mode:    RGB
  Image Size:    100 × 100 pixels

── LSB Bit Extraction (first 200 bits → ASCII attempt)
  Raw LSB bytes (hex)   464c41477b68696464656e5f696e5f706978656c737d
  Printable attempt     FLAG{hidden_in_pixels_lsb_steg}

[!] LSB data is >70% printable ASCII — may contain hidden text!
```

---

## Supported Formats

PNG, JPEG, GIF, BMP, TIFF, PDF, ZIP, WAV/AVI (RIFF), MP3, and any binary file for string/binary analysis.
