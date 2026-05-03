#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════╗
║          STEGANALYZER — Hidden Data Inspector         ║
║   LSB · Binary · Metadata · Pixels · EOF · Strings   ║
╚═══════════════════════════════════════════════════════╝
"""

import os
import sys
import re
import struct
import hashlib
import binascii
import argparse
import subprocess
from pathlib import Path
from datetime import datetime


# ──────────────────────────────────────────────────────────
#  ANSI Terminal Colors (no external deps)
# ──────────────────────────────────────────────────────────
class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    MAGENTA = "\033[95m"
    WHITE   = "\033[97m"
    BLUE    = "\033[94m"
    BG_RED  = "\033[41m"
    BG_DARK = "\033[40m"

def banner():
    print(f"""
{C.CYAN}{C.BOLD}
 ███████╗████████╗███████╗ ██████╗  █████╗ ███╗   ██╗ █████╗ ██╗  ██╗   ██╗███████╗███████╗
 ██╔════╝╚══██╔══╝██╔════╝██╔════╝ ██╔══██╗████╗  ██║██╔══██╗██║  ╚██╗ ██╔╝╚══███╔╝██╔════╝
 ███████╗   ██║   █████╗  ██║  ███╗███████║██╔██╗ ██║███████║██║   ╚████╔╝   ███╔╝ █████╗  
 ╚════██║   ██║   ██╔══╝  ██║   ██║██╔══██║██║╚██╗██║██╔══██║██║    ╚██╔╝   ███╔╝  ██╔══╝  
 ███████║   ██║   ███████╗╚██████╔╝██║  ██║██║ ╚████║██║  ██║███████╗██║   ███████╗███████╗
 ╚══════╝   ╚═╝   ╚══════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚══════╝╚═╝   ╚══════╝╚══════╝
{C.RESET}{C.DIM}                          Hidden Data Forensics Tool  v1.0{C.RESET}
{C.YELLOW}         LSB  ·  Binary  ·  Metadata  ·  Pixels  ·  EOF Trailer  ·  Strings{C.RESET}
""")

def hdr(title, color=C.CYAN):
    w = 62
    print(f"\n{color}{C.BOLD}┌{'─'*w}┐")
    print(f"│  {'[+]'} {title:<{w-5}}│")
    print(f"└{'─'*w}┘{C.RESET}")

def info(msg):    print(f"  {C.GREEN}▸{C.RESET} {msg}")
def warn(msg):    print(f"  {C.YELLOW}⚠{C.RESET}  {C.YELLOW}{msg}{C.RESET}")
def alert(msg):   print(f"  {C.RED}{C.BOLD}[!]{C.RESET} {C.RED}{msg}{C.RESET}")
def subhdr(msg):  print(f"\n  {C.MAGENTA}{C.BOLD}── {msg}{C.RESET}")
def kv(k, v):     print(f"  {C.DIM}{k:<28}{C.RESET} {C.WHITE}{v}{C.RESET}")
def dim(msg):     print(f"  {C.DIM}{msg}{C.RESET}")


# ──────────────────────────────────────────────────────────
#  FILE SIGNATURES (Magic Bytes)
# ──────────────────────────────────────────────────────────
SIGNATURES = {
    b'\xFF\xD8\xFF':              'JPEG',
    b'\x89PNG\r\n\x1a\n':        'PNG',
    b'GIF87a':                   'GIF87a',
    b'GIF89a':                   'GIF89a',
    b'BM':                       'BMP',
    b'II*\x00':                  'TIFF (little-endian)',
    b'MM\x00*':                  'TIFF (big-endian)',
    b'RIFF':                     'RIFF (WAV/AVI)',
    b'%PDF':                     'PDF',
    b'PK\x03\x04':               'ZIP/DOCX/XLSX',
    b'\x1f\x8b':                 'GZIP',
    b'7z\xBC\xAF\x27\x1C':      '7-ZIP',
    b'Rar!':                     'RAR',
    b'\x00\x00\x00\x20ftyp':     'MP4',
    b'OggS':                     'OGG',
    b'fLaC':                     'FLAC',
    b'ID3':                      'MP3 (ID3)',
    b'\xFF\xFB':                 'MP3',
}

EOF_MARKERS = {
    'JPEG':   b'\xFF\xD9',
    'PNG':    b'IEND\xaeB`\x82',
    'GIF':    b'\x3B',
    'PDF':    b'%%EOF',
    'ZIP':    b'PK\x05\x06',
}

EMBEDDED_SIGS = {
    b'\xFF\xD8\xFF': 'Embedded JPEG',
    b'\x89PNG':      'Embedded PNG',
    b'PK\x03\x04':  'Embedded ZIP',
    b'%PDF':         'Embedded PDF',
    b'GIF8':         'Embedded GIF',
    b'Rar!':         'Embedded RAR',
    b'\x1f\x8b':    'Embedded GZIP',
    b'7z\xBC':       'Embedded 7ZIP',
}


# ──────────────────────────────────────────────────────────
#  MODULE 1 — FILE INFO & MAGIC BYTES
# ──────────────────────────────────────────────────────────
def analyze_file_info(path: Path, data: bytes):
    hdr("FILE INFORMATION & MAGIC BYTES")

    stat = path.stat()
    kv("File", str(path))
    kv("Size", f"{stat.st_size:,} bytes ({stat.st_size / 1024:.2f} KB)")
    kv("Modified", datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S'))
    kv("MD5", hashlib.md5(data).hexdigest())
    kv("SHA1", hashlib.sha1(data).hexdigest())
    kv("SHA256", hashlib.sha256(data).hexdigest())

    # Detect format
    detected = "Unknown"
    for sig, name in SIGNATURES.items():
        if data[:len(sig)] == sig:
            detected = name
            break
    kv("Detected Format", detected)

    # Extension check
    ext = path.suffix.lower()
    ext_map = {'.jpg': 'JPEG', '.jpeg': 'JPEG', '.png': 'PNG', '.gif': 'GIF87a',
               '.bmp': 'BMP', '.tif': 'TIFF (little-endian)', '.pdf': 'PDF'}
    declared = ext_map.get(ext, ext.upper().lstrip('.'))
    if declared and declared not in detected and detected != 'Unknown':
        alert(f"Extension mismatch! Extension says '{declared}' but magic bytes say '{detected}'")
    else:
        info(f"Extension matches detected format: {detected}")

    # Hex dump of first 32 bytes
    subhdr("First 32 bytes (hex dump)")
    hexdump(data[:32], 0)


# ──────────────────────────────────────────────────────────
#  MODULE 2 — METADATA EXTRACTION
# ──────────────────────────────────────────────────────────
def analyze_metadata(path: Path, data: bytes):
    hdr("METADATA ANALYSIS")

    # Try exiftool
    try:
        result = subprocess.run(['exiftool', str(path)],
                                capture_output=True, text=True, timeout=10)
        if result.returncode == 0 and result.stdout.strip():
            subhdr("ExifTool Output")
            suspicious_fields = ['gps', 'location', 'serial', 'owner', 'author',
                                  'creator', 'comment', 'description', 'software',
                                  'artist', 'copyright', 'usercomment', 'makernote']
            for line in result.stdout.strip().split('\n'):
                if ':' in line:
                    k, _, v = line.partition(':')
                    k, v = k.strip(), v.strip()
                    flag = any(s in k.lower() for s in suspicious_fields)
                    if flag:
                        warn(f"{k:<35} {v}")
                    else:
                        kv(k, v[:80] + ('…' if len(v) > 80 else ''))
        else:
            warn("exiftool not available or returned no data")
    except FileNotFoundError:
        warn("exiftool not installed — skipping (install: apt install exiftool)")
    except Exception as e:
        warn(f"exiftool error: {e}")

    # Manual JPEG EXIF parse
    if data[:3] == b'\xFF\xD8\xFF':
        _parse_jpeg_metadata(data)

    # PNG chunks
    if data[:8] == b'\x89PNG\r\n\x1a\n':
        _parse_png_chunks(data)


def _parse_jpeg_metadata(data: bytes):
    subhdr("JPEG Segment Map")
    i = 0
    while i < len(data) - 1:
        if data[i] != 0xFF:
            break
        marker = data[i+1]
        if marker in (0x00, 0xFF):
            i += 1
            continue
        if marker == 0xD8:
            info(f"  Offset 0x{i:06X} — SOI (Start of Image)")
            i += 2
            continue
        if marker == 0xD9:
            info(f"  Offset 0x{i:06X} — EOI (End of Image)")
            break
        if marker == 0xDA:
            info(f"  Offset 0x{i:06X} — SOS (Start of Scan / Image Data)")
            break
        if i + 3 >= len(data):
            break
        length = struct.unpack('>H', data[i+2:i+4])[0]
        seg_names = {
            0xE0: 'APP0 (JFIF)', 0xE1: 'APP1 (EXIF/XMP)', 0xE2: 'APP2',
            0xDB: 'DQT (Quant Table)', 0xC0: 'SOF0 (Baseline DCT)',
            0xC4: 'DHT (Huffman Table)', 0xFE: 'COM (Comment)',
        }
        name = seg_names.get(marker, f'Marker 0xFF{marker:02X}')
        info(f"  Offset 0x{i:06X} — {name:<28} length={length}")

        # Extract comment segments
        if marker == 0xFE:
            comment = data[i+4:i+2+length].decode('latin-1', errors='replace')
            warn(f"    COMMENT: {comment!r}")

        # XMP in APP1
        if marker == 0xE1 and b'http://ns.adobe.com/xap' in data[i+4:i+2+length]:
            warn("    XMP metadata detected in APP1!")

        i += 2 + length


def _parse_png_chunks(data: bytes):
    subhdr("PNG Chunk Map")
    i = 8  # skip PNG signature
    while i < len(data) - 8:
        length = struct.unpack('>I', data[i:i+4])[0]
        chunk_type = data[i+4:i+8].decode('ascii', errors='replace')
        crc = data[i+8+length:i+12+length]

        suspicious = chunk_type in ('tEXt', 'zTXt', 'iTXt', 'eXIf', 'sPLT', 'hIST', 'pHYs')
        line = f"  Chunk '{chunk_type}' — length={length:,}  crc={crc.hex()}"
        if suspicious:
            warn(line + " ← may contain hidden data")
            if chunk_type in ('tEXt', 'zTXt', 'iTXt') and length < 4096:
                chunk_data = data[i+8:i+8+length]
                try:
                    text = chunk_data.decode('latin-1', errors='replace')
                    warn(f"    Content: {text[:200]!r}")
                except:
                    pass
        else:
            info(line)

        i += 12 + length


# ──────────────────────────────────────────────────────────
#  MODULE 3 — LSB STEGANOGRAPHY DETECTION
# ──────────────────────────────────────────────────────────
def analyze_lsb(path: Path, data: bytes):
    hdr("LSB (LEAST SIGNIFICANT BIT) ANALYSIS")

    try:
        from PIL import Image
        import numpy as np
    except ImportError:
        warn("Pillow/numpy not installed — skipping pixel analysis")
        return

    try:
        from PIL import Image
        img = Image.open(path)
    except Exception as e:
        warn(f"Cannot open as image: {e}")
        return

    mode = img.mode
    kv("Image Mode", mode)
    kv("Image Size", f"{img.width} × {img.height} pixels")
    kv("Total Pixels", f"{img.width * img.height:,}")

    if mode not in ('RGB', 'RGBA', 'L', 'P'):
        warn(f"Mode '{mode}' may not support standard LSB embedding")

    import numpy as np
    arr = np.array(img.convert('RGB'))

    # Extract LSB plane for each channel
    channels = ['Red', 'Green', 'Blue']
    subhdr("LSB Plane Statistics (Chi-Square Randomness Test)")

    suspicious_channels = []
    for idx, ch in enumerate(channels):
        channel = arr[:, :, idx]
        lsb_plane = channel & 1  # extract LSBs
        ones  = int(np.sum(lsb_plane))
        zeros = lsb_plane.size - ones
        total = lsb_plane.size
        ratio = ones / total

        # Chi-square test: random LSBs should be ~50% ones
        expected = total / 2
        chi2 = ((ones - expected)**2 + (zeros - expected)**2) / expected
        p_approx = "~0" if chi2 > 20 else ("high" if chi2 < 4 else "medium")

        suspicious = abs(ratio - 0.5) < 0.02  # suspiciously close to 50/50
        indicator = f"{C.RED}[SUSPICIOUS — near-random]{C.RESET}" if suspicious else ""
        info(f"  {ch} channel: {ones:,}/{total:,} ones ({ratio:.4f}) | χ²={chi2:.2f} p={p_approx} {indicator}")
        if suspicious:
            suspicious_channels.append(ch)

    if suspicious_channels:
        alert(f"Channels with suspiciously uniform LSB distribution: {', '.join(suspicious_channels)}")
        alert("This pattern is consistent with LSB steganography!")
    else:
        info("LSB distribution appears natural (no LSB steganography strongly indicated)")

    # Try to extract LSB message
    subhdr("LSB Bit Extraction (first 200 bits → ASCII attempt)")
    bits = []
    flat = arr.reshape(-1, 3)
    for pixel in flat[:200]:
        for ch in pixel:
            bits.append(ch & 1)

    chars = []
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for b in bits[i:i+8]:
            byte = (byte << 1) | b
        chars.append(byte)

    raw_bytes = bytes(chars)
    printable = ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw_bytes)
    kv("Raw LSB bytes (hex)", raw_bytes.hex())
    kv("Printable attempt", printable)

    # Check if it looks like a real message
    printable_count = sum(1 for b in raw_bytes if 32 <= b < 127)
    if printable_count / len(raw_bytes) > 0.7:
        alert("LSB data is >70% printable ASCII — may contain hidden text!")


# ──────────────────────────────────────────────────────────
#  MODULE 4 — BINARY / HEX ANALYSIS
# ──────────────────────────────────────────────────────────
def analyze_binary(path: Path, data: bytes):
    hdr("BINARY & HEX ANALYSIS")

    subhdr("Entropy Analysis")
    entropy = _calc_entropy(data)
    kv("File Entropy", f"{entropy:.4f} bits/byte")
    if entropy > 7.8:
        alert("Very high entropy (>7.8) — may indicate encryption or compression hiding data")
    elif entropy > 7.0:
        warn("High entropy — file may contain compressed/encrypted sections")
    else:
        info("Entropy within expected range")

    # Byte frequency distribution
    subhdr("Byte Frequency — Top 10 most common")
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    top10 = sorted(freq.items(), key=lambda x: -x[1])[:10]
    for byte_val, count in top10:
        bar = '█' * int(count / len(data) * 80)
        info(f"  0x{byte_val:02X} ({chr(byte_val) if 32 <= byte_val < 127 else '·'})  {count:>8,}  {bar}")

    # Null byte analysis
    null_count = data.count(b'\x00')
    null_pct = null_count / len(data) * 100
    kv("Null bytes (0x00)", f"{null_count:,} ({null_pct:.2f}%)")
    if null_pct > 30:
        warn("High null byte percentage — may indicate sparse data or padding")

    # Hex dump sections
    subhdr("Hex Dump — First 64 bytes")
    hexdump(data[:64], 0)

    subhdr(f"Hex Dump — Last 64 bytes (offset 0x{max(0, len(data)-64):08X})")
    hexdump(data[-64:], max(0, len(data) - 64))

    # Look for embedded file signatures in middle of file
    subhdr("Embedded File Signature Scan")
    found_any = False
    for sig, name in EMBEDDED_SIGS.items():
        positions = []
        start = 0
        while True:
            pos = data.find(sig, start)
            if pos == -1:
                break
            if pos > 0:  # skip position 0 (that's the main file)
                positions.append(pos)
            start = pos + 1
        if positions:
            found_any = True
            for pos in positions:
                alert(f"{name} signature found at offset 0x{pos:08X} ({pos:,})")
            hexdump(data[positions[0]:positions[0]+16], positions[0])

    if not found_any:
        info("No embedded file signatures found")


def _calc_entropy(data: bytes) -> float:
    import math
    if not data:
        return 0.0
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    total = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / total
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


# ──────────────────────────────────────────────────────────
#  MODULE 5 — EOF TRAILER DETECTION
# ──────────────────────────────────────────────────────────
def analyze_eof(path: Path, data: bytes):
    hdr("EOF TRAILER & APPENDED DATA ANALYSIS")

    file_type = "Unknown"
    eof_marker = None
    eof_pos = -1

    for sig, name in SIGNATURES.items():
        if data[:len(sig)] == sig:
            file_type = name
            break

    # Find the real EOF for known formats
    if 'JPEG' in file_type:
        eof_marker = b'\xFF\xD9'
        pos = data.rfind(eof_marker)
        if pos != -1:
            eof_pos = pos + len(eof_marker)
    elif 'PNG' in file_type:
        eof_marker = b'IEND\xaeB`\x82'
        pos = data.rfind(eof_marker)
        if pos != -1:
            eof_pos = pos + len(eof_marker)
    elif 'GIF' in file_type:
        # GIF trailer is 0x3B
        eof_marker = b'\x3B'
        # Find last segment
        pos = data.rfind(b'\x3B')
        if pos != -1:
            eof_pos = pos + 1
    elif 'PDF' in file_type:
        pos = data.rfind(b'%%EOF')
        if pos != -1:
            eof_pos = pos + 5
            # PDF may have extra newline
            while eof_pos < len(data) and data[eof_pos:eof_pos+1] in (b'\r', b'\n'):
                eof_pos += 1

    kv("Detected Format", file_type)

    if eof_pos == -1:
        warn("Could not determine EOF marker for this format")
        kv("File Size", f"{len(data):,} bytes")
    else:
        trailer_size = len(data) - eof_pos
        kv("Format EOF Marker Found At", f"0x{eof_pos-1:08X} ({eof_pos-1:,})")
        kv("Total File Size", f"{len(data):,} bytes")
        kv("Trailer Size", f"{trailer_size:,} bytes")

        if trailer_size > 0:
            alert(f"DATA APPENDED AFTER EOF! {trailer_size:,} bytes of extra data detected!")
            trailer = data[eof_pos:]

            # Entropy of trailer
            t_entropy = _calc_entropy(trailer)
            kv("Trailer Entropy", f"{t_entropy:.4f}")

            # Check if trailer is another file
            for sig, name in EMBEDDED_SIGS.items():
                if trailer[:len(sig)] == sig:
                    alert(f"Trailer begins with {name} signature!")

            # Try to decode as text
            try:
                text = trailer.decode('utf-8')
                warn(f"Trailer decodes as UTF-8 text: {text[:300]!r}")
            except:
                try:
                    text = trailer.decode('latin-1')
                    printable = ''.join(c for c in text if c.isprintable())
                    if len(printable) / len(text) > 0.6:
                        warn(f"Trailer contains printable Latin-1 text: {printable[:300]!r}")
                except:
                    pass

            # Hex dump the trailer
            subhdr("Trailer Hex Dump")
            hexdump(trailer[:min(128, len(trailer))], eof_pos)

        else:
            info("No data appended after EOF marker — file appears clean")

    # Also scan for multiple occurrences of EOF marker (polyglot files)
    if eof_marker:
        positions = []
        start = 0
        while True:
            pos = data.find(eof_marker, start)
            if pos == -1:
                break
            positions.append(pos)
            start = pos + 1
        if len(positions) > 1:
            warn(f"Multiple EOF markers found ({len(positions)}x) — possible polyglot file!")
            for p in positions:
                info(f"  EOF marker at offset 0x{p:08X}")


# ──────────────────────────────────────────────────────────
#  MODULE 6 — STRING EXTRACTION
# ──────────────────────────────────────────────────────────
def analyze_strings(path: Path, data: bytes, min_len: int = 4):
    hdr(f"STRING EXTRACTION (min length: {min_len})")

    # Extract ASCII strings
    ascii_pattern = re.compile(b'[ -~]{' + str(min_len).encode() + b',}')
    ascii_strings = ascii_pattern.findall(data)

    # Extract Unicode (UTF-16 LE) strings
    unicode_pattern = re.compile(b'(?:[\x20-\x7E]\x00){' + str(min_len).encode() + b',}')
    unicode_strings = unicode_pattern.findall(data)

    subhdr(f"ASCII Strings Found: {len(ascii_strings)}")

    # Categorize strings
    urls       = []
    ips        = []
    emails     = []
    b64_like   = []
    suspicious = []
    passwords  = []
    flags      = []
    generic    = []

    url_re   = re.compile(rb'https?://[^\s\x00]{6,}')
    ip_re    = re.compile(rb'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    email_re = re.compile(rb'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
    b64_re   = re.compile(rb'[A-Za-z0-9+/]{20,}={0,2}')
    flag_re  = re.compile(rb'(?:FLAG|CTF|flag|ctf|key|Key)\{[^}]{1,100}\}')
    pass_re  = re.compile(rb'(?i)(?:password|passwd|secret|token|apikey|api_key|private)[^\n\r\x00]{0,50}')

    for s in ascii_strings:
        if url_re.search(s):       urls.append(s)
        elif ip_re.search(s):      ips.append(s)
        elif email_re.search(s):   emails.append(s)
        elif flag_re.search(s):    flags.append(s)
        elif pass_re.search(s):    passwords.append(s)
        elif b64_re.match(s) and len(s) > 30: b64_like.append(s)
        else:                      generic.append(s)

    def print_category(name, items, color=C.WHITE, limit=20):
        if items:
            subhdr(f"{name} ({len(items)})")
            for item in items[:limit]:
                decoded = item.decode('latin-1', errors='replace')
                print(f"    {color}{decoded}{C.RESET}")
            if len(items) > limit:
                dim(f"    ... and {len(items) - limit} more")

    if flags:
        subhdr(f"FLAGS / HIDDEN KEYS ({len(flags)})")
        for f in flags:
            alert(f.decode('latin-1'))

    print_category("URLs Detected", urls, C.CYAN)
    print_category("IP Addresses", ips, C.YELLOW)
    print_category("Email Addresses", emails, C.YELLOW)
    print_category("Password-like Strings", passwords, C.RED)
    print_category("Base64-like Strings", b64_like, C.MAGENTA)
    print_category("Other Strings (sample)", generic[:30], C.WHITE, 30)

    # Unicode
    if unicode_strings:
        subhdr(f"Unicode (UTF-16 LE) Strings: {len(unicode_strings)}")
        for us in unicode_strings[:10]:
            try:
                decoded = us.decode('utf-16-le', errors='replace')
                info(decoded)
            except:
                pass


# ──────────────────────────────────────────────────────────
#  MODULE 7 — PIXEL ANALYSIS
# ──────────────────────────────────────────────────────────
def analyze_pixels(path: Path, data: bytes):
    hdr("PIXEL-LEVEL ANALYSIS")

    try:
        from PIL import Image
        import numpy as np
    except ImportError:
        warn("Pillow/numpy not installed — skipping pixel analysis")
        return

    try:
        img = Image.open(path)
    except Exception as e:
        warn(f"Cannot open as image: {e}")
        return

    import numpy as np

    arr = np.array(img.convert('RGB'))
    kv("Shape", f"{arr.shape} (H×W×C)")

    # Channel statistics
    subhdr("Per-Channel Statistics")
    channels = ['Red', 'Green', 'Blue']
    for i, ch in enumerate(channels):
        plane = arr[:, :, i]
        info(f"  {ch}: min={plane.min()}  max={plane.max()}  mean={plane.mean():.2f}  std={plane.std():.2f}")

    # Check for single-value planes (can indicate data hiding)
    subhdr("Anomaly Detection")
    for i, ch in enumerate(channels):
        plane = arr[:, :, i]
        unique = len(np.unique(plane))
        if unique < 10:
            alert(f"{ch} channel has only {unique} unique values — unusual!")
        elif unique == 256:
            info(f"{ch} channel: full value range (256 unique values)")
        else:
            info(f"{ch} channel: {unique} unique values")

    # Compare LSB planes visually
    subhdr("LSB Plane Uniformity Test")
    for i, ch in enumerate(channels):
        lsb = arr[:, :, i] & 1
        mean = lsb.mean()
        if abs(mean - 0.5) < 0.02:
            alert(f"{ch} LSB plane: mean={mean:.4f} (near 0.5 — suspicious uniformity)")
        else:
            info(f"{ch} LSB plane: mean={mean:.4f} (natural variation)")

    # Bit plane analysis (MSB to LSB)
    subhdr("Bit-Plane Entropy (Red channel)")
    r = arr[:, :, 0]
    for bit in range(7, -1, -1):
        plane = (r >> bit) & 1
        # Simple entropy calc on the plane
        ones = int(plane.sum())
        total = plane.size
        p1 = ones / total if total > 0 else 0
        p0 = 1 - p1
        import math
        h = 0
        if p0 > 0: h -= p0 * math.log2(p0)
        if p1 > 0: h -= p1 * math.log2(p1)

        bar = '▓' * int(h * 20)
        flag = f" {C.RED}← suspicious{C.RESET}" if (bit < 3 and h > 0.98) else ""
        info(f"  Bit {bit} ({'MSB' if bit==7 else 'LSB' if bit==0 else f'  {bit}'})  H={h:.4f}  {bar}{flag}")

    # Palette / indexed color analysis
    if img.mode == 'P':
        subhdr("Palette (Indexed Color) Analysis")
        palette = img.getpalette()
        if palette:
            kv("Palette Size", "256 colors")
            # Look for slightly off-by-one colors (common steganography in palette images)
            n_similar = 0
            for j in range(0, 768 - 3, 3):
                c1 = palette[j:j+3]
                c2 = palette[j+3:j+6]
                if c1 and c2 and abs(c1[0]-c2[0]) <= 1 and abs(c1[1]-c2[1]) <= 1 and abs(c1[2]-c2[2]) <= 1:
                    n_similar += 1
            if n_similar > 50:
                alert(f"{n_similar} near-identical adjacent palette entries — palette steganography possible!")


# ──────────────────────────────────────────────────────────
#  HELPER — HEX DUMP
# ──────────────────────────────────────────────────────────
def hexdump(data: bytes, base_offset: int = 0):
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        hex_part  = ' '.join(f'{b:02X}' for b in chunk)
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print(f"  {C.DIM}0x{base_offset+i:08X}{C.RESET}  "
              f"{C.BLUE}{hex_part:<47}{C.RESET}  "
              f"{C.GREEN}│{ascii_part:<16}│{C.RESET}")


# ──────────────────────────────────────────────────────────
#  REPORT SUMMARY
# ──────────────────────────────────────────────────────────
def print_summary(findings: list):
    print(f"\n{C.BOLD}{C.YELLOW}{'═'*64}{C.RESET}")
    print(f"{C.BOLD}{C.YELLOW}  ANALYSIS SUMMARY{C.RESET}")
    print(f"{C.BOLD}{C.YELLOW}{'═'*64}{C.RESET}\n")

    if not findings:
        print(f"  {C.GREEN}✔ No strong steganographic indicators detected.{C.RESET}\n")
    else:
        for finding in findings:
            print(f"  {C.RED}■{C.RESET} {finding}")
        print(f"\n  {C.RED}{C.BOLD}Total suspicious indicators: {len(findings)}{C.RESET}")
    print()


# ──────────────────────────────────────────────────────────
#  MAIN CLI
# ──────────────────────────────────────────────────────────
def parse_args():
    parser = argparse.ArgumentParser(
        prog='steganalyze',
        description='Steganalysis CLI — detect hidden data in files',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Modules:
  --all          Run all analysis modules (default)
  --lsb          Least Significant Bit analysis
  --binary       Binary / hex dump / entropy analysis
  --metadata     EXIF / chunk / segment metadata
  --pixels       Per-channel pixel statistics
  --eof          EOF trailer / appended data detection
  --strings      String extraction and categorization

Examples:
  python3 steganalyze.py image.png
  python3 steganalyze.py image.jpg --lsb --eof
  python3 steganalyze.py secret.jpg --all --strings-min 6
  python3 steganalyze.py file.png --output report.txt
        """
    )
    parser.add_argument('file', help='Target file to analyze')
    parser.add_argument('--all',        action='store_true', default=False)
    parser.add_argument('--lsb',        action='store_true')
    parser.add_argument('--binary',     action='store_true')
    parser.add_argument('--metadata',   action='store_true')
    parser.add_argument('--pixels',     action='store_true')
    parser.add_argument('--eof',        action='store_true')
    parser.add_argument('--strings',    action='store_true')
    parser.add_argument('--strings-min', type=int, default=4, metavar='N',
                        help='Minimum string length for extraction (default: 4)')
    parser.add_argument('--output', '-o', metavar='FILE',
                        help='Save output to file')
    parser.add_argument('--no-banner',  action='store_true', help='Suppress banner')
    return parser.parse_args()


def main():
    args = parse_args()

    # If no module selected, run all
    run_all = args.all or not any([
        args.lsb, args.binary, args.metadata,
        args.pixels, args.eof, args.strings
    ])

    # Redirect output if requested
    if args.output:
        import io
        original_stdout = sys.stdout
        sys.stdout = io.TextIOWrapper(
            open(args.output, 'wb'), encoding='utf-8', errors='replace'
        )

    # Load file
    path = Path(args.file)
    if not path.exists():
        print(f"Error: File not found: {path}", file=sys.stderr)
        sys.exit(1)

    try:
        data = path.read_bytes()
    except PermissionError:
        print(f"Error: Permission denied: {path}", file=sys.stderr)
        sys.exit(1)

    if not args.no_banner:
        banner()

    print(f"{C.BOLD}  Analyzing: {C.CYAN}{path}{C.RESET}")
    print(f"  {C.DIM}Started at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{C.RESET}")

    # Always show file info
    analyze_file_info(path, data)

    if run_all or args.metadata:
        analyze_metadata(path, data)

    if run_all or args.lsb:
        analyze_lsb(path, data)

    if run_all or args.binary:
        analyze_binary(path, data)

    if run_all or args.eof:
        analyze_eof(path, data)

    if run_all or args.strings:
        analyze_strings(path, data, min_len=args.strings_min)

    if run_all or args.pixels:
        analyze_pixels(path, data)

    print(f"\n{C.DIM}{'─'*64}")
    print(f"  Analysis complete. {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{C.RESET}\n")

    if args.output:
        sys.stdout.close()
        sys.stdout = original_stdout
        print(f"[+] Report saved to: {args.output}")


if __name__ == '__main__':
    main()
