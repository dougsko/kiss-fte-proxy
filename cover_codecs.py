#!/usr/bin/env python3
"""
FTE-only cover-protocol codecs for kiss-fte-proxy.

Every KISS-framed chunk's payload is encoded into a cover message using
observation-based FTE vocabulary (from samples/*.json).  Sequencing metadata
(part index, total parts, total length) is carried *inside the cover message
itself* so the payload handed to ``encode`` is always the raw chunk with
no internal framing header.

This keeps all codecs symmetric and lets ``RotatingCoverCodec`` alternate
cover protocols per frame without any prefix byte: the receiver identifies
the protocol from the cover text itself (HTTP starts with "GET", Telnet
contains an IAC 0xFF byte, BBS matches a narrator signature).

All codecs always use FTE observation-based encoding.  There is no non-FTE
fallback — FTE is always enabled.
"""

from abc import ABC, abstractmethod
import math, base64, re, os

# ---------------------------------------------------------------------------
# FTE vocabulary loader
# ---------------------------------------------------------------------------
_VOCAB = None
_VOCAB_PATH = None


def _load_fte_vocab(path=None):
    """Lazy-load the observation-based FTE vocabulary."""
    global _VOCAB, _VOCAB_PATH
    if _VOCAB is not None and _VOCAB_PATH == path:
        return _VOCAB
    if path is None:
        path = os.path.join(os.path.dirname(__file__), "samples", "vocab_all.json")
    try:
        from tools.fte_vocab import FteVocab
        _VOCAB = FteVocab(path)
        _VOCAB_PATH = path
    except Exception as exc:
        print(f"[cover_codecs] FTE vocab not available: {exc}", flush=True)
        _VOCAB = None
    return _VOCAB


# ---------------------------------------------------------------------------
# Base class
# ---------------------------------------------------------------------------

class CoverCodec(ABC):
    """Abstract base for all FTE cover-protocol codecs."""

    name: str = "base"

    @abstractmethod
    def max_payload_bytes(self) -> int:
        """Maximum payload bytes per single cover message (FTE capacity)."""
        pass

    @abstractmethod
    def encode(self, data: bytes, part_idx: int, total_parts: int,
               total_len: int = None) -> str:
        """Encode *data* (a raw chunk) into a cover-message string using FTE."""
        pass

    @abstractmethod
    def decode(self, cover_text: str) -> bytes:
        """Reverse of *encode*; return the raw payload bytes."""
        pass

    def decode_meta(self, cover_text: str):
        """Return (payload, part_idx, total_parts, total_len)."""
        return self.decode(cover_text), 0, 1, None


# ===========================================================================
# HTTP cover codec (FTE-only)
# ===========================================================================

class HttpCoverCodec(CoverCodec):
    name = "http"

    # Field -> HTTP header name mapping. None = special handling.
    _FIELD_TO_HEADER = {
        "http.target": None,
        "http.query_key": None,
        "http.query_value": None,
        "http.header_value.host": "Host",
        "http.header_value.user-agent": "User-Agent",
        "http.header_value.accept": "Accept",
        "http.header_value.accept-encoding": "Accept-Encoding",
        "http.header_value.connection": "Connection",
        "http.header_value.accept-language": "Accept-Language",
        "http.header_value.keep-alive": "Keep-Alive",
        "http.header_value.referer": "Referer",
        "http.header_value.cache-control": "Cache-Control",
        # Additional header fields
        "http.header_value.content-type": "Content-Type",
        "http.header_value.content-length": "Content-Length",
        "http.header_value.etag": "ETag",
        "http.header_value.last-modified": "Last-Modified",
        "http.header_value.x-slogan": "X-Slogan",
        "http.header_value.accept-charset": "Accept-Charset",
        "http.header_value.server": "Server",
        "http.header_value.location": "Location",
        "http.header_value.date": "Date",
    }

    # Header names that are Cookie-specific (key=value pair)
    _COOKIE_FIELDS = {"http.query_key", "http.query_value"}

    def __init__(self, max_cover_msg: int = 200):
        vocab = _load_fte_vocab()
        self._fte = vocab if vocab else None
        if self._fte:
            self._capacity_bits = self._fte.capacity_bits(self._fte._HTTP_FIELDS)
            self._capacity_bytes = self._fte.capacity_bytes(self._fte._HTTP_FIELDS)
        else:
            self._capacity_bits = 400
            self._capacity_bytes = 50
        self.header_overhead = 0

    def max_payload_bytes(self) -> int:
        return self._capacity_bytes

    @staticmethod
    def _default_val(field: str) -> str:
        """Return a plausible default value for a field."""
        defaults = {
            "http.target": "/",
            "http.query_key": "key_0",
            "http.query_value": "val_0",
            "http.header_value.host": "127.0.0.1",
            "http.header_value.user-agent": "Mozilla/5.0",
            "http.header_value.accept": "text/html",
            "http.header_value.accept-encoding": "gzip, deflate",
            "http.header_value.connection": "keep-alive",
            "http.header_value.accept-language": "en-US,en;q=0.5",
            "http.header_value.keep-alive": "300",
            "http.header_value.referer": "http://example.com/",
            "http.header_value.cache-control": "no-cache",
        }
        return defaults.get(field, "")

    def encode(self, data: bytes, part_idx: int, total_parts: int,
               total_len: int = None) -> str:
        cap = self.max_payload_bytes()
        payload = data[:cap] if len(data) > cap else data

        encoded_fields = self._fte.encode_with_fields(payload, self._fte._HTTP_FIELDS)

        target = encoded_fields.get("http.target", self._default_val("http.target"))
        if not target.startswith("/"):
            target = "/" + target

        qk = encoded_fields.get("http.query_key", self._default_val("http.query_key"))
        qv = encoded_fields.get("http.query_value", self._default_val("http.query_value"))

        lines = [f"GET {target} HTTP/1.1"]
        lines.append(f"Cookie: {qk}={qv}")

        # Add header fields from encoded_fields
        for field in self._fte._HTTP_FIELDS:
            if field in self._COOKIE_FIELDS:
                continue  # already handled via Cookie line
            if field in encoded_fields:
                hdr = self._FIELD_TO_HEADER.get(field)
                if hdr:
                    lines.append(f"{hdr}: {encoded_fields[field]}")

        lines.append("")
        return "\r\n".join(lines) + "\r\n"

    def decode(self, cover_text: str) -> bytes:
        encoded = {}

        # Parse request line
        m = re.match(r"GET\s+(\S+)\s+HTTP/", cover_text)
        if m:
            encoded["http.target"] = m.group(1)

        # Parse Cookie header
        m = re.search(r"Cookie:\s*([^\r\n]+)", cover_text)
        if m:
            cookie = m.group(1).strip()
            if "=" in cookie:
                k, v = cookie.split("=", 1)
                encoded["http.query_key"] = k.strip()
                encoded["http.query_value"] = v.strip()

        # Parse all header fields generically
        for field, hdr in self._FIELD_TO_HEADER.items():
            if hdr:
                pattern = re.compile(rf"{re.escape(hdr)}:\s*([^\r\n]+)", re.IGNORECASE)
                m = pattern.search(cover_text)
                if m:
                    encoded[field] = m.group(1).strip()

        # Also parse any extra Cookie lines for extra key/value if present
        # (handle case where encode put extra Cookie-like lines - though encode now
        # only puts one Cookie line, decode is defensive)
        for m in re.finditer(r"Cookie:\s*([^\r\n]+)", cover_text):
            cookie = m.group(1).strip()
            if "=" in cookie:
                k, v = cookie.split("=", 1)
                # Only set if not already set from the first Cookie line
                if "http.query_key" not in encoded:
                    encoded["http.query_key"] = k.strip()
                    encoded["http.query_value"] = v.strip()

        return self._fte.decode_with_fields(encoded, self._fte._HTTP_FIELDS)


# ===========================================================================
# Telnet cover codec (FTE-only)
# ===========================================================================

class TelnetCoverCodec(CoverCodec):
    name = "telnet"

    def __init__(self, max_cover_msg: int = 200):
        vocab = _load_fte_vocab()
        self._fte = vocab if vocab else None
        if self._fte:
            self._capacity_bits = self._fte.capacity_bits(self._fte._TELNET_FIELDS)
            self._capacity_bytes = self._fte.capacity_bytes(self._fte._TELNET_FIELDS)
        else:
            self._capacity_bits = 400
            self._capacity_bytes = 1
        self.header_overhead = 0

    def max_payload_bytes(self) -> int:
        return self._capacity_bytes

    def encode(self, data: bytes, part_idx: int, total_parts: int,
               total_len: int = None) -> str:
        cap = self.max_payload_bytes()
        payload = data[:cap] if len(data) > cap else data

        encoded_fields = self._fte.encode_with_fields(payload, self._fte._TELNET_FIELDS)

        lines = []
        for i, fname in enumerate(self._fte._TELNET_FIELDS):
            val = encoded_fields.get(fname, self._fte._fields[fname][0] if self._fte and fname in self._fte._fields else "")
            lines.append(f"\u00ff {fname} {val}")

        return "\r\n".join(lines) + "\r\n"

    def decode(self, cover_text: str) -> bytes:
        encoded = {}

        lines = cover_text.split("\r\n")

        for line in lines:
            line = line.strip()
            if not line:
                continue
            if line[0] == "\u00ff":
                line = line[1:].lstrip()
            parts = line.split(" ", 1)
            if len(parts) == 2:
                key, val = parts
                encoded[key] = val

        return self._fte.decode_with_fields(encoded, self._fte._TELNET_FIELDS)


# ===========================================================================
# BBS cover codec (FTE-only)
# ===========================================================================

class BBSCoverCodec(CoverCodec):
    name = "bbs"

    def __init__(self, max_cover_msg: int = 200, src_call: str = "BBS-1", dst_call: str = "BBS-1"):
        from bbs_narrators import create_narrator_from_env
        self._narrator = create_narrator_from_env(src_call, dst_call)
        self._src_call = src_call
        self._dst_call = dst_call

        vocab_path = os.path.join(os.path.dirname(__file__), "samples", "bbs_vocab.json")
        from tools.fte_vocab import FteVocab
        self._bbs_vocab = FteVocab(vocab_path)
        self._capacity_bits = self._bbs_vocab.capacity_bits(self._bbs_vocab._BBS_FIELDS)
        self._capacity_bytes = self._bbs_vocab.capacity_bytes(self._bbs_vocab._BBS_FIELDS)
        self.header_overhead = 0

    def max_payload_bytes(self) -> int:
        return self._capacity_bytes

    def encode(self, data: bytes, part_idx: int, total_parts: int,
               total_len: int = None) -> str:
        cap = self.max_payload_bytes()
        payload = data[:cap] if len(data) > cap else data

        encoded_fields = self._bbs_vocab.encode_with_fields(payload, self._bbs_vocab._BBS_FIELDS)

        cmd = encoded_fields.get("bbs.command", "FILES")
        filename = encoded_fields.get("bbs.filename", "SYSUPD01.ZIP")
        file_crc = encoded_fields.get("bbs.file_crc", "0000")
        block_crc = encoded_fields.get("bbs.block_crc", "0000")
        status = encoded_fields.get("bbs.status", "7PLUS extraction complete - file saved")
        dst_call = encoded_fields.get("bbs.dst_call", self._dst_call)

        part = part_idx + 1
        total = total_parts if total_parts > 1 else 1

        size_field = f"{total_len:05d}" if total_len is not None else "00512"

        lines = [
            cmd,
            f" go_7+. {part:02d} of {total:02d} {filename} {size_field} {file_crc}",
            "M" + base64.b64encode(payload).decode("ascii"),
            status,
            f" stop_7+. ({file_crc}/{block_crc})",
            f"de {dst_call}>",
        ]
        return "\r".join(lines) + "\r"

    def decode(self, cover_text: str) -> bytes:
        encoded = {}

        lines = cover_text.split("\r")
        if lines:
            encoded["bbs.command"] = lines[0].strip()

        for line in lines:
            m = re.match(r" go_7\+\.\s+(\d+)\s+of\s+(\d+)\s+(\S+)\s+\d+\s+([0-9A-F]{4})", line)
            if m:
                encoded["bbs.filename"] = m.group(3)
                encoded["bbs.file_crc"] = m.group(4)
                break

        for line in lines:
            if line.startswith("***"):
                encoded["bbs.status"] = line.strip()
                break
            if "extraction complete" in line:
                encoded["bbs.status"] = "7PLUS extraction complete - file saved"
                break

        for line in lines:
            m = re.match(r" stop_7\+\.\s+\(([0-9A-F]{4})/([0-9A-F]{4})\)", line)
            if m:
                encoded["bbs.block_crc"] = m.group(2)
                break

        for line in lines:
            m = re.match(r"de (\S+)>$", line)
            if m:
                encoded["bbs.dst_call"] = m.group(1)
                break

        return self._bbs_vocab.decode_with_fields(encoded, self._bbs_vocab._BBS_FIELDS)


# ===========================================================================
# Rotating cover codec (FTE-only, alternates per frame)
# ===========================================================================

class RotatingCoverCodec(CoverCodec):
    """Alternate FTE cover protocols per frame.

    The protocol is identified on receive from the cover text itself, so no
    prefix byte is added to the payload (which would otherwise overflow the
    FTE-encoded payload).
    """

    name = "rotate"

    def __init__(self, max_cover_msg: int = 200):
        self._codecs = [
            HttpCoverCodec(max_cover_msg),
            TelnetCoverCodec(max_cover_msg),
            BBSCoverCodec(),
        ]

    def max_payload_bytes(self) -> int:
        return min(c.max_payload_bytes() for c in self._codecs)

    def encode(self, data: bytes, part_idx: int, total_parts: int,
               total_len: int = None) -> str:
        codec = self._codecs[part_idx % len(self._codecs)]
        return codec.encode(data, part_idx, total_parts, total_len)

    def decode(self, cover_text: str) -> bytes:
        # Identify protocol from cover text
        if cover_text.startswith("GET "):
            return self._codecs[0].decode(cover_text)
        if "\xff" in cover_text:
            return self._codecs[1].decode(cover_text)
        return self._codecs[2].decode(cover_text)


def get_codec(proto: str = "bbs", max_cover_msg: int = 200) -> CoverCodec:
    """Return the FTE-only cover codec for the given protocol name."""
    proto = proto.lower()
    if proto in ("http",):
        return HttpCoverCodec(max_cover_msg)
    if proto in ("telnet",):
        return TelnetCoverCodec(max_cover_msg)
    return BBSCoverCodec(max_cover_msg)
