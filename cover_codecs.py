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

    _HOSTS = [
        "www.ethereal.com", "pagead2.googlesyndication.com",
        "cerberus", "www.wireshark.org:8080", "127.0.0.1",
    ]
    _UAS = [
        "Mozilla/5.0 (Windows; U; Windows NT 5.1; en-US; rv:1.6) Gecko/20040113",
        "Mozilla/5.0 (X11; U; Linux ppc; rv:1.7.3) Gecko/20041004 Firefox/0.10.1",
        "curl/7.46.0",
        "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:59.0) Gecko/20100101 Firefox/59.0",
    ]
    _ACCEPTS = [
        "text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,",
        "*/*",
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    ]
    _ACCEPT_ENCODINGS = ["gzip,deflate", "chunked, gzip", "gzip, deflate"]
    _CONNECTIONS = ["keep-alive", "Keep-Alive", "close"]
    _TARGETS = [
        "/", "/download.html", "/test/ethereal.html", "/foo",
        "/my/path?path=foobar", "/my/foobar", "/?path=g:h",
        "/b/c/d;p?q&path=g:h", "/b/c/d;p?q&path=./g", "/b/c/d;p?q&path=?y",
        "/b/c/d;p?q&path=g?y", "/b/c/g", "/b/c/d;p?q&path=./g", "/b/c/g/",
        "/b/c/d;p?q&path=/g", "/g",
        "/b/c/d;p?q&path=//g", "/b/c/d;p?q&path=?y",
        "/b/c/d;p?q&path=g?y", "/b/c/d;p?q&path=", "/b/c/d;p?q&path=;x",
        "/b/c/d;p?q&path=g;x", "/b/c/d;p?q&path=g;x?y",
    ]
    _QUERY_KEYS = sorted([
        "path", "q", "y", "client", "random", "lmt", "format", "output",
        "url", "color_bg", "color_text", "color_link", "color_url", "color_border",
    ])
    _QUERY_VALUES = sorted([
        "foo", "foobar", "g:h", "g", "./g", "g/", "//g", "?y",
        "g?y", "g;x", "g;x?y", ";x", "",
        "ca-pub-2309191948673629", "1084443430285", "1082467020",
        "468x60_as", "html", "FFFFFF", "333333", "000000", "666633",
    ])

    def encode(self, data: bytes, part_idx: int, total_parts: int,
               total_len: int = None) -> str:
        cap = self.max_payload_bytes()
        payload = data[:cap] if len(data) > cap else data

        encoded_fields = self._fte.encode_with_fields(payload, self._fte._HTTP_FIELDS)

        target = encoded_fields.get("http.target", self._TARGETS[0])

        headers = {
            "Host": encoded_fields.get("http.header_value.host", self._HOSTS[0]),
            "User-Agent": encoded_fields.get("http.header_value.user-agent", self._UAS[0]),
            "Accept": encoded_fields.get("http.header_value.accept", self._ACCEPTS[0]),
            "Accept-Encoding": encoded_fields.get("http.header_value.accept-encoding", self._ACCEPT_ENCODINGS[0]),
            "Connection": encoded_fields.get("http.header_value.connection", self._CONNECTIONS[0]),
        }
        for field, default_val in [
            ("http.header_value.accept-language", "en-US,en;q=0.5"),
            ("http.header_value.keep-alive", "300"),
            ("http.header_value.referer", "http://www.ethereal.com/development.html"),
            ("http.header_value.cache-control", "max-age=0, no-cache, no-store"),
        ]:
            val = encoded_fields.get(field)
            if val is not None:
                hdr_name = field.split(".", 2)[2].replace("_", "-").title()
                headers[hdr_name] = val

        query_key = encoded_fields.get("http.query_key", self._QUERY_KEYS[0])
        query_val = encoded_fields.get("http.query_value", self._QUERY_VALUES[0])

        if not target.startswith("/"):
            target = "/" + target
        lines = [f"GET {target} HTTP/1.1"]
        lines.append(f"Cookie: {query_key}={query_val}")
        for name, val in headers.items():
            lines.append(f"{name}: {val}")
        lines.append("")
        return "\r\n".join(lines) + "\r\n"

    def decode(self, cover_text: str) -> bytes:
        encoded = {}

        m = re.match(r"GET\s+(\S+)\s+HTTP/", cover_text)
        if m:
            encoded["http.target"] = m.group(1)

        m = re.search(r"Host:\s*([^\r\n]+)", cover_text)
        if m:
            encoded["http.header_value.host"] = m.group(1).strip()

        m = re.search(r"User-Agent:\s*([^\r\n]+)", cover_text)
        if m:
            encoded["http.header_value.user-agent"] = m.group(1).strip()

        m = re.search(r"Accept:\s*([^\r\n]+)", cover_text)
        if m:
            encoded["http.header_value.accept"] = m.group(1).strip()

        m = re.search(r"Accept-Encoding:\s*([^\r\n]+)", cover_text)
        if m:
            encoded["http.header_value.accept-encoding"] = m.group(1).strip()

        m = re.search(r"Connection:\s*([^\r\n]+)", cover_text)
        if m:
            encoded["http.header_value.connection"] = m.group(1).strip()

        target = encoded.get("http.target", self._TARGETS[0])

        headers = {
            "Host": encoded.get("http.header_value.host", self._HOSTS[0]),
            "User-Agent": encoded.get("http.header_value.user-agent", self._UAS[0]),
            "Accept": encoded.get("http.header_value.accept", self._ACCEPTS[0]),
            "Accept-Encoding": encoded.get("http.header_value.accept-encoding", self._ACCEPT_ENCODINGS[0]),
            "Connection": encoded.get("http.header_value.connection", self._CONNECTIONS[0]),
        }
        for field, default_val in [
            ("http.header_value.accept-language", "en-US,en;q=0.5"),
            ("http.header_value.keep-alive", "300"),
            ("http.header_value.referer", "http://www.ethereal.com/development.html"),
            ("http.header_value.cache-control", "max-age=0, no-cache, no-store"),
        ]:
            val = encoded.get(field)
            if val is not None:
                hdr_name = field.split(".", 2)[2].replace("_", "-").title()
                headers[hdr_name] = val

        query_key = encoded.get("http.query_key")
        query_val = encoded.get("http.query_value")

        if not target.startswith("/"):
            target = "/" + target
        lines = [f"GET {target} HTTP/1.1"]
        lines.append(f"Cookie: {query_key}={query_val}")
        for name, val in headers.items():
            lines.append(f"{name}: {val}")
        lines.append("")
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

        cmd = encoded_fields.get("telnet.command", "\xff\xfb\x01")
        opt = encoded_fields.get("telnet.option", "\xff")
        will = encoded_fields.get("telnet.will", "\x01")
        wont = encoded_fields.get("telnet.wont", "\x00")

        lines = [cmd + opt + will + wont]
        payload_b64 = base64.b64encode(payload).decode("ascii")
        telnet_data = b"\xfb\x01" + payload
        lines.append(base64.b64encode(telnet_data).decode("ascii"))
        if total_parts > 1 or total_len is not None:
            _len = f";len={total_len}" if total_len is not None else ""
            lines.append(f"X-Next: {part_idx + 1}/{total_parts}{_len}")
        lines.append("")
        return "\r\n".join(lines) + "\r\n"

    def decode(self, cover_text: str) -> bytes:
        encoded = {}

        if "\r\n" in cover_text:
            lines = cover_text.split("\r\n")
        else:
            lines = [cover_text]

        first = lines[0] if lines else ""

        # Telnet decode: look for base64 payload on the last line
        if len(lines) > 1:
            try:
                return base64.b64decode(lines[-1])
            except Exception:
                return b""
        return b""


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
