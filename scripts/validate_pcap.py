"""Sanity-check a classic pcap: headers parse, IPv4 header and TCP/UDP checksums are valid."""
import struct
import sys
from collections import Counter


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def validate(path):
    data = open(path, "rb").read()
    magic, = struct.unpack("<I", data[:4])
    assert magic == 0xA1B2C3D4, "not a little-endian classic pcap"
    off, n, bad, protos, last = 24, 0, 0, Counter(), 0.0
    while off < len(data):
        sec, usec, incl, orig = struct.unpack("<IIII", data[off:off + 16])
        ts = sec + usec / 1e6
        assert ts >= last, f"frame {n} out of order"
        last = ts
        frame = data[off + 16:off + 16 + incl]
        off += 16 + incl
        n += 1
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack("!H", ip[2:4])[0]
        if csum(ip[:ihl]) != 0:
            bad += 1
        proto, src, dst = ip[9], ip[12:16], ip[16:20]
        seg = ip[ihl:total]
        pseudo = src + dst + struct.pack("!BBH", 0, proto, len(seg))
        if csum(pseudo + seg) not in (0, 0xFFFF) and not (proto == 17 and seg[6:8] == b"\0\0"):
            bad += 1
        protos[{6: "tcp", 17: "udp"}.get(proto, str(proto))] += 1
    return n, bad, protos


if __name__ == "__main__":
    n, bad, protos = validate(sys.argv[1])
    print(f"{n} frames, {bad} bad checksums, {dict(protos)}")
    sys.exit(1 if bad else 0)
