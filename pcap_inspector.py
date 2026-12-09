"""Inspect synthetic libpcap HTTP and DNS packets using Python standard library."""

from __future__ import annotations

import ipaddress
import pathlib
import struct
from dataclasses import dataclass

PCAP_MAGIC_LE = 0xA1B2C3D4


@dataclass(frozen=True)
class ParsedPacket:
    """Normalized packet metadata extracted from Ethernet/IPv4/UDP/TCP capture."""

    index: int
    timestamp_offset_ms: float
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int
    dst_port: int
    length: int
    info: str
    dns_query_name: str | None = None
    http_method: str | None = None
    http_path: str | None = None
    http_host: str | None = None


def decode_dns_qname(payload: bytes, offset: int = 12) -> str:
    """Decode a DNS question QNAME starting after the 12-byte DNS header."""
    labels: list[str] = []
    pos = offset
    while pos < len(payload):
        length = payload[pos]
        pos += 1
        if length == 0:
            break
        labels.append(payload[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
    return ".".join(labels)


def inspect_pcap(pcap_path: pathlib.Path) -> list[ParsedPacket]:
    """Read a standard little-endian libpcap capture and parse DNS & HTTP packets."""
    raw = pcap_path.read_bytes()
    magic = struct.unpack_from("<I", raw, 0)[0]
    if magic != PCAP_MAGIC_LE:
        raise ValueError(f"Unsupported pcap magic: {magic:#x}")

    offset = 24
    packets: list[ParsedPacket] = []
    base_ts: float | None = None
    idx = 0

    while offset + 16 <= len(raw):
        ts_sec, ts_usec, incl_len, _ = struct.unpack_from("<IIII", raw, offset)
        offset += 16
        frame = raw[offset : offset + incl_len]
        offset += incl_len
        idx += 1

        ts = ts_sec + ts_usec / 1_000_000.0
        if base_ts is None:
            base_ts = ts
        rel_ms = round((ts - base_ts) * 1000.0, 2)

        eth_type = struct.unpack_from("!H", frame, 12)[0]
        if eth_type != 0x0800:
            continue

        ip_start = 14
        ihl = (frame[ip_start] & 0x0F) * 4
        ip_proto = frame[ip_start + 9]
        src_ip = str(ipaddress.IPv4Address(frame[ip_start + 12 : ip_start + 16]))
        dst_ip = str(ipaddress.IPv4Address(frame[ip_start + 16 : ip_start + 20]))
        l4 = ip_start + ihl

        if ip_proto == 17:
            sport, dport = struct.unpack_from("!HH", frame, l4)
            app = frame[l4 + 8 :]
            qname = decode_dns_qname(app) if (sport == 53 or dport == 53) and len(app) > 12 else None
            flags = struct.unpack_from("!H", app, 2)[0] if len(app) >= 4 else 0
            is_resp = bool(flags & 0x8000)
            info = f"Standard query {'response' if is_resp else 'query'} A {qname}" if qname else "UDP"
            packets.append(ParsedPacket(idx, rel_ms, src_ip, dst_ip, "DNS" if qname else "UDP", sport, dport, incl_len, info, dns_query_name=qname))

        elif ip_proto == 6:
            sport, dport = struct.unpack_from("!HH", frame, l4)
            data_offset = ((frame[l4 + 12] >> 4) & 0xF) * 4
            app = frame[l4 + data_offset :]
            text = app.decode("utf-8", errors="replace")
            first_line = text.split("\r\n", 1)[0] if text else ""
            if first_line.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ")):
                parts = first_line.split(" ")
                method = parts[0]
                path = parts[1] if len(parts) > 1 else "/"
                host = None
                for line in text.split("\r\n")[1:]:
                    if line.lower().startswith("host:"):
                        host = line.split(":", 1)[1].strip()
                        break
                packets.append(ParsedPacket(idx, rel_ms, src_ip, dst_ip, "HTTP", sport, dport, incl_len, first_line, http_method=method, http_path=path, http_host=host))
            elif first_line.startswith("HTTP/"):
                packets.append(ParsedPacket(idx, rel_ms, src_ip, dst_ip, "HTTP", sport, dport, incl_len, first_line))
            else:
                packets.append(ParsedPacket(idx, rel_ms, src_ip, dst_ip, "TCP", sport, dport, incl_len, "TCP segment"))

    return packets


def filter_packets(packets: list[ParsedPacket], display_filter: str) -> list[ParsedPacket]:
    """Filter packets mimicking Wireshark 'http' and 'dns' display filters."""
    flt = display_filter.strip().lower()
    if flt == "http":
        return [p for p in packets if p.protocol == "HTTP"]
    if flt == "dns":
        return [p for p in packets if p.protocol == "DNS"]
    return packets


def main() -> None:
    pcap = pathlib.Path(__file__).parent / "capture" / "synthetic_http_dns.pcap"
    packets = inspect_pcap(pcap)
    print(f"=== Packet Capture Inspection: {pcap.name} ({len(packets)} frames) ===\n")

    print("[Filter: http]")
    for pkt in filter_packets(packets, "http"):
        print(f"  No.{pkt.index} | {pkt.src_ip}:{pkt.src_port} -> {pkt.dst_ip}:{pkt.dst_port} | {pkt.info}")
        if pkt.http_method:
            print(f"    -> Method: {pkt.http_method} | Path: {pkt.http_path} | Host: {pkt.http_host}")

    print("\n[Filter: dns]")
    for pkt in filter_packets(packets, "dns"):
        print(f"  No.{pkt.index} | {pkt.src_ip}:{pkt.src_port} -> {pkt.dst_ip}:{pkt.dst_port} | {pkt.info}")
        if pkt.dns_query_name:
            print(f"    -> Requested Training Name: {pkt.dns_query_name}")


if __name__ == "__main__":
    main()
