"""Generate a valid libpcap synthetic HTTP + DNS capture using safe RFC 5737 / .example values."""

from __future__ import annotations

import ipaddress
import pathlib
import struct

PCAP_MAGIC = 0xA1B2C3D4
ETH_TYPE_IPV4 = 0x0800
PROTO_TCP = 6
PROTO_UDP = 17


def ipv4_checksum(header: bytes) -> int:
    """Compute standard 16-bit IPv4 header checksum."""
    if len(header) % 2:
        header += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(header) // 2), header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def encode_dns_name(domain: str) -> bytes:
    """Encode a domain string in DNS wire-format length-prefixed labels."""
    parts = [p.encode("ascii") for p in domain.strip(".").split(".")]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def build_dns_query(txid: int, domain: str) -> bytes:
    """Build a minimal valid DNS A-record query payload."""
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = encode_dns_name(domain) + struct.pack("!HH", 1, 1)
    return header + question


def build_dns_response(txid: int, domain: str, resolved_ip: str) -> bytes:
    """Build a minimal valid DNS A-record response payload."""
    header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    question = encode_dns_name(domain) + struct.pack("!HH", 1, 1)
    answer = b"\xC0\x0C" + struct.pack("!HHIH", 1, 1, 300, 4) + ipaddress.IPv4Address(resolved_ip).packed
    return header + question + answer


def wrap_udp_ipv4_eth(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    """Wrap payload in Ethernet II + IPv4 + UDP headers."""
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", sport, dport, udp_len, 0)
    total_len = 20 + udp_len
    ip_no_cksum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 0x1001, 0x4000, 64, PROTO_UDP, 0,
        ipaddress.IPv4Address(src_ip).packed,
        ipaddress.IPv4Address(dst_ip).packed,
    )
    cksum = ipv4_checksum(ip_no_cksum)
    ip_hdr = ip_no_cksum[:10] + struct.pack("!H", cksum) + ip_no_cksum[12:]
    eth_hdr = struct.pack("!6s6sH", b"\x02\x00\x00\x00\x00\x02", b"\x02\x00\x00\x00\x00\x01", ETH_TYPE_IPV4)
    return eth_hdr + ip_hdr + udp_hdr + payload


def wrap_tcp_ipv4_eth(src_ip: str, dst_ip: str, sport: int, dport: int, seq: int, ack: int, payload: bytes) -> bytes:
    """Wrap payload in Ethernet II + IPv4 + minimal 20-byte TCP PSH/ACK header."""
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, 0x18, 65535, 0, 0)
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_no_cksum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 0x2002, 0x4000, 64, PROTO_TCP, 0,
        ipaddress.IPv4Address(src_ip).packed,
        ipaddress.IPv4Address(dst_ip).packed,
    )
    cksum = ipv4_checksum(ip_no_cksum)
    ip_hdr = ip_no_cksum[:10] + struct.pack("!H", cksum) + ip_no_cksum[12:]
    eth_hdr = struct.pack("!6s6sH", b"\x02\x00\x00\x00\x00\x03", b"\x02\x00\x00\x00\x00\x01", ETH_TYPE_IPV4)
    return eth_hdr + ip_hdr + tcp_hdr + payload


def write_synthetic_pcap(out_path: pathlib.Path) -> None:
    """Create a 4-packet synthetic HTTP + DNS libpcap capture."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    client_ip = "192.0.2.10"
    dns_ip = "198.51.100.2"
    web_ip = "198.51.100.25"
    training_domain = "training.lab.example"

    http_req = (
        b"GET /modules/everyday-security HTTP/1.1\r\n"
        b"Host: training.lab.example\r\n"
        b"User-Agent: SyntheticLabClient/1.0\r\n"
        b"Accept: application/json\r\n\r\n"
    )
    http_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 42\r\n\r\n"
        b'{"module":"everyday-security","ok":true}\n'
    )

    frames = [
        (1700000000, 10000, wrap_udp_ipv4_eth(client_ip, dns_ip, 53120, 53, build_dns_query(0x4A12, training_domain))),
        (1700000000, 24000, wrap_udp_ipv4_eth(dns_ip, client_ip, 53, 53120, build_dns_response(0x4A12, training_domain, web_ip))),
        (1700000000, 48000, wrap_tcp_ipv4_eth(client_ip, web_ip, 54210, 80, 1001, 5001, http_req)),
        (1700000000, 62000, wrap_tcp_ipv4_eth(web_ip, client_ip, 80, 54210, 5001, 1001 + len(http_req), http_resp)),
    ]

    global_hdr = struct.pack("<IHHIIII", PCAP_MAGIC, 2, 4, 0, 0, 65535, 1)
    with out_path.open("wb") as fh:
        fh.write(global_hdr)
        for ts_sec, ts_usec, frame in frames:
            fh.write(struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame)))
            fh.write(frame)


if __name__ == "__main__":
    target = pathlib.Path(__file__).parent / "capture" / "synthetic_http_dns.pcap"
    write_synthetic_pcap(target)
    print(f"Generated valid libpcap capture at {target} ({target.stat().st_size} bytes)")
