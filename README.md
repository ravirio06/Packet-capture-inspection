# Read a Supplied Packet Capture — HTTP & DNS Inspection

**Live Report & Annotated Screenshots:** https://ravirio06.github.io/Packet-capture-inspection/  
**Repository:** https://github.com/ravirio06/Packet-capture-inspection

> Inspects a synthetic HTTP/DNS packet capture ([capture/synthetic_http_dns.pcap](capture/synthetic_http_dns.pcap)) built strictly with safe dummy RFC 5737 test IP addresses (`192.0.2.10`, `198.51.100.2`, `198.51.100.25`) and the placeholder `.example` hostname (`training.lab.example`).

---

## Pass Checklist Coverage

1. **Open the capture:** Parsed all 4 synthetic frames from `capture/synthetic_http_dns.pcap` using [pcap_inspector.py](pcap_inspector.py).
2. **Use `http` filter and identify method and path:**
   - **Method:** `GET`
   - **Path:** `/modules/everyday-security`
   - **Host:** `training.lab.example` (Frame 3, cleartext TCP port 80)
3. **Use `dns` filter and identify the requested training name:**
   - **Requested Training Name:** `training.lab.example` (Frames 1 & 2, cleartext UDP port 53, resolving to `198.51.100.25`)
4. **Annotated screenshots & encryption impact:** Included below (`docs/assets/http_filter_annotated.png` and `docs/assets/dns_filter_annotated.png`), explaining that **encrypted traffic can hide these fields**.

---

## Annotated Screenshots

### 1. HTTP Filter (`http`) — Method & Path Identified
![HTTP filter showing Method GET and Path /modules/everyday-security](docs/assets/http_filter_annotated.png)

### 2. DNS Filter (`dns`) — Requested Training Name Identified
![DNS filter showing Query Name training.lab.example](docs/assets/dns_filter_annotated.png)

---

## How Encrypted Traffic Hides These Fields

Because this capture uses unencrypted HTTP (TCP port `80`) and standard cleartext DNS (UDP port `53`), any passive observer inspecting the capture sees the HTTP method (`GET`), request path (`/modules/everyday-security`), headers, and queried domain (`training.lab.example`).

When traffic is **encrypted**, these fields are protected:
- **HTTPS (HTTP over TLS):** Encrypts the entire HTTP request and response payload, hiding the HTTP **method**, **URL path**, query parameters, headers, and JSON body from packet capture inspection.
- **DNS over HTTPS (DoH) / DNS over TLS (DoT):** Wraps DNS queries inside encrypted TLS tunnels, preventing cleartext inspection of the queried **training hostname** (`training.lab.example`) on the wire.

---

## Reproducing Locally

```bash
python build_synthetic_pcap.py
python pcap_inspector.py
python -m unittest discover -s tests -v
```
