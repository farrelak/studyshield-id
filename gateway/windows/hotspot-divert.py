#!/usr/bin/env python3
"""
StudyShield Windows Mobile Hotspot Kernel Packet Interceptor (WinDivert / pydivert)

Intercepts traffic for Windows Mobile Hotspot clients (192.168.137.2 - 192.168.137.254):
  1. Layer.NETWORK:
     - Captures inbound UDP/53 DNS queries from hotspot clients to 192.168.137.1 BEFORE
       Windows ICS (SharedAccess) handles them.
     - Always sinkholes captive probe hosts to 192.168.137.1 (TTL=1) so port 80 handles
       both approved (200/204) and unapproved/revoked (302 -> /portal) states with zero
       stale DNS cache.
     - Forges DNS sinkhole answers (192.168.137.1, TTL=2) for blocked domains, NXDOMAIN
       for DoH/Private Relay canaries, and empty NOERROR for SVCB/HTTPS (type 64/65) so
       browsers do not cache QUIC h3 / ECH hints.
     - Snoops outbound DNS replies from 192.168.137.1:53: dynamically adds walled-garden
       CDN IPs, maps resolved IPs -> domains, and clamps DNS TTLs to 5 seconds.
  2. Layer.NETWORK_FORWARD (bidirectional):
     - Blocks forwarded IPv6 so hotspot clients cannot bypass IPv4 rules.
     - Inspects TLS ClientHello SNI (:443) and HTTP Host headers (:80) so cached DNS IPs
       from 4G/5G or prior sessions are still caught immediately.
     - Actively injects forged TCP RST packets (and HTTP 302 redirects on port 80) when a
       client MAC is unapproved/revoked or when a domain/stream becomes blocked, cutting
       open web/video connections in milliseconds instead of waiting for TCP timeouts.
"""

import ipaddress
import json
import os
import random
import re
import signal
import socket
import struct
import sys
import threading
import time

PORTAL_DEFAULT_URL = "https://studyshield-id.netlify.app"
UNFILTERED_DNS_SERVERS = ("1.1.1.1", "8.8.8.8")
TYPO_SCHEME_PREFIX_RE = re.compile(r"^https?\.(?=[a-z0-9-]+\.[a-z]{2,})", re.IGNORECASE)

CAPTIVE_PROBE_HOSTS = {
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "clients3.google.com",
    "clients1.google.com",
    "connectivitycheck.android.com",
    "connect.rom.miui.com",
    "connectivitycheck.platform.hicloud.com",
    "www.msftconnecttest.com",
    "www.msftncsi.com",
    "detectportal.firefox.com",
    "nmcheck.gnome.org",
}

DOH_CANARY_DOMAINS = {
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "mask-api.icloud.com",
    "dns.google",
    "dns.google.com",
    "dns64.dns.google",
    "cloudflare-dns.com",
    "chrome.cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "one.one.one.one",
    "security.cloudflare-dns.com",
    "family.cloudflare-dns.com",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.opendns.com",
    "dns.adguard-dns.com",
    "dns.adguard.com",
    "doh.cleanbrowsing.org",
    "dns.alidns.com",
    "doh.pub",
}

WALLED_GARDEN_HOSTS = {
    "studyshield-id.netlify.app",
    "szcrgwpuxbbsaejtucvi.supabase.co",
    "cdn.jsdelivr.net",
    "dns.nextdns.io",
    "api.nextdns.io",
}

COMPANION_DOMAINS = {
    "tiktok.com": [
        "tiktokv.com",
        "tiktokcdn.com",
        "tiktokcdn-us.com",
        "byteoversea.com",
        "ibytedtos.com",
        "ibyteimg.com",
        "musical.ly",
    ],
    "netflix.com": [
        "netflix.net",
        "nflxvideo.net",
        "nflxso.net",
        "nflxext.com",
        "nflximg.net",
        "nflximg.com",
    ],
    "youtube.com": ["youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com", "youtubei.googleapis.com"],
    "instagram.com": ["cdninstagram.com"],
    "facebook.com": ["fbcdn.net", "fbsbx.com", "m.me"],
    "x.com": ["twitter.com", "twimg.com", "t.co"],
    "twitter.com": ["x.com", "twimg.com", "t.co"],
    "discord.com": ["discordapp.com", "discord.gg", "discordapp.net", "discord.media"],
    "roblox.com": ["rbxcdn.com", "robloxlabs.com"],
    "steampowered.com": ["steamcommunity.com", "steamstatic.com", "steamcontent.com"],
    "spotify.com": ["scdn.co", "spotifycdn.com"],
}

DEFAULT_DOH_BLOCK_IPS = {
    "8.8.8.8", "8.8.4.4",
    "1.1.1.1", "1.0.0.1",
    "162.159.36.1", "162.159.46.1",
    "172.64.36.1", "172.64.36.2",
    "9.9.9.9", "149.112.112.112", "149.112.112.9",
    "208.67.222.222", "208.67.220.220", "208.67.222.2", "208.67.220.2",
    "104.16.248.249", "104.16.249.249",
    "94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141",
    "185.228.168.9", "185.228.169.9",
}

HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ")


def clean_host(raw: str) -> str:
    s = str(raw or "").lower().strip()
    if s.startswith("http://"):
        s = s[7:]
    elif s.startswith("https://"):
        s = s[8:]
    s = TYPO_SCHEME_PREFIX_RE.sub("", s)
    if s.startswith("www."):
        s = s[4:]
    for sep in ("/", "?", "#"):
        if sep in s:
            s = s.split(sep, 1)[0]
    s = s.split(":", 1)[0].rstrip(".").strip()
    return s


def get_canonical_service_domain(hostname: str) -> str:
    host = clean_host(hostname)
    if not host:
        return ""
    for primary in COMPANION_DOMAINS:
        if host == primary or host.endswith("." + primary):
            return primary
    for primary, companions in COMPANION_DOMAINS.items():
        for comp in companions:
            if host == comp or host.endswith("." + comp):
                return primary
    return host


def expand_with_companions(domains) -> set:
    out = set()
    for raw in domains or ():
        d = clean_host(raw)
        if not d:
            continue
        out.add(d)
        for extra in COMPANION_DOMAINS.get(d, ()):
            out.add(extra)
    return out


def matches_domain_set(hostname: str, domain_set: set) -> bool:
    host = clean_host(hostname)
    if not host or not domain_set:
        return False
    if host in domain_set:
        return True
    for d in domain_set:
        if d and host.endswith("." + d):
            return True
    return False


def is_hotspot_client_ip(ip: str, gateway_ip: str = "192.168.137.1") -> bool:
    return bool(ip and ip.startswith("192.168.137.") and ip != gateway_ip and not ip.endswith(".255"))


def parse_dns_query(buf: bytes):
    if not buf or len(buf) < 12:
        return None
    tx_id, flags, qdcount = struct.unpack("!HHH", buf[:6])
    if qdcount < 1:
        return None
    offset = 12
    labels = []
    steps = 0
    while offset < len(buf) and steps < 128:
        steps += 1
        length = buf[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) != 0 or offset + 1 + length > len(buf):
            return None
        labels.append(buf[offset + 1 : offset + 1 + length].decode("utf-8", errors="ignore"))
        offset += 1 + length
    if offset + 4 > len(buf):
        return None
    qtype, qclass = struct.unpack("!HH", buf[offset : offset + 4])
    return {
        "id": tx_id,
        "flags": flags,
        "qname": ".".join(labels).lower(),
        "qtype": qtype,
        "qclass": qclass,
        "question_end": offset + 4,
    }


def extract_ipv4_answers(buf: bytes, question_end: int):
    ips = []
    if not buf or len(buf) < max(12, question_end):
        return ips
    ancount = struct.unpack("!H", buf[6:8])[0]
    off = question_end
    for _ in range(ancount):
        if off >= len(buf):
            break
        steps = 0
        while off < len(buf) and steps < 128:
            steps += 1
            length = buf[off]
            if length == 0:
                off += 1
                break
            if (length & 0xC0) == 0xC0:
                off += 2
                break
            off += 1 + length
        if off + 10 > len(buf):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", buf[off : off + 10])
        off += 10
        if off + rdlen > len(buf):
            break
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(buf[off : off + 4]))
        off += rdlen
    return ips


def clamp_dns_ttls(buf: bytes, question_end: int, max_ttl: int = 5) -> bytes:
    if not buf or len(buf) < max(12, question_end):
        return buf
    ancount, nscount, arcount = struct.unpack("!HHH", buf[6:12])
    total_rrs = ancount + nscount + arcount
    if total_rrs == 0:
        return buf
    out = bytearray(buf)
    off = question_end
    modified = False
    for _ in range(total_rrs):
        if off >= len(out):
            break
        steps = 0
        while off < len(out) and steps < 128:
            steps += 1
            length = out[off]
            if length == 0:
                off += 1
                break
            if (length & 0xC0) == 0xC0:
                off += 2
                break
            off += 1 + length
        if off + 10 > len(out):
            break
        rtype, _rclass, ttl, rdlen = struct.unpack("!HHIH", out[off : off + 10])
        if rtype != 41 and ttl > max_ttl:
            struct.pack_into("!I", out, off + 4, max_ttl)
            modified = True
        off += 10 + rdlen
    return bytes(out) if modified else buf


def build_dns_sinkhole_reply(query_buf: bytes, parsed: dict, sinkhole_ip: str, ttl: int = 2) -> bytes:
    question = query_buf[12 : parsed["question_end"]]
    if parsed["qtype"] != 1:
        header = struct.pack("!HHHHHH", parsed["id"], 0x8180, 1, 0, 0, 0)
        return header + question
    header = struct.pack("!HHHHHH", parsed["id"], 0x8180, 1, 1, 0, 0)
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, ttl, 4) + socket.inet_aton(sinkhole_ip)
    return header + question + answer


def build_dns_nxdomain_reply(query_buf: bytes, parsed: dict) -> bytes:
    question = query_buf[12 : parsed["question_end"]]
    header = struct.pack("!HHHHHH", parsed["id"], 0x8183, 1, 0, 0, 0)
    return header + question


def rebuild_dns_query_from_reply(reply_buf: bytes, parsed: dict) -> bytes:
    question = reply_buf[12 : parsed["question_end"]]
    header = struct.pack("!HHHHHH", parsed["id"], 0x0100, 1, 0, 0, 0)
    return header + question


def resolve_unfiltered_dns(query_buf: bytes, parsed: dict, servers=UNFILTERED_DNS_SERVERS, timeout: float = 1.5, max_ttl: int = 5):
    """Forward a raw DNS query directly to unfiltered public DNS (1.1.1.1 / 8.8.8.8), bypassing Windows ICS/NextDNS lag."""
    for server_ip in servers:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            sock.sendto(query_buf, (server_ip, 53))
            reply, _ = sock.recvfrom(4096)
            if reply and len(reply) >= 12 and struct.unpack("!H", reply[:2])[0] == parsed["id"]:
                return clamp_dns_ttls(reply, parsed["question_end"], max_ttl=max_ttl)
        except Exception:
            continue
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    return None


def ones_complement_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_checksum(header: bytes) -> int:
    return ones_complement_checksum(header)


def build_ipv4_udp_packet(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytearray:
    udp_len = 8 + len(payload)
    total_len = 20 + udp_len
    ip_id = random.randint(1, 65534)
    ip_hdr_no_csum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ip_id,
        0x4000,
        64,
        17,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    csum = ipv4_checksum(ip_hdr_no_csum)
    ip_hdr = ip_hdr_no_csum[:10] + struct.pack("!H", csum) + ip_hdr_no_csum[12:]
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    return bytearray(ip_hdr + udp_hdr + payload)


def parse_ipv4_tcp(raw: bytes):
    if not raw or len(raw) < 40:
        return None
    if (raw[0] >> 4) != 4 or raw[9] != 6:
        return None
    ihl = (raw[0] & 0x0F) * 4
    if ihl < 20 or len(raw) < ihl + 20:
        return None
    total_len = min(len(raw), struct.unpack("!H", raw[2:4])[0])
    src_ip = socket.inet_ntoa(raw[12:16])
    dst_ip = socket.inet_ntoa(raw[16:20])
    src_port, dst_port, seq_num, ack_num, off_flags = struct.unpack("!HHIIH", raw[ihl : ihl + 14])
    tcp_hdr_len = ((off_flags >> 12) & 0x0F) * 4
    if tcp_hdr_len < 20 or total_len < ihl + tcp_hdr_len:
        return None
    flags = off_flags & 0x003F
    payload = raw[ihl + tcp_hdr_len : total_len]
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "seq_num": seq_num,
        "ack_num": ack_num,
        "flags": flags,
        "payload": payload,
    }


def build_ipv4_tcp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq_num: int,
    ack_num: int,
    flags: int,
    payload: bytes = b"",
) -> bytearray:
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    tcp_len = 20 + len(payload)
    total_len = 20 + tcp_len
    ip_id = random.randint(1, 65534)
    ip_hdr_no_csum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ip_id,
        0x4000,
        64,
        6,
        0,
        src_b,
        dst_b,
    )
    ip_csum = ipv4_checksum(ip_hdr_no_csum)
    ip_hdr = ip_hdr_no_csum[:10] + struct.pack("!H", ip_csum) + ip_hdr_no_csum[12:]

    off_flags = (5 << 12) | (flags & 0x003F)
    tcp_hdr_no_csum = struct.pack(
        "!HHIIHHHH",
        src_port,
        dst_port,
        seq_num & 0xFFFFFFFF,
        ack_num & 0xFFFFFFFF,
        off_flags,
        0,
        0,
        0,
    )
    pseudo = struct.pack("!4s4sBBH", src_b, dst_b, 0, 6, tcp_len)
    tcp_csum = ones_complement_checksum(pseudo + tcp_hdr_no_csum + payload)
    tcp_hdr = tcp_hdr_no_csum[:16] + struct.pack("!H", tcp_csum) + tcp_hdr_no_csum[18:]
    return bytearray(ip_hdr + tcp_hdr + payload)


def build_tcp_rst_for_sender(parsed_tcp: dict):
    if not parsed_tcp or (parsed_tcp["flags"] & 0x04):
        return None
    if parsed_tcp["flags"] & 0x10:
        seq = parsed_tcp["ack_num"]
        ack = 0
        flags = 0x04  # RST
    else:
        syn_inc = 1 if (parsed_tcp["flags"] & 0x02) else 0
        fin_inc = 1 if (parsed_tcp["flags"] & 0x01) else 0
        seq = 0
        ack = (parsed_tcp["seq_num"] + len(parsed_tcp["payload"]) + syn_inc + fin_inc) & 0xFFFFFFFF
        flags = 0x14  # RST | ACK
    return build_ipv4_tcp_packet(
        parsed_tcp["dst_ip"],
        parsed_tcp["src_ip"],
        parsed_tcp["dst_port"],
        parsed_tcp["src_port"],
        seq,
        ack,
        flags,
    )


def build_tcp_rst_for_receiver(parsed_tcp: dict):
    if not parsed_tcp or (parsed_tcp["flags"] & 0x04):
        return None
    return build_ipv4_tcp_packet(
        parsed_tcp["src_ip"],
        parsed_tcp["dst_ip"],
        parsed_tcp["src_port"],
        parsed_tcp["dst_port"],
        parsed_tcp["seq_num"],
        0,
        0x04,  # RST matching exact RCV.NXT
    )


def build_tcp_http_302_for_sender(parsed_tcp: dict, location_url: str):
    if not parsed_tcp or (parsed_tcp["flags"] & 0x04) or not (parsed_tcp["flags"] & 0x10):
        return None
    if not parsed_tcp["payload"]:
        return None
    http_resp = (
        f"HTTP/1.1 302 Found\r\n"
        f"Location: {location_url}\r\n"
        f"Cache-Control: no-store, no-cache, must-revalidate, max-age=0\r\n"
        f"Pragma: no-cache\r\n"
        f"Expires: 0\r\n"
        f"Connection: close\r\n"
        f"Content-Length: 0\r\n\r\n"
    ).encode("utf-8")
    seq = parsed_tcp["ack_num"]
    ack = (parsed_tcp["seq_num"] + len(parsed_tcp["payload"])) & 0xFFFFFFFF
    return build_ipv4_tcp_packet(
        parsed_tcp["dst_ip"],
        parsed_tcp["src_ip"],
        parsed_tcp["dst_port"],
        parsed_tcp["src_port"],
        seq,
        ack,
        0x19,  # FIN | PSH | ACK
        http_resp,
    )


def extract_tls_sni(payload: bytes):
    try:
        if not payload or len(payload) < 43:
            return None
        if payload[0] != 0x16 or payload[5] != 0x01:
            return None
        pos = 5 + 4 + 2 + 32  # record(5) + handshake(4) + client_version(2) + random(32)
        if pos >= len(payload):
            return None
        sid_len = payload[pos]
        pos += 1 + sid_len
        if pos + 2 > len(payload):
            return None
        cs_len = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 2 + cs_len
        if pos + 1 > len(payload):
            return None
        comp_len = payload[pos]
        pos += 1 + comp_len
        if pos + 2 > len(payload):
            return None
        ext_total = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 2
        end = min(len(payload), pos + ext_total)
        while pos + 4 <= end:
            ext_type, ext_len = struct.unpack("!HH", payload[pos : pos + 4])
            pos += 4
            if pos + ext_len > end:
                break
            if ext_type == 0x0000 and ext_len >= 5:
                list_len = struct.unpack("!H", payload[pos : pos + 2])[0]
                spos = pos + 2
                send = min(pos + ext_len, spos + list_len)
                while spos + 3 <= send:
                    name_type = payload[spos]
                    name_len = struct.unpack("!H", payload[spos + 1 : spos + 3])[0]
                    spos += 3
                    if spos + name_len > send:
                        break
                    if name_type == 0x00:
                        return payload[spos : spos + name_len].decode("ascii", errors="ignore").lower().strip(".")
                    spos += name_len
            pos += ext_len
    except Exception:
        return None
    return None


def extract_http_host(payload: bytes):
    if not payload or len(payload) < 12:
        return None
    if not any(payload.startswith(m) for m in HTTP_METHODS):
        return None
    head = payload[:2048].decode("latin-1", errors="ignore")
    for line in head.split("\r\n")[1:]:
        if not line:
            break
        if line[:5].lower() == "host:":
            host = line[5:].strip().split(":", 1)[0].lower().rstrip(".")
            return host or None
    return None


class PolicyState:
    def __init__(self, state_path: str):
        self.state_path = state_path
        self.lock = threading.RLock()
        self.last_mtime = -1.0
        self.gateway_ip = "192.168.137.1"
        self.portal_url = PORTAL_DEFAULT_URL
        self.port80_listening = True
        self.dns_only = False
        self.approved_ips = set()
        self.ip_to_mac = {}
        self.blocked_domains = set()
        self.allowed_domains = set()
        self.wg_exact_ips = {"192.168.137.1"}
        self.wg_networks = []
        self.dynamic_wg_ips = set()
        self.doh_block_ips = set(DEFAULT_DOH_BLOCK_IPS)
        self.ip_to_domains = {}
        self.tls_reassembly = {}

    def extract_tls_sni_for_flow(self, flow_key, payload: bytes):
        if not payload:
            return None
        sni = extract_tls_sni(payload)
        if sni:
            with self.lock:
                self.tls_reassembly.pop(flow_key, None)
            return sni

        now = time.monotonic()
        with self.lock:
            if len(payload) >= 6 and payload[0] == 0x16 and payload[5] == 0x01:
                expected = 5 + struct.unpack("!H", payload[3:5])[0]
                if len(payload) < expected <= 8192:
                    expired = [k for k, v in self.tls_reassembly.items() if now - v[2] > 5.0]
                    for k in expired:
                        self.tls_reassembly.pop(k, None)
                    if len(self.tls_reassembly) >= 512:
                        self.tls_reassembly.clear()
                    self.tls_reassembly[flow_key] = [bytearray(payload), min(expected, 4096), now]
                return None

            entry = self.tls_reassembly.get(flow_key)
            if not entry:
                return None
            if now - entry[2] > 5.0:
                self.tls_reassembly.pop(flow_key, None)
                return None
            cap_left = 4096 - len(entry[0])
            if cap_left > 0:
                entry[0].extend(payload[:cap_left])
            entry[2] = now
            buf_bytes = bytes(entry[0])
            sni = extract_tls_sni(buf_bytes)
            if sni:
                self.tls_reassembly.pop(flow_key, None)
                return sni
            if len(entry[0]) >= entry[1] or len(entry[0]) >= 4096:
                self.tls_reassembly.pop(flow_key, None)
            return None

    def load_dict(self, data: dict):
        gw = str(data.get("hotspotGatewayIp") or "192.168.137.1").strip()
        wg_exact = {gw}
        wg_nets = []
        for entry in data.get("walledGardenIps") or []:
            s = str(entry).strip()
            if not s or ":" in s:
                continue
            try:
                if "/" in s:
                    wg_nets.append(ipaddress.ip_network(s, strict=False))
                else:
                    ipaddress.ip_address(s)
                    wg_exact.add(s)
            except ValueError:
                continue
        raw_ip_mac = data.get("ipToMac") or {}
        ip_mac_map = {str(k).strip(): str(v).strip() for k, v in raw_ip_mac.items() if k and v}
        with self.lock:
            old_allowed = set(self.allowed_domains)
            new_blocked = expand_with_companions(data.get("blockedDomains") or [])
            new_allowed = expand_with_companions(data.get("allowedDomains") or [])
            newly_allowed = new_allowed - old_allowed

            self.gateway_ip = gw
            self.portal_url = str(data.get("portalUrl") or PORTAL_DEFAULT_URL).rstrip("/")
            self.port80_listening = bool(data.get("port80Listening", True))
            self.dns_only = bool(data.get("dnsOnly", False))
            self.approved_ips = set(str(x).strip() for x in (data.get("approvedIps") or []) if x)
            self.ip_to_mac = ip_mac_map
            self.blocked_domains = new_blocked
            self.allowed_domains = new_allowed
            self.wg_exact_ips = wg_exact
            self.wg_networks = wg_nets
            doh = data.get("dohBlockIps")
            if isinstance(doh, list) and doh:
                self.doh_block_ips = set(str(x).strip() for x in doh if x)

            # Purge cached IP->domain mappings for any newly unblocked domains (e.g. Netflix + CDNs)
            # so stale entries never RST subsequent TCP SYNs on shared or previously blocked IPs!
            if newly_allowed and self.ip_to_domains:
                stale_ips = []
                for ip, doms in list(self.ip_to_domains.items()):
                    if any(matches_domain_set(d, newly_allowed) for d in doms):
                        stale_ips.append(ip)
                for ip in stale_ips:
                    self.ip_to_domains.pop(ip, None)

    def reload_if_changed(self):
        if not self.state_path or not os.path.exists(self.state_path):
            return
        try:
            mtime = os.path.getmtime(self.state_path)
            if mtime == self.last_mtime:
                return
            with open(self.state_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.load_dict(data)
            self.last_mtime = mtime
        except Exception:
            pass

    def add_dynamic_wg_ip(self, ip: str):
        if not ip:
            return
        with self.lock:
            self.dynamic_wg_ips.add(ip)

    def record_dns_ips(self, domain: str, ips):
        host = clean_host(domain)
        if not host or not ips:
            return
        if host in WALLED_GARDEN_HOSTS or matches_domain_set(host, WALLED_GARDEN_HOSTS):
            for ip in ips:
                if ip and ip not in ("0.0.0.0", "127.0.0.1"):
                    self.add_dynamic_wg_ip(ip)
            return
        with self.lock:
            if len(self.ip_to_domains) > 4096:
                self.ip_to_domains.clear()
            blocked = self.is_domain_blocked(host)
            for ip in ips:
                if not ip or ip in (self.gateway_ip, "0.0.0.0", "127.0.0.1"):
                    continue
                if blocked:
                    bucket = self.ip_to_domains.get(ip)
                    if bucket is None:
                        self.ip_to_domains[ip] = {host}
                    else:
                        bucket.add(host)
                else:
                    # Self-heal shared anycast/AWS CDN IPs when an allowed domain resolves to them
                    self.ip_to_domains[ip] = {host}

    def record_live_sni(self, ip: str, sni_host: str) -> bool:
        """Records TLS SNI for ip and returns True if sni_host is currently blocked."""
        host = clean_host(sni_host)
        if not host:
            return False
        if host in WALLED_GARDEN_HOSTS or matches_domain_set(host, WALLED_GARDEN_HOSTS):
            self.add_dynamic_wg_ip(ip)
            return False
        with self.lock:
            blocked = self.is_domain_blocked(host)
            if blocked:
                bucket = self.ip_to_domains.get(ip)
                if bucket is None:
                    self.ip_to_domains[ip] = {host}
                else:
                    bucket.add(host)
            else:
                # Self-heal shared anycast CDN IPs when a legitimate allowed SNI connects
                self.ip_to_domains[ip] = {host}
            return blocked

    def is_walled_garden_ip(self, ip: str) -> bool:
        with self.lock:
            if ip in self.wg_exact_ips or ip in self.dynamic_wg_ips:
                return True
            if not self.wg_networks:
                return False
            try:
                addr = ipaddress.ip_address(ip)
                return any(addr in net for net in self.wg_networks)
            except ValueError:
                return False

    def is_approved(self, client_ip: str) -> bool:
        with self.lock:
            return self.dns_only or (client_ip in self.approved_ips)

    def is_domain_explicitly_allowed(self, qname: str) -> bool:
        with self.lock:
            if matches_domain_set(qname, WALLED_GARDEN_HOSTS):
                return True
            return matches_domain_set(qname, self.allowed_domains)

    def is_domain_blocked(self, qname: str) -> bool:
        with self.lock:
            if matches_domain_set(qname, WALLED_GARDEN_HOSTS):
                return False
            if matches_domain_set(qname, self.allowed_domains):
                return False
            return matches_domain_set(qname, self.blocked_domains)

    def is_ip_currently_blocked(self, remote_ip: str) -> bool:
        if not remote_ip:
            return False
        with self.lock:
            if self.is_walled_garden_ip(remote_ip):
                return False
            domains = self.ip_to_domains.get(remote_ip)
            if not domains:
                return False
            # Never RST TCP SYN on a shared CDN IP if any recorded domain on that IP is explicitly allowed!
            if any(self.is_domain_explicitly_allowed(d) for d in domains):
                return False
            return any(self.is_domain_blocked(d) for d in domains)

    def build_captive_url(self, client_ip: str) -> str:
        with self.lock:
            mac = self.ip_to_mac.get(client_ip, "")
            base = f"http://{self.gateway_ip}/portal" if self.port80_listening else f"http://{self.gateway_ip}:8787/portal"
            mac_q = f"&mac={mac.replace(':', '%3A')}" if mac else ""
            return f"{base}?tab=mac&captive=1{mac_q}"

    def build_block_portal_url(self, domain: str) -> str:
        cleaned = get_canonical_service_domain(domain) or clean_host(domain) or domain
        with self.lock:
            return f"{self.portal_url}/?domain={cleaned}"


def decide_dns_action(client_ip: str, qname: str, state: PolicyState, qtype: int = 1) -> str:
    q = str(qname or "").lower().rstrip(".")
    if not q:
        return "pass"
    if q in DOH_CANARY_DOMAINS or clean_host(q) in DOH_CANARY_DOMAINS:
        return "nxdomain"
    if q in WALLED_GARDEN_HOSTS or matches_domain_set(q, WALLED_GARDEN_HOSTS):
        return "pass"
    # Always route captive probe domains to 192.168.137.1 (TTL=1) in NAC mode so port 80
    # handles both approved (200/204) and unapproved/revoked (302) states with zero cached IP!
    if q in CAPTIVE_PROBE_HOSTS and not state.dns_only:
        return "sinkhole_captive"
    if not state.is_approved(client_ip):
        return "sinkhole_captive"
    if state.is_domain_blocked(q):
        return "sinkhole_block"
    # Suppress SVCB / HTTPS RR (types 64 & 65) so phones don't cache QUIC h3 / ECH hints
    if qtype in (64, 65):
        return "empty_noerror"
    # Explicitly allowed domains (active unblocks like Netflix + CDNs, suspended rules)
    # bypass Windows ICS (stale 127.0.0.1 hosts cache) and NextDNS (15s 0.0.0.0 lag)!
    if state.is_domain_explicitly_allowed(q):
        return "resolve_unfiltered"
    return "pass"


def decide_forward_action(
    src_ip: str,
    dst_ip: str,
    proto: str,
    dst_port: int,
    payload: bytes,
    state: PolicyState,
    src_port: int = 0,
) -> str:
    is_from_client = is_hotspot_client_ip(src_ip, state.gateway_ip)
    is_to_client = is_hotspot_client_ip(dst_ip, state.gateway_ip)
    if not is_from_client and not is_to_client:
        return "allow"

    client_ip = src_ip if is_from_client else dst_ip
    remote_ip = dst_ip if is_from_client else src_ip

    if state.is_walled_garden_ip(remote_ip):
        return "allow"

    if is_from_client:
        # Check TLS ClientHello SNI (including fragmented PQ ClientHello) so walled-garden CDNs allow,
        # external DoH SNIs reset, and blocked/unapproved SNIs get instant TCP RST.
        if proto == "tcp" and dst_port == 443 and payload:
            sni = state.extract_tls_sni_for_flow((src_ip, src_port, dst_ip, dst_port), payload)
            if sni:
                if sni in WALLED_GARDEN_HOSTS or matches_domain_set(sni, WALLED_GARDEN_HOSTS):
                    state.add_dynamic_wg_ip(remote_ip)
                    return "allow"
                if (
                    sni in DOH_CANARY_DOMAINS
                    or clean_host(sni) in DOH_CANARY_DOMAINS
                    or matches_domain_set(sni, DOH_CANARY_DOMAINS)
                ):
                    return "rst"
                sni_blocked = state.record_live_sni(remote_ip, sni)
                if not state.is_approved(client_ip) or sni_blocked:
                    return "rst"

        if not state.is_approved(client_ip):
            if proto == "udp" and dst_port == 53 and payload:
                parsed = parse_dns_query(payload)
                if parsed and (parsed["qname"] in WALLED_GARDEN_HOSTS or matches_domain_set(parsed["qname"], WALLED_GARDEN_HOSTS)):
                    return "allow"
            if proto == "tcp" and dst_port == 80 and payload and extract_http_host(payload):
                return "redirect_captive"
            return "rst" if proto == "tcp" else "drop"

        # Approved client (or --dns-only): drop external QUIC/HTTP3 (udp/443) so clients fall back to TCP/443 SNI,
        # and block DoT (:853), public DoH (:443), and external DNS bypasses.
        if proto == "udp" and dst_port == 443:
            return "drop"
        if dst_port == 853:
            return "rst" if proto == "tcp" else "drop"
        if dst_port == 443 and remote_ip in state.doh_block_ips:
            return "rst" if proto == "tcp" else "drop"
        if proto == "udp" and dst_port == 53 and payload:
            parsed = parse_dns_query(payload)
            if parsed and decide_dns_action(client_ip, parsed["qname"], state, parsed["qtype"]) not in ("pass", "resolve_unfiltered"):
                return "drop"
        if proto == "tcp" and dst_port == 53:
            return "rst"

        if proto == "tcp" and dst_port == 80 and payload:
            http_host = extract_http_host(payload)
            if http_host:
                if http_host in CAPTIVE_PROBE_HOSTS and not state.is_approved(client_ip):
                    return "redirect_captive"
                if state.is_domain_blocked(http_host):
                    state.record_dns_ips(http_host, [remote_ip])
                    return f"redirect_block:{clean_host(http_host)}"

        if state.is_ip_currently_blocked(remote_ip):
            return "rst" if proto == "tcp" else "drop"
        return "allow"

    # Inbound server -> hotspot client packet (e.g. active video stream!)
    if not state.is_approved(client_ip):
        return "rst_inbound" if proto == "tcp" else "drop"
    if state.is_ip_currently_blocked(remote_ip):
        return "rst_inbound" if proto == "tcp" else "drop"
    return "allow"


def build_test_tls_client_hello(server_name: str, pad_key_share_len: int = 0) -> bytes:
    sni_bytes = server_name.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(sni_bytes)) + sni_bytes
    sni_ext_data = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_ext_data)) + sni_ext_data
    pad_ext = struct.pack("!HH", 0x0033, pad_key_share_len) + (b"\xaa" * pad_key_share_len) if pad_key_share_len > 0 else b""
    ext = pad_ext + sni_ext
    hello_body = (
        b"\x03\x03"
        + (b"\x11" * 32)
        + b"\x00"
        + struct.pack("!H", 2) + b"\x13\x01"
        + b"\x01\x00"
        + struct.pack("!H", len(ext)) + ext
    )
    handshake = b"\x01" + struct.pack("!I", len(hello_body))[1:] + hello_body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def run_self_test():
    state = PolicyState("")
    state.load_dict({
        "hotspotGatewayIp": "192.168.137.1",
        "dnsOnly": False,
        "approvedIps": ["192.168.137.99"],
        "ipToMac": {"192.168.137.50": "52:FE:1C:C0:3F:B6"},
        "blockedDomains": ["tiktok.com", "netflix.com"],
        "allowedDomains": ["studyshield-id.netlify.app", "szcrgwpuxbbsaejtucvi.supabase.co", "cdn.jsdelivr.net"],
        "walledGardenIps": ["192.168.137.1", "45.90.28.0/24", "104.18.2.3"],
    })

    # 1. Policy decision checks + companion CDN expansion + zero-cache captive probe sinkhole
    assert decide_dns_action("192.168.137.50", "captive.apple.com", state) == "sinkhole_captive"
    assert decide_dns_action("192.168.137.99", "captive.apple.com", state) == "sinkhole_captive"
    assert decide_dns_action("192.168.137.50", "studyshield-id.netlify.app", state) == "pass"
    assert decide_dns_action("192.168.137.50", "mask.icloud.com", state) == "nxdomain"
    assert decide_dns_action("192.168.137.99", "www.tiktok.com", state) == "sinkhole_block"
    assert decide_dns_action("192.168.137.99", "api16-normal-c-alisg.tiktokv.com", state) == "sinkhole_block"
    assert decide_dns_action("192.168.137.99", "ipv4-c001.nflxvideo.net", state) == "sinkhole_block"
    assert decide_dns_action("192.168.137.99", "google.com", state, qtype=1) == "pass"
    assert decide_dns_action("192.168.137.99", "google.com", state, qtype=65) == "empty_noerror"

    # 2. TLS SNI & HTTP Host inspection + instant revoke cutoff on existing streams
    ch_tiktok = build_test_tls_client_hello("www.tiktok.com")
    assert extract_tls_sni(ch_tiktok) == "www.tiktok.com"
    assert decide_forward_action("192.168.137.99", "23.51.224.85", "tcp", 443, ch_tiktok, state) == "rst"
    assert state.is_ip_currently_blocked("23.51.224.85") is True
    # Subsequent TCP & QUIC UDP packets (and inbound stream chunks!) to that IP are immediately terminated
    assert decide_forward_action("192.168.137.99", "23.51.224.85", "tcp", 443, b"\x17\x03\x03\x00\x10" + b"a" * 16, state) == "rst"
    assert decide_forward_action("23.51.224.85", "192.168.137.99", "tcp", 55123, b"\x17\x03\x03\x00\x10" + b"b" * 16, state) == "rst_inbound"
    assert decide_forward_action("192.168.137.99", "23.51.224.85", "udp", 443, b"\xc3\x00\x00\x01", state) == "drop"

    # Timed unblock -> immediately allows tiktok.com + tiktokv.com + existing IP, then revoke -> immediately RSTs!
    state.load_dict({
        "hotspotGatewayIp": "192.168.137.1",
        "dnsOnly": False,
        "approvedIps": ["192.168.137.99"],
        "blockedDomains": ["tiktok.com", "netflix.com"],
        "allowedDomains": ["tiktok.com", "studyshield-id.netlify.app"],
        "walledGardenIps": ["192.168.137.1"],
    })
    assert decide_dns_action("192.168.137.99", "api16.tiktokv.com", state) == "resolve_unfiltered"
    assert state.is_ip_currently_blocked("23.51.224.85") is False, "Unblocking tiktok.com must clear cached IP block"
    assert decide_forward_action("192.168.137.99", "23.51.224.85", "tcp", 443, ch_tiktok, state) == "allow"

    # Full Netflix block -> unblock -> CDN access + shared-IP unblock -> re-block lifecycle!
    ch_netflix = build_test_tls_client_hello("www.netflix.com")
    ch_nflxext = build_test_tls_client_hello("assets.nflxext.com")
    ch_nflximg = build_test_tls_client_hello("cdn-0.nflximg.com")
    assert decide_dns_action("192.168.137.99", "www.netflix.com", state) == "sinkhole_block"
    assert decide_dns_action("192.168.137.99", "assets.nflxext.com", state) == "sinkhole_block"
    assert decide_dns_action("192.168.137.99", "codex.nflxext.com", state) == "sinkhole_block"
    assert decide_dns_action("192.168.137.99", "cdn-0.nflximg.com", state) == "sinkhole_block"
    assert decide_dns_action("192.168.137.99", "ipv4-c001.nflxvideo.net", state) == "sinkhole_block"
    assert decide_dns_action("192.168.137.99", "occ-0.nflxso.net", state) == "sinkhole_block"
    assert decide_dns_action("192.168.137.99", "edge.netflix.net", state) == "sinkhole_block"
    assert decide_forward_action("192.168.137.99", "3.230.129.93", "tcp", 443, ch_netflix, state) == "rst"
    assert decide_forward_action("192.168.137.99", "207.45.72.215", "tcp", 443, ch_nflximg, state) == "rst"
    assert state.is_ip_currently_blocked("3.230.129.93") is True
    assert state.is_ip_currently_blocked("207.45.72.215") is True
    assert state.build_block_portal_url("assets.nflxext.com") == "https://studyshield-id.netlify.app/?domain=netflix.com"
    assert clean_host("https.tiktok.com") == "tiktok.com"

    # External QUIC (udp/443) dropped to force TCP fallback; walled-garden QUIC allowed
    assert decide_forward_action("192.168.137.99", "142.250.190.46", "udp", 443, b"\xc3\x00\x00\x01", state) == "drop"
    state.add_dynamic_wg_ip("104.18.2.3")
    assert decide_forward_action("192.168.137.99", "104.18.2.3", "udp", 443, b"\xc3\x00\x00\x01", state) == "allow"

    # Public DoH resolver domains blocked on both DNS (nxdomain) and TLS SNI (rst)
    for doh_host in ("dns.google", "chrome.cloudflare-dns.com", "dns.adguard-dns.com"):
        assert decide_dns_action("192.168.137.99", doh_host, state) == "nxdomain"
        ch_doh = build_test_tls_client_hello(doh_host)
        assert decide_forward_action("192.168.137.99", "140.82.121.3", "tcp", 443, ch_doh, state) == "rst"

    # Fragmented Post-Quantum TLS 1.3 ClientHello split across 2 TCP segments reassembles SNI
    ch_pq = build_test_tls_client_hello("www.netflix.com", pad_key_share_len=1250)
    assert extract_tls_sni(ch_pq[:1200]) is None
    assert extract_tls_sni(ch_pq) == "www.netflix.com"
    assert decide_forward_action("192.168.137.99", "3.230.129.99", "tcp", 443, ch_pq[:1200], state, src_port=51111) == "allow"
    assert decide_forward_action("192.168.137.99", "3.230.129.99", "tcp", 443, ch_pq[1200:], state, src_port=51111) == "rst"
    assert state.is_ip_currently_blocked("3.230.129.99") is True

    # Unblock netflix.com -> ALL Netflix & CDN domains switch to resolve_unfiltered and clear cached IP blocks!
    state.load_dict({
        "hotspotGatewayIp": "192.168.137.1",
        "dnsOnly": False,
        "approvedIps": ["192.168.137.99"],
        "blockedDomains": ["tiktok.com", "netflix.com"],
        "allowedDomains": ["netflix.com", "studyshield-id.netlify.app"],
        "walledGardenIps": ["192.168.137.1"],
    })
    for nf_host in [
        "netflix.com",
        "www.netflix.com",
        "assets.nflxext.com",
        "codex.nflxext.com",
        "cdn-0.nflximg.com",
        "ipv4-c001.nflxvideo.net",
        "occ-0.nflxso.net",
        "edge.netflix.net",
    ]:
        assert decide_dns_action("192.168.137.99", nf_host, state) == "resolve_unfiltered", f"{nf_host} must resolve unfiltered when unblocked"
    assert state.is_ip_currently_blocked("3.230.129.93") is False, "Cached Netflix IP must be cleared on unblock"
    assert state.is_ip_currently_blocked("207.45.72.215") is False, "Cached nflximg IP must be cleared on unblock"
    # Even TCP SYN (empty payload) and TLS ClientHello to previously blocked Netflix/CDN IPs must be allowed!
    assert decide_forward_action("192.168.137.99", "3.230.129.93", "tcp", 443, b"", state) == "allow"
    assert decide_forward_action("192.168.137.99", "3.230.129.93", "tcp", 443, ch_netflix, state) == "allow"
    assert decide_forward_action("192.168.137.99", "207.45.72.215", "tcp", 443, ch_nflxext, state) == "allow"
    # Shared CDN IP safety: even if a blocked domain also maps to a shared AWS IP, an allowed domain on that IP prevents false TCP SYN RST
    state.record_dns_ips("tiktok.com", ["34.208.235.84"])
    state.record_dns_ips("api-global.netflix.com", ["34.208.235.84"])
    assert state.is_ip_currently_blocked("34.208.235.84") is False
    assert decide_forward_action("192.168.137.99", "34.208.235.84", "tcp", 443, b"", state) == "allow"

    # Re-block / revoke ticket! -> Netflix & TikTok streams immediately cut off
    state.load_dict({
        "hotspotGatewayIp": "192.168.137.1",
        "dnsOnly": False,
        "approvedIps": ["192.168.137.99"],
        "blockedDomains": ["tiktok.com", "netflix.com"],
        "allowedDomains": ["studyshield-id.netlify.app"],
        "walledGardenIps": ["192.168.137.1"],
    })
    assert decide_dns_action("192.168.137.99", "www.netflix.com", state) == "sinkhole_block"
    assert decide_dns_action("192.168.137.99", "assets.nflxext.com", state) == "sinkhole_block"
    assert decide_forward_action("3.230.129.93", "192.168.137.99", "tcp", 55123, b"netflix-chunk", state) == "rst_inbound"
    assert decide_forward_action("192.168.137.99", "3.230.129.93", "tcp", 443, ch_netflix, state) == "rst"

    # HTTP Host redirect on cached external IPs for both unapproved clients and blocked domains
    http_get_blocked = b"GET / HTTP/1.1\r\nHost: www.netflix.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
    assert extract_http_host(http_get_blocked) == "www.netflix.com"
    assert decide_forward_action("192.168.137.50", "54.1.2.3", "tcp", 80, http_get_blocked, state) == "redirect_captive"
    assert decide_forward_action("192.168.137.99", "54.1.2.3", "tcp", 80, http_get_blocked, state) == "redirect_block:netflix.com"

    # Unapproved / revoked MAC gets instant TCP RST on HTTPS instead of 30s silent timeout
    assert decide_forward_action("192.168.137.50", "142.250.190.46", "tcp", 443, b"", state) == "rst"
    assert decide_forward_action("192.168.137.50", "142.250.190.46", "udp", 443, b"", state) == "drop"

    # 3. DNS packet encode/parse/sinkhole/TTL clamping & TCP RST / 302 synthesis
    def make_query(name: str, qtype: int = 1) -> bytes:
        hdr = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
        return hdr + q + struct.pack("!HH", qtype, 1)

    q_a = make_query("google.com", 1)
    parsed = parse_dns_query(q_a)
    rep_300 = build_dns_sinkhole_reply(q_a, parsed, "142.250.190.46", 300)
    clamped = clamp_dns_ttls(rep_300, parsed["question_end"], max_ttl=5)
    assert struct.unpack("!I", clamped[parsed["question_end"] + 6 : parsed["question_end"] + 10])[0] == 5

    raw_http_pkt = bytes(build_ipv4_tcp_packet("192.168.137.99", "54.1.2.3", 54321, 80, 1000, 2000, 0x18, http_get_blocked))
    parsed_tcp = parse_ipv4_tcp(raw_http_pkt)
    assert parsed_tcp and parsed_tcp["src_port"] == 54321 and parsed_tcp["dst_port"] == 80
    rst_pkt = bytes(build_tcp_rst_for_sender(parsed_tcp))
    assert ipv4_checksum(rst_pkt[:20]) == 0
    parsed_rst = parse_ipv4_tcp(rst_pkt)
    assert parsed_rst["src_ip"] == "54.1.2.3" and parsed_rst["dst_ip"] == "192.168.137.99"
    assert parsed_rst["seq_num"] == 2000 and (parsed_rst["flags"] & 0x04) != 0

    redir_pkt = bytes(build_tcp_http_302_for_sender(parsed_tcp, "https://studyshield-id.netlify.app/?domain=netflix.com"))
    assert ipv4_checksum(redir_pkt[:20]) == 0
    parsed_redir = parse_ipv4_tcp(redir_pkt)
    assert b"HTTP/1.1 302 Found\r\nLocation: https://studyshield-id.netlify.app/?domain=netflix.com\r\n" in parsed_redir["payload"]

    print("WINDIVERT_HELPER_SELF_TEST_OK")


def main():
    if "--self-test" in sys.argv:
        run_self_test()
        return

    if len(sys.argv) < 2:
        print("Usage: python hotspot-divert.py <state-json-path>", file=sys.stderr, flush=True)
        sys.exit(1)

    try:
        import pydivert
    except ImportError:
        print("ERROR: pydivert is not installed. Run: pip install pydivert", file=sys.stderr, flush=True)
        sys.exit(2)

    DivertCls = getattr(pydivert, "WinDivert", None) or getattr(pydivert, "Divert")
    state_path = sys.argv[1]
    state = PolicyState(state_path)
    state.reload_if_changed()

    stop_event = threading.Event()
    handles = []
    net_handle_ref = [None]
    hotspot_iface_ref = [None]
    net_send_lock = threading.Lock()

    def inject_to_hotspot_client(raw_ip_pkt):
        if not raw_ip_pkt:
            return
        w_net = net_handle_ref[0]
        hs_iface = hotspot_iface_ref[0]
        if w_net is None or hs_iface is None:
            return
        try:
            pkt = pydivert.Packet(raw_ip_pkt, hs_iface, pydivert.Direction.OUTBOUND)
            with net_send_lock:
                w_net.send(pkt, recalculate_checksum=True)
        except Exception:
            pass

    def stop_all(_sig=None, _frame=None):
        stop_event.set()
        for h in list(handles):
            try:
                h.close()
            except Exception:
                pass

    signal.signal(signal.SIGINT, stop_all)
    signal.signal(signal.SIGTERM, stop_all)

    def reload_loop():
        while not stop_event.is_set():
            state.reload_if_changed()
            time.sleep(0.1)

    def dns_network_loop():
        dns_filter = (
            "(inbound and ip and udp and ip.SrcAddr >= 192.168.137.2 and ip.SrcAddr <= 192.168.137.254 "
            "and ip.DstAddr == 192.168.137.1 and udp.DstPort == 53) or "
            "(outbound and ip and udp and ip.SrcAddr == 192.168.137.1 "
            "and ip.DstAddr >= 192.168.137.2 and ip.DstAddr <= 192.168.137.254 and udp.SrcPort == 53)"
        )
        with DivertCls(dns_filter, layer=pydivert.Layer.NETWORK) as w:
            handles.append(w)
            net_handle_ref[0] = w
            last_dns_err_log = 0.0
            print("[WinDivert] Layer.NETWORK DNS interceptor ACTIVE (TTL clamp=5s + captive/block sinkhole)", flush=True)
            for packet in w:
                if stop_event.is_set():
                    break
                try:
                    payload = bytes(packet.payload or b"")
                    if packet.is_outbound:
                        if is_hotspot_client_ip(packet.dst_addr, state.gateway_ip):
                            hotspot_iface_ref[0] = packet.interface
                        parsed = parse_dns_query(payload)
                        if parsed and parsed["qname"]:
                            ips = extract_ipv4_answers(payload, parsed["question_end"])
                            qname = parsed["qname"]
                            is_wg = qname in WALLED_GARDEN_HOSTS or matches_domain_set(qname, WALLED_GARDEN_HOSTS)
                            # If Windows ICS returned stale 127.0.0.1 (from Windows hosts) or NextDNS 0.0.0.0
                            # for a non-blocked, non-captive domain, replace with a clean unfiltered answer!
                            if (
                                ips
                                and not is_wg
                                and qname not in CAPTIVE_PROBE_HOSTS
                                and not state.is_domain_blocked(qname)
                                and any(ip in ("0.0.0.0", "127.0.0.1") for ip in ips)
                            ):
                                clean_q = rebuild_dns_query_from_reply(payload, parsed)
                                clean_rep = resolve_unfiltered_dns(clean_q, parsed, max_ttl=5)
                                if clean_rep:
                                    clean_ips = extract_ipv4_answers(clean_rep, parsed["question_end"])
                                    if clean_ips:
                                        state.record_dns_ips(qname, clean_ips)
                                    raw_fixed = build_ipv4_udp_packet(
                                        packet.src_addr,
                                        packet.dst_addr,
                                        packet.src_port,
                                        packet.dst_port,
                                        clean_rep,
                                    )
                                    out_pkt = pydivert.Packet(raw_fixed, packet.interface, pydivert.Direction.OUTBOUND)
                                    with net_send_lock:
                                        w.send(out_pkt, recalculate_checksum=True)
                                    continue
                            if ips:
                                state.record_dns_ips(qname, ips)
                            if not is_wg:
                                clamped = clamp_dns_ttls(payload, parsed["question_end"], max_ttl=5)
                                if clamped is not payload:
                                    raw_clamped = build_ipv4_udp_packet(
                                        packet.src_addr,
                                        packet.dst_addr,
                                        packet.src_port,
                                        packet.dst_port,
                                        clamped,
                                    )
                                    out_pkt = pydivert.Packet(raw_clamped, packet.interface, pydivert.Direction.OUTBOUND)
                                    with net_send_lock:
                                        w.send(out_pkt, recalculate_checksum=True)
                                    continue
                        with net_send_lock:
                            w.send(packet, recalculate_checksum=False)
                        continue

                    hotspot_iface_ref[0] = packet.interface
                    parsed = parse_dns_query(payload)
                    if not parsed or not parsed["qname"]:
                        with net_send_lock:
                            w.send(packet, recalculate_checksum=False)
                        continue

                    action = decide_dns_action(packet.src_addr, parsed["qname"], state, parsed["qtype"])
                    if action == "pass":
                        with net_send_lock:
                            w.send(packet, recalculate_checksum=False)
                        continue

                    if action == "resolve_unfiltered":
                        dns_reply = resolve_unfiltered_dns(payload, parsed, max_ttl=5)
                        if dns_reply:
                            resolved_ips = extract_ipv4_answers(dns_reply, parsed["question_end"])
                            if resolved_ips:
                                state.record_dns_ips(parsed["qname"], resolved_ips)
                            raw_reply = build_ipv4_udp_packet(
                                state.gateway_ip,
                                packet.src_addr,
                                53,
                                packet.src_port,
                                dns_reply,
                            )
                            reply_pkt = pydivert.Packet(raw_reply, packet.interface, pydivert.Direction.OUTBOUND)
                            with net_send_lock:
                                w.send(reply_pkt, recalculate_checksum=True)
                            continue
                        with net_send_lock:
                            w.send(packet, recalculate_checksum=False)
                        continue

                    if action == "nxdomain":
                        dns_reply = build_dns_nxdomain_reply(payload, parsed)
                    elif action == "empty_noerror":
                        header = struct.pack("!HHHHHH", parsed["id"], 0x8180, 1, 0, 0, 0)
                        dns_reply = header + payload[12 : parsed["question_end"]]
                    else:
                        ttl = 1 if action == "sinkhole_captive" else 2
                        dns_reply = build_dns_sinkhole_reply(payload, parsed, state.gateway_ip, ttl=ttl)
                        if parsed["qtype"] == 1:
                            tag = "Captive DNS" if action == "sinkhole_captive" else "DNS Sinkhole"
                            print(f"[WinDivert {tag}] {packet.src_addr} -> {parsed['qname']} => {state.gateway_ip}", flush=True)

                    raw_reply = build_ipv4_udp_packet(
                        state.gateway_ip,
                        packet.src_addr,
                        53,
                        packet.src_port,
                        dns_reply,
                    )
                    reply_pkt = pydivert.Packet(raw_reply, packet.interface, pydivert.Direction.OUTBOUND)
                    with net_send_lock:
                        w.send(reply_pkt, recalculate_checksum=True)
                except Exception as exc:
                    now_ts = time.monotonic()
                    if now_ts - last_dns_err_log >= 5.0:
                        last_dns_err_log = now_ts
                        print(f"[WinDivert DNS Warning] {exc}", file=sys.stderr, flush=True)
                    try:
                        with net_send_lock:
                            w.send(packet, recalculate_checksum=False)
                    except Exception:
                        pass

    def forward_filter_loop():
        fwd_filter = (
            "(ip and ((ip.SrcAddr >= 192.168.137.2 and ip.SrcAddr <= 192.168.137.254) or "
            "(ip.DstAddr >= 192.168.137.2 and ip.DstAddr <= 192.168.137.254))) or ipv6"
        )
        with DivertCls(fwd_filter, layer=pydivert.Layer.NETWORK_FORWARD) as w:
            handles.append(w)
            last_fwd_err_log = 0.0
            print("[WinDivert] Layer.NETWORK_FORWARD firewall ACTIVE (SNI/Host + QUIC drop + PQ TLS + RST/302)", flush=True)
            for packet in w:
                if stop_event.is_set():
                    break
                try:
                    if packet.ipv6:
                        continue
                    # Capture egress interface pointing TO hotspot clients on NETWORK_FORWARD
                    if is_hotspot_client_ip(packet.dst_addr, state.gateway_ip):
                        hotspot_iface_ref[0] = packet.interface

                    proto = "tcp" if packet.tcp else ("udp" if packet.udp else "other")
                    src_port = int(packet.src_port) if (packet.tcp or packet.udp) else 0
                    dst_port = int(packet.dst_port) if (packet.tcp or packet.udp) else 0
                    need_payload = (proto == "udp" and dst_port == 53) or (proto == "tcp" and dst_port in (80, 443))
                    payload = bytes(packet.payload or b"") if need_payload else b""
                    action = decide_forward_action(
                        packet.src_addr,
                        packet.dst_addr,
                        proto,
                        dst_port,
                        payload,
                        state,
                        src_port=src_port,
                    )

                    if action == "allow":
                        w.send(packet, recalculate_checksum=False)
                        continue

                    if proto == "tcp":
                        parsed_tcp = parse_ipv4_tcp(bytes(packet.raw))
                        if action == "redirect_captive":
                            inject_to_hotspot_client(
                                build_tcp_http_302_for_sender(parsed_tcp, state.build_captive_url(packet.src_addr))
                            )
                        elif action.startswith("redirect_block:"):
                            blocked_dom = action.split(":", 1)[1]
                            inject_to_hotspot_client(
                                build_tcp_http_302_for_sender(parsed_tcp, state.build_block_portal_url(blocked_dom))
                            )
                        elif action == "rst":
                            inject_to_hotspot_client(build_tcp_rst_for_sender(parsed_tcp))
                        elif action == "rst_inbound":
                            inject_to_hotspot_client(build_tcp_rst_for_receiver(parsed_tcp))
                except Exception as exc:
                    now_ts = time.monotonic()
                    if now_ts - last_fwd_err_log >= 5.0:
                        last_fwd_err_log = now_ts
                        print(f"[WinDivert Forward Warning] {exc}", file=sys.stderr, flush=True)
                    try:
                        w.send(packet, recalculate_checksum=False)
                    except Exception:
                        pass

    t_reload = threading.Thread(target=reload_loop, daemon=True)
    t_dns = threading.Thread(target=dns_network_loop, daemon=True)
    t_fwd = threading.Thread(target=forward_filter_loop, daemon=True)
    t_reload.start()
    t_dns.start()
    t_fwd.start()

    try:
        while not stop_event.is_set() and (t_dns.is_alive() or t_fwd.is_alive()):
            time.sleep(0.5)
    except KeyboardInterrupt:
        stop_all()


if __name__ == "__main__":
    main()
