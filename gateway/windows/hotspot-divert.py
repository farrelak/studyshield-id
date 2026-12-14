#!/usr/bin/env python3
"""
StudyShield Windows Mobile Hotspot Kernel Packet Interceptor (WinDivert / pydivert)

Intercepts traffic for Windows Mobile Hotspot clients (192.168.137.2 - 192.168.137.254):
  1. Layer.NETWORK:
     - Captures inbound UDP/53 DNS queries from hotspot clients to 192.168.137.1 BEFORE
       Windows ICS (SharedAccess) handles them.
     - Forges DNS answers (192.168.137.1) for captive portal probes (unapproved clients)
       and blocked domains, and NXDOMAIN for DoH/Private Relay canaries.
     - Snoops outbound DNS replies from 192.168.137.1:53 for walled-garden hosts
       (StudyShield Netlify, Supabase, jsDelivr) and adds their live IPs dynamically.
  2. Layer.NETWORK_FORWARD:
     - Blocks forwarded IPv6 so hotspot clients cannot bypass IPv4 rules.
     - For unapproved hotspot clients: allows ONLY walled-garden IPs and drops all other
       forwarded traffic (including https://www.google.com/generate_204), forcing both
       Android and iOS to pop up the native "Sign in to Wi-Fi network" portal sheet.
     - For approved hotspot clients (or --dns-only): blocks DoT (:853), public DoH IPs
       (:443), and blocked-domain queries sent directly to external DNS servers.

Zero manual DNS changes on the phone and zero edits to the Windows host Wi-Fi DNS.
"""

import ipaddress
import json
import os
import random
import signal
import socket
import struct
import sys
import threading
import time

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
}

WALLED_GARDEN_HOSTS = {
    "studyshield-id.netlify.app",
    "szcrgwpuxbbsaejtucvi.supabase.co",
    "cdn.jsdelivr.net",
    "dns.nextdns.io",
    "api.nextdns.io",
}

DEFAULT_DOH_BLOCK_IPS = {
    "8.8.8.8", "8.8.4.4",
    "1.1.1.1", "1.0.0.1",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
    "104.16.248.249", "104.16.249.249",
    "94.140.14.14", "94.140.15.15",
    "185.228.168.9", "185.228.169.9",
}


def clean_host(raw: str) -> str:
    s = str(raw or "").lower().strip()
    if s.startswith("http://"):
        s = s[7:]
    elif s.startswith("https://"):
        s = s[8:]
    if s.startswith("www."):
        s = s[4:]
    s = s.split("/", 1)[0].split(":", 1)[0].rstrip(".").strip()
    return s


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


def build_dns_sinkhole_reply(query_buf: bytes, parsed: dict, sinkhole_ip: str, ttl: int = 5) -> bytes:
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


def ipv4_checksum(header: bytes) -> int:
    if len(header) % 2:
        header += b"\x00"
    total = sum(struct.unpack(f"!{len(header) // 2}H", header))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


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


class PolicyState:
    def __init__(self, state_path: str):
        self.state_path = state_path
        self.lock = threading.RLock()
        self.last_mtime = -1.0
        self.gateway_ip = "192.168.137.1"
        self.dns_only = False
        self.approved_ips = set()
        self.blocked_domains = set()
        self.allowed_domains = set()
        self.wg_exact_ips = {"192.168.137.1"}
        self.wg_networks = []
        self.dynamic_wg_ips = set()
        self.doh_block_ips = set(DEFAULT_DOH_BLOCK_IPS)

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
        with self.lock:
            self.gateway_ip = gw
            self.dns_only = bool(data.get("dnsOnly", False))
            self.approved_ips = set(str(x).strip() for x in (data.get("approvedIps") or []) if x)
            self.blocked_domains = set(clean_host(x) for x in (data.get("blockedDomains") or []) if clean_host(x))
            self.allowed_domains = set(clean_host(x) for x in (data.get("allowedDomains") or []) if clean_host(x))
            self.wg_exact_ips = wg_exact
            self.wg_networks = wg_nets
            doh = data.get("dohBlockIps")
            if isinstance(doh, list) and doh:
                self.doh_block_ips = set(str(x).strip() for x in doh if x)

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
        with self.lock:
            self.dynamic_wg_ips.add(ip)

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

    def is_domain_blocked(self, qname: str) -> bool:
        with self.lock:
            if matches_domain_set(qname, self.allowed_domains):
                return False
            return matches_domain_set(qname, self.blocked_domains)


def decide_dns_action(client_ip: str, qname: str, state: PolicyState) -> str:
    q = str(qname or "").lower().rstrip(".")
    if not q:
        return "pass"
    if q in DOH_CANARY_DOMAINS or clean_host(q) in DOH_CANARY_DOMAINS:
        return "nxdomain"
    if q in WALLED_GARDEN_HOSTS or matches_domain_set(q, WALLED_GARDEN_HOSTS):
        return "pass"
    approved = state.is_approved(client_ip)
    if q in CAPTIVE_PROBE_HOSTS:
        return "pass" if approved else "sinkhole_captive"
    if not approved:
        return "sinkhole_captive"
    if state.is_domain_blocked(q):
        return "sinkhole_block"
    return "pass"


def decide_forward_action(src_ip: str, dst_ip: str, proto: str, dst_port: int, payload: bytes, state: PolicyState) -> str:
    if state.is_walled_garden_ip(dst_ip):
        return "allow"

    if not state.is_approved(src_ip):
        # Allow external DNS only if resolving a walled-garden host; drop everything else
        # (especially https://www.google.com/generate_204 on TCP/UDP 443) so Android & iOS
        # MUST fire their native Captive Portal login popup!
        if proto == "udp" and dst_port == 53 and payload:
            parsed = parse_dns_query(payload)
            if parsed and (parsed["qname"] in WALLED_GARDEN_HOSTS or matches_domain_set(parsed["qname"], WALLED_GARDEN_HOSTS)):
                return "allow"
        return "drop"

    # Approved client (or --dns-only): block DoT (853) & public DoH resolvers (443)
    if dst_port == 853:
        return "drop"
    if dst_port == 443 and dst_ip in state.doh_block_ips:
        return "drop"
    # If phone tries hardcoded external DNS (e.g. 8.8.8.8:53) for a blocked domain or canary, drop it
    if proto == "udp" and dst_port == 53 and payload:
        parsed = parse_dns_query(payload)
        if parsed and decide_dns_action(src_ip, parsed["qname"], state) != "pass":
            return "drop"
    if proto == "tcp" and dst_port == 53:
        return "drop"
    return "allow"


def run_self_test():
    state = PolicyState("")
    state.load_dict({
        "hotspotGatewayIp": "192.168.137.1",
        "dnsOnly": False,
        "approvedIps": ["192.168.137.99"],
        "blockedDomains": ["tiktok.com", "netflix.com"],
        "allowedDomains": ["studyshield-id.netlify.app", "szcrgwpuxbbsaejtucvi.supabase.co", "cdn.jsdelivr.net"],
        "walledGardenIps": ["192.168.137.1", "45.90.28.0/24", "104.18.2.3"],
    })

    # 1. Policy decision checks for unapproved vs approved clients
    assert decide_dns_action("192.168.137.50", "captive.apple.com", state) == "sinkhole_captive"
    assert decide_dns_action("192.168.137.50", "connectivitycheck.gstatic.com", state) == "sinkhole_captive"
    assert decide_dns_action("192.168.137.50", "studyshield-id.netlify.app", state) == "pass"
    assert decide_dns_action("192.168.137.50", "mask.icloud.com", state) == "nxdomain"
    assert decide_dns_action("192.168.137.99", "captive.apple.com", state) == "pass"
    assert decide_dns_action("192.168.137.99", "connectivitycheck.gstatic.com", state) == "pass"
    assert decide_dns_action("192.168.137.99", "www.tiktok.com", state) == "sinkhole_block"
    assert decide_dns_action("192.168.137.99", "google.com", state) == "pass"

    assert decide_forward_action("192.168.137.50", "142.250.190.46", "tcp", 443, b"", state) == "drop"
    assert decide_forward_action("192.168.137.50", "104.18.2.3", "tcp", 443, b"", state) == "allow"
    assert decide_forward_action("192.168.137.50", "45.90.28.5", "udp", 53, b"", state) == "allow"
    assert decide_forward_action("192.168.137.99", "142.250.190.46", "tcp", 443, b"", state) == "allow"
    assert decide_forward_action("192.168.137.99", "8.8.8.8", "tcp", 443, b"", state) == "drop"
    assert decide_forward_action("192.168.137.99", "1.1.1.1", "tcp", 853, b"", state) == "drop"

    # 2. DNS packet encode/parse/sinkhole/IPv4+UDP synthesis
    def make_query(name: str, qtype: int = 1) -> bytes:
        hdr = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
        return hdr + q + struct.pack("!HH", qtype, 1)

    q_a = make_query("captive.apple.com", 1)
    parsed = parse_dns_query(q_a)
    assert parsed and parsed["qname"] == "captive.apple.com" and parsed["qtype"] == 1
    rep_a = build_dns_sinkhole_reply(q_a, parsed, "192.168.137.1", 2)
    assert extract_ipv4_answers(rep_a, parsed["question_end"]) == ["192.168.137.1"]

    q_aaaa = make_query("captive.apple.com", 28)
    parsed_aaaa = parse_dns_query(q_aaaa)
    rep_aaaa = build_dns_sinkhole_reply(q_aaaa, parsed_aaaa, "192.168.137.1", 2)
    assert struct.unpack("!H", rep_aaaa[6:8])[0] == 0

    rep_nx = build_dns_nxdomain_reply(q_a, parsed)
    assert (struct.unpack("!H", rep_nx[2:4])[0] & 0x000F) == 3

    raw_pkt = build_ipv4_udp_packet("192.168.137.1", "192.168.137.50", 53, 54321, rep_a)
    assert len(raw_pkt) == 20 + 8 + len(rep_a)
    assert struct.unpack("!H", raw_pkt[2:4])[0] == len(raw_pkt)
    assert struct.unpack("!H", raw_pkt[24:26])[0] == 8 + len(rep_a)
    assert socket.inet_ntoa(bytes(raw_pkt[12:16])) == "192.168.137.1"
    assert socket.inet_ntoa(bytes(raw_pkt[16:20])) == "192.168.137.50"
    assert ipv4_checksum(bytes(raw_pkt[:20])) == 0, "Invalid IPv4 header checksum"

    # 3. Dynamic walled-garden IP snooping
    state.add_dynamic_wg_ip("172.64.149.246")
    assert decide_forward_action("192.168.137.50", "172.64.149.246", "tcp", 443, b"", state) == "allow"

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
            time.sleep(0.25)

    def dns_network_loop():
        dns_filter = (
            "(inbound and ip and udp and ip.SrcAddr >= 192.168.137.2 and ip.SrcAddr <= 192.168.137.254 "
            "and ip.DstAddr == 192.168.137.1 and udp.DstPort == 53) or "
            "(outbound and ip and udp and ip.SrcAddr == 192.168.137.1 "
            "and ip.DstAddr >= 192.168.137.2 and ip.DstAddr <= 192.168.137.254 and udp.SrcPort == 53)"
        )
        with DivertCls(dns_filter, layer=pydivert.Layer.NETWORK) as w:
            handles.append(w)
            print("[WinDivert] Layer.NETWORK DNS interceptor ACTIVE (192.168.137.2-254 <-> 192.168.137.1:53)", flush=True)
            for packet in w:
                if stop_event.is_set():
                    break
                try:
                    payload = bytes(packet.payload or b"")
                    if packet.is_outbound:
                        # Snoop DNS answers for walled-garden domains so CDN IPs are always reachable in popup
                        parsed = parse_dns_query(payload)
                        if parsed and (parsed["qname"] in WALLED_GARDEN_HOSTS or matches_domain_set(parsed["qname"], WALLED_GARDEN_HOSTS)):
                            for ip in extract_ipv4_answers(payload, parsed["question_end"]):
                                state.add_dynamic_wg_ip(ip)
                        w.send(packet, recalculate_checksum=False)
                        continue

                    parsed = parse_dns_query(payload)
                    if not parsed or not parsed["qname"]:
                        w.send(packet, recalculate_checksum=False)
                        continue

                    action = decide_dns_action(packet.src_addr, parsed["qname"], state)
                    if action == "pass":
                        w.send(packet, recalculate_checksum=False)
                        continue

                    if action == "nxdomain":
                        dns_reply = build_dns_nxdomain_reply(payload, parsed)
                    else:
                        ttl = 2 if action == "sinkhole_captive" else 5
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
                    w.send(reply_pkt, recalculate_checksum=True)
                except Exception:
                    try:
                        w.send(packet, recalculate_checksum=False)
                    except Exception:
                        pass

    def forward_filter_loop():
        fwd_filter = "(ip and ip.SrcAddr >= 192.168.137.2 and ip.SrcAddr <= 192.168.137.254) or ipv6"
        with DivertCls(fwd_filter, layer=pydivert.Layer.NETWORK_FORWARD) as w:
            handles.append(w)
            print("[WinDivert] Layer.NETWORK_FORWARD firewall ACTIVE (enforcing captive walled garden & DoH block)", flush=True)
            for packet in w:
                if stop_event.is_set():
                    break
                try:
                    if packet.ipv6:
                        continue
                    proto = "tcp" if packet.tcp else ("udp" if packet.udp else "other")
                    dst_port = int(packet.dst_port) if (packet.tcp or packet.udp) else 0
                    payload = bytes(packet.payload or b"") if (proto == "udp" and dst_port == 53) else b""
                    action = decide_forward_action(packet.src_addr, packet.dst_addr, proto, dst_port, payload, state)
                    if action == "allow":
                        w.send(packet, recalculate_checksum=False)
                except Exception:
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
