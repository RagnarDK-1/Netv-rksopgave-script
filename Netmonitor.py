#!/usr/bin/env python3
"""
Mini Network Monitor (opgave 1.8)

Analyserer en PCAP-fil med Scapy og rapporterer:
  - pakker, bytes og varighed
  - fordeling af protokoller
  - unikke IP-adresser (top-talkers) og aktive porte
  - ukrypteret HTTP-trafik (inkl. mulige kodeord/cookies)
  - mistænkelige mønstre: portscanning, ARP-spoofing, ping sweep,
    SYN-flood / mange afviste forbindelser

Kør:
    python3 netmonitor.py lab15.pcap
    python3 netmonitor.py lab17.pcap --top 5 --scan-threshold 15
"""
import argparse
import re
import sys
from collections import Counter, defaultdict

try:
    from scapy.all import ARP, ICMP, IP, TCP, UDP, PcapReader, Raw
    from scapy.error import Scapy_Exception
except ImportError:
    sys.exit("Scapy mangler - installer med: sudo apt install python3-scapy")

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ")
SENSITIVE = re.compile(rb"(password|passwd|kodeord|pass=|pwd=|token|authorization:|cookie:)", re.I)


def classify(pkt):
    """Returnér det 'højeste' protokolnavn vi kan genkende for pakken."""
    if ARP in pkt:
        return "ARP"
    if IP not in pkt:
        return "Andet (ikke-IPv4)"
    if ICMP in pkt:
        return "ICMP"

    payload = bytes(pkt[Raw].load) if Raw in pkt else b""

    if TCP in pkt:
        if payload.startswith(HTTP_METHODS) or payload.startswith(b"HTTP/"):
            return "HTTP"
        # TLS-record: type 0x14-0x17 efterfulgt af version 0x03 0x0X
        if len(payload) >= 3 and 0x14 <= payload[0] <= 0x17 and payload[1] == 0x03:
            return "TLS"
        return "TCP (andet)"
    if UDP in pkt:
        ports = {pkt[UDP].sport, pkt[UDP].dport}
        if ports & {53}:
            return "DNS"
        if ports & {5353}:
            return "mDNS"
        if ports & {1900}:
            return "SSDP"
        return "UDP (andet)"
    return f"IP proto {pkt[IP].proto}"


def analyse(path):
    s = {
        "packets": 0, "bytes": 0, "first": None, "last": None,
        "protocols": Counter(), "proto_bytes": Counter(),
        "ip_pkts": Counter(), "ip_bytes": Counter(),
        "tcp_ports": Counter(), "udp_ports": Counter(),
        "open_ports": set(),                   # (ip, port) der svarede SYN-ACK
        "syn_targets": defaultdict(set),       # (src, dst) -> {dstport}
        "syn_count": Counter(), "rst_count": Counter(),
        "icmp_targets": defaultdict(set),      # src -> {dst} (echo request)
        "arp_map": defaultdict(set),           # ip -> {mac}
        "http": [],
    }

    # PcapReader læser én pakke ad gangen (streaming) i stedet for at
    # indlæse hele filen i hukommelsen som rdpcap() gør.
    with PcapReader(path) as reader:
        for pkt in reader:
            size = len(pkt)
            t = float(pkt.time)
            s["packets"] += 1
            s["bytes"] += size
            s["first"] = t if s["first"] is None else min(s["first"], t)
            s["last"] = t if s["last"] is None else max(s["last"], t)

            proto = classify(pkt)
            s["protocols"][proto] += 1
            s["proto_bytes"][proto] += size

            if ARP in pkt and pkt[ARP].op == 2:              # ARP reply
                s["arp_map"][pkt[ARP].psrc].add(pkt[ARP].hwsrc)

            if IP not in pkt:
                continue
            src, dst = pkt[IP].src, pkt[IP].dst
            s["ip_pkts"][src] += 1
            s["ip_bytes"][src] += size

            if ICMP in pkt and pkt[ICMP].type == 8:           # echo request
                s["icmp_targets"][src].add(dst)

            if TCP in pkt:
                tcp = pkt[TCP]
                flags = str(tcp.flags)
                s["tcp_ports"][min(tcp.sport, tcp.dport)] += 1
                if "S" in flags and "A" not in flags:          # SYN = nyt forsøg
                    s["syn_targets"][(src, dst)].add(tcp.dport)
                    s["syn_count"][src] += 1
                elif "S" in flags and "A" in flags:            # SYN-ACK = åben port
                    s["open_ports"].add((src, tcp.sport))
                if "R" in flags:
                    s["rst_count"][src] += 1

                if proto == "HTTP":
                    load = bytes(pkt[Raw].load)
                    first_line = load.split(b"\r\n", 1)[0].decode(errors="replace")
                    host = re.search(rb"\r\nHost: *([^\r\n]+)", load)
                    secret = SENSITIVE.findall(load)
                    s["http"].append({
                        "time": t, "src": f"{src}:{tcp.sport}", "dst": f"{dst}:{tcp.dport}",
                        "line": first_line[:90],
                        "host": host.group(1).decode(errors="replace") if host else "-",
                        "sensitive": sorted({m.decode().lower() for m in secret}),
                    })
            elif UDP in pkt:
                s["udp_ports"][min(pkt[UDP].sport, pkt[UDP].dport)] += 1
    return s


def find_anomalies(s, scan_threshold, sweep_threshold):
    alerts = []
    for (src, dst), ports in s["syn_targets"].items():
        if len(ports) >= scan_threshold:
            alerts.append(f"PORTSCANNING: {src} sendte SYN til {len(ports)} forskellige "
                          f"porte på {dst}")
    for ip, macs in s["arp_map"].items():
        if len(macs) > 1:
            alerts.append(f"ARP-SPOOFING?: {ip} annonceres af flere MAC-adresser: "
                          f"{', '.join(sorted(macs))}")
    for src, targets in s["icmp_targets"].items():
        if len(targets) >= sweep_threshold:
            alerts.append(f"PING SWEEP: {src} pingede {len(targets)} forskellige værter")
    for src, syns in s["syn_count"].items():
        rsts_back = sum(n for ip, n in s["rst_count"].items() if ip != src)
        if syns >= 20 and rsts_back >= syns * 0.5:
            alerts.append(f"MANGE AFVISTE FORBINDELSER: {src} sendte {syns} SYN, "
                          f"{rsts_back} RST kom retur (scanning eller fejl?)")
    plain = [h for h in s["http"] if h["sensitive"]]
    if plain:
        alerts.append(f"FØLSOMME DATA I KLARTEKST: {len(plain)} HTTP-pakke(r) indeholder "
                      f"fx kodeord/cookies")
    if s["protocols"]["HTTP"]:
        alerts.append(f"UKRYPTERET HTTP: {s['protocols']['HTTP']} pakker")
    return alerts


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def report(s, alerts, top):
    dur = (s["last"] - s["first"]) if s["packets"] else 0
    print("=" * 64)
    print(" MINI NETWORK MONITOR")
    print("=" * 64)
    print(f"Pakker: {s['packets']}   Bytes: {human(s['bytes'])}   "
          f"Varighed: {dur:.1f} s   Gns. pakke: {s['bytes'] // max(s['packets'], 1)} B")

    print("\n-- Protokolfordeling --")
    for proto, n in s["protocols"].most_common():
        pct = 100 * n / s["packets"]
        print(f"  {proto:<18} {n:>6} pakker  {pct:5.1f}%  {human(s['proto_bytes'][proto]):>9}  "
              f"{'#' * max(1, round(pct / 4))}")

    print(f"\n-- Unikke IP-adresser ({len(s['ip_pkts'])}) - top {top} afsendere --")
    for ip, n in s["ip_pkts"].most_common(top):
        print(f"  {ip:<18} {n:>6} pakker  {human(s['ip_bytes'][ip]):>9}")

    print("\n-- Aktive porte --")
    if s["open_ports"]:
        print("  Åbne TCP-tjenester (svarede med SYN-ACK):")
        for ip, port in sorted(s["open_ports"]):
            print(f"    {ip}:{port}")
    print(f"  Mest brugte TCP-porte: {', '.join(f'{p} ({n})' for p, n in s['tcp_ports'].most_common(top)) or '-'}")
    print(f"  Mest brugte UDP-porte: {', '.join(f'{p} ({n})' for p, n in s['udp_ports'].most_common(top)) or '-'}")

    print(f"\n-- Ukrypteret HTTP ({len(s['http'])} pakker) --")
    for h in s["http"][:15]:
        flag = f"  <-- FØLSOMT: {', '.join(h['sensitive'])}" if h["sensitive"] else ""
        print(f"  {h['src']:>21} -> {h['dst']:<21} {h['line']}{flag}")
    if len(s["http"]) > 15:
        print(f"  ... og {len(s['http']) - 15} flere")

    print("\n-- Mulige usædvanlige mønstre --")
    for a in alerts or ["Ingen fundet"]:
        print(f"  [!] {a}" if alerts else f"  {a}")
    print()


def main():
    ap = argparse.ArgumentParser(description="Analysér en PCAP-fil.")
    ap.add_argument("pcap", help="sti til .pcap/.pcapng")
    ap.add_argument("--top", type=int, default=10, help="antal i top-lister (standard 10)")
    ap.add_argument("--scan-threshold", type=int, default=10,
                    help="antal porte før det regnes som portscanning (standard 10)")
    ap.add_argument("--sweep-threshold", type=int, default=5,
                    help="antal pingede værter før det regnes som ping sweep (standard 5)")
    args = ap.parse_args()

    if args.top < 1 or args.scan_threshold < 2 or args.sweep_threshold < 2:
        sys.exit("Fejl: --top skal være >= 1 og tærskler >= 2")
    try:
        stats = analyse(args.pcap)
    except FileNotFoundError:
        sys.exit(f"Fejl: filen '{args.pcap}' findes ikke")
    except PermissionError:
        sys.exit(f"Fejl: ingen adgang til '{args.pcap}' (prøv: sudo chown $USER {args.pcap})")
    except Scapy_Exception as e:
        sys.exit(f"Fejl: '{args.pcap}' er ikke en gyldig PCAP-fil ({e})")

    if stats["packets"] == 0:
        sys.exit("Filen indeholder ingen pakker.")
    report(stats, find_anomalies(stats, args.scan_threshold, args.sweep_threshold), args.top)


if __name__ == "__main__":
    main()
