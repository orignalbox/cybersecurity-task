import argparse
from collections import Counter
from typing import NoReturn

try:
    from scapy.all import rdpcap, Scapy_Exception
    from scapy.layers.l2 import Ether
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.l2 import ARP
except ImportError:
    print("Scapy library not found. Please install it with 'pip install scapy'")
    exit(1)


def analyze_pcap(file_path: str) -> None:
   
    try:
        print(f"\nAnalyzing {file_path}...")
        packets = rdpcap(file_path)
    except (FileNotFoundError, Scapy_Exception) as e:
        print(f"Error: Could not read file '{file_path}'.\nDetails: {e}")
        return

    protocol_counts = Counter()
    source_ips = set()
    destination_ips = set()

    for packet in packets:

        if packet.haslayer(ARP):
            protocol_counts['ARP'] += 1
        elif packet.haslayer(ICMP):
            protocol_counts['ICMP'] += 1
        elif packet.haslayer(TCP):
            protocol_counts['TCP'] += 1
        elif packet.haslayer(UDP):
            protocol_counts['UDP'] += 1
        elif packet.haslayer(IP):
            protocol_counts['IP_Other'] += 1
        elif packet.haslayer(Ether):
            protocol_counts['Ethernet'] += 1
        else:
            protocol_counts['Other'] += 1

        # Extract unique IP addresses
        if packet.haslayer(IP):
            source_ips.add(packet[IP].src)
            destination_ips.add(packet[IP].dst)

    # --- Report Generation ---
    total_packets = len(packets)
    print("-" * 50)
    print("PCAP Analysis Report")
    print("-" * 50)

    print(f"\n[+] Total Packets: {total_packets}")

    if total_packets > 0:
        print("\n[+] Protocol Distribution:")
        # Sort protocols by count in descending order
        for proto, count in protocol_counts.most_common():
            percentage = (count / total_packets) * 100
            print(f"    - {proto:<8}: {count:<6} packets ({percentage:.2f}%)")

    print("\n[+] Unique Source IPs:")
    if source_ips:
        for ip in sorted(list(source_ips)):
            print(f"    - {ip}")
    else:
        print("    No IP packets found.")

    print("\n[+] Unique Destination IPs:")
    if destination_ips:
        for ip in sorted(list(destination_ips)):
            print(f"    - {ip}")
    else:
        print("    No IP packets found.")

    print("\n" + "-" * 50)


def main() -> NoReturn:
    
    parser = argparse.ArgumentParser(
        description="A simple and clean PCAP file analyzer.",
        epilog="Example: python pcap_inspector.py my_capture.pcap"
    )
    parser.add_argument(
        "pcap_file",
        help="The path to the .pcap file to be analyzed."
    )
    args = parser.parse_args()
    analyze_pcap(args.pcap_file)


if __name__ == "__main__":
    main()

