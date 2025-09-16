import argparse
import json
import os
from typing import Optional

from rich.console import Console
from rich.table import Table

from .capture import list_interfaces, live_sniff, read_pcap
from .stats import StatsAggregator, render_stats_live

console = Console()


def cmd_sniff(args: argparse.Namespace) -> int:
	if args.list:
		ifaces = list_interfaces()
		table = Table(title="Network Interfaces")
		table.add_column("Index", justify="right")
		table.add_column("Name")
		for idx, iface in enumerate(ifaces):
			table.add_row(str(idx), iface)
		console.print(table)
		return 0

	stats = StatsAggregator(window_seconds=args.window)

	def on_packet(pkt):
		stats.ingest_packet(pkt)
		if args.write is not None:
			stats.write_pcap_packet(pkt)

	console.print("Starting live capture. Press Ctrl+C to stop.")
	try:
		with stats.maybe_open_pcap(args.write):
			render_stats_live(stats, refresh_ms=args.refresh_ms, in_background=True)
			live_sniff(
				iface=args.iface,
				bpf_filter=args.bpf,
				count=args.count,
				timeout=args.timeout,
				on_packet=on_packet,
			)
	except KeyboardInterrupt:
		pass

	console.print("\nCapture finished.")
	# Final snapshot
	render_stats_live(stats, refresh_ms=args.refresh_ms, run_once=True)
	return 0


def cmd_read(args: argparse.Namespace) -> int:
	if not os.path.exists(args.pcap):
		console.print(f"[red]PCAP not found:[/red] {args.pcap}")
		return 1

	stats = StatsAggregator(window_seconds=args.window)

	for pkt in read_pcap(args.pcap, count=args.count):
		stats.ingest_packet(pkt)

	render_stats_live(stats, refresh_ms=args.refresh_ms, run_once=True)
	return 0


def cmd_export(args: argparse.Namespace) -> int:
	if not os.path.exists(args.pcap):
		console.print(f"[red]PCAP not found:[/red] {args.pcap}")
		return 1

	from .parsers import packet_to_record
	records = []
	for pkt in read_pcap(args.pcap, count=args.count):
		rec = packet_to_record(pkt)
		if rec is not None:
			records.append(rec)

	with open(args.out, "w", encoding="utf-8") as f:
		json.dump(records, f, indent=2)

	console.print(f"Wrote {len(records)} records to {args.out}")
	return 0


def build_parser() -> argparse.ArgumentParser:
	parser = argparse.ArgumentParser(prog="netsniffer", description="Network Packet Sniffer")
	sub = parser.add_subparsers(dest="command", required=True)

	sniff_p = sub.add_parser("sniff", help="Live capture from an interface")
	sniff_p.add_argument("--list", action="store_true", help="List interfaces and exit")
	sniff_p.add_argument("--iface", help="Interface to capture on (e.g. en0, eth0)")
	sniff_p.add_argument("--bpf", help="BPF filter, e.g. 'tcp or udp'")
	sniff_p.add_argument("--count", type=int, default=0, help="Stop after N packets (0=unlimited)")
	sniff_p.add_argument("--timeout", type=int, default=None, help="Stop after N seconds")
	sniff_p.add_argument("--write", help="Write captured packets to PCAP path")
	sniff_p.add_argument("--window", type=int, default=10, help="Stats sliding window seconds")
	sniff_p.add_argument("--refresh-ms", type=int, default=500, help="UI refresh rate in ms")
	sniff_p.set_defaults(func=cmd_sniff)

	read_p = sub.add_parser("read", help="Read a PCAP and show stats")
	read_p.add_argument("--pcap", required=True, help="Path to PCAP file")
	read_p.add_argument("--count", type=int, default=0, help="Stop after N packets (0=all)")
	read_p.add_argument("--window", type=int, default=10, help="Stats sliding window seconds")
	read_p.add_argument("--refresh-ms", type=int, default=500, help="UI refresh rate in ms")
	read_p.set_defaults(func=cmd_read)

	export_p = sub.add_parser("export", help="Export parsed records from PCAP to JSON")
	export_p.add_argument("--pcap", required=True, help="Path to PCAP file")
	export_p.add_argument("--out", required=True, help="Output JSON path")
	export_p.add_argument("--count", type=int, default=0, help="Stop after N packets (0=all)")
	export_p.set_defaults(func=cmd_export)

	return parser


def main(argv: Optional[list[str]] = None) -> int:
	parser = build_parser()
	args = parser.parse_args(argv)
	return args.func(args)
