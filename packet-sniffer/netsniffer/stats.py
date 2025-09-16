from __future__ import annotations

import threading
import time
from collections import Counter, deque
from dataclasses import dataclass
from typing import Deque, Dict, Optional, Tuple

from rich.console import Console
from rich.live import Live
from rich.table import Table

from scapy.all import Packet, IP, IPv6, TCP, UDP, DNS

from .capture import PcapContext
from .parsers import packet_to_record

console = Console()


@dataclass
class Sample:
	timestamp: float
	length: int
	proto: str
	src: str
	dst: str


class StatsAggregator:
	def __init__(self, window_seconds: int = 10):
		self.window_seconds = window_seconds
		self.samples: Deque[Sample] = deque()
		self.lock = threading.Lock()
		self.total_packets = 0
		self.total_bytes = 0
		self._pcap_ctx: Optional[PcapContext] = None

	def ingest_packet(self, pkt: Packet) -> None:
		now = time.time()
		length = int(getattr(pkt, 'len', len(bytes(pkt))))
		# Determine protocol label
		proto = "OTHER"
		if pkt.getlayer(DNS) is not None:
			proto = "DNS"
		elif pkt.getlayer(TCP) is not None:
			proto = "TCP"
		elif pkt.getlayer(UDP) is not None:
			proto = "UDP"
		# Addresses
		src = dst = "?"
		ip4 = pkt.getlayer(IP)
		ip6 = pkt.getlayer(IPv6)
		if ip4 is not None:
			src, dst = ip4.src, ip4.dst
		elif ip6 is not None:
			src, dst = ip6.src, ip6.dst

		with self.lock:
			self.total_packets += 1
			self.total_bytes += length
			self.samples.append(Sample(now, length, proto, src, dst))
			self._evict_old(now)

	def _evict_old(self, now: float) -> None:
		cut = now - self.window_seconds
		while self.samples and self.samples[0].timestamp < cut:
			self.samples.popleft()

	def current_rates(self) -> Tuple[float, float]:
		with self.lock:
			if not self.samples:
				return 0.0, 0.0
			span = max(1e-6, self.samples[-1].timestamp - self.samples[0].timestamp)
			pps = len(self.samples) / span
			bps = (sum(s.length for s in self.samples) * 8) / span
			return pps, bps

	def protocol_distribution(self) -> Dict[str, int]:
		with self.lock:
			return Counter(s.proto for s in self.samples)

	def top_talkers(self, n: int = 5) -> Dict[str, int]:
		with self.lock:
			c = Counter()
			for s in self.samples:
				c[s.src] += s.length
				c[s.dst] += s.length
			return dict(c.most_common(n))

	def snapshot_table(self) -> Table:
		pps, bps = self.current_rates()
		proto_counts = self.protocol_distribution()
		talkers = self.top_talkers()

		table = Table(title="Packet Sniffer — Live Stats", expand=True)
		table.add_column("Metric")
		table.add_column("Value")
		table.add_row("Packets (total)", str(self.total_packets))
		table.add_row("Data (total)", f"{self.total_bytes} bytes")
		table.add_row("Rate", f"{pps:.1f} pkt/s, {bps/1e6:.2f} Mbps")
		if proto_counts:
			pc = ", ".join(f"{k}:{v}" for k, v in proto_counts.items())
			table.add_row("Protocols (window)", pc)
		if talkers:
			tt = ", ".join(f"{ip}:{bytes_}B" for ip, bytes_ in talkers.items())
			table.add_row("Top talkers", tt)
		return table

	def maybe_open_pcap(self, path: Optional[str]) -> PcapContext:
		self._pcap_ctx = PcapContext(path)
		return self._pcap_ctx

	def write_pcap_packet(self, pkt: Packet) -> None:
		if self._pcap_ctx is not None:
			self._pcap_ctx.write(pkt)


def render_stats_live(stats: StatsAggregator, refresh_ms: int = 500, run_once: bool = False, in_background: bool = False) -> Optional[threading.Thread]:
	def _runner():
		with Live(auto_refresh=False, console=console, refresh_per_second=max(1, int(1000/max(1, refresh_ms)))) as live:
			while True:
				live.update(stats.snapshot_table(), refresh=True)
				if run_once:
					break
				time.sleep(max(0.05, refresh_ms / 1000.0))

	if run_once:
		_runner()
		return None

	if in_background:
		thr = threading.Thread(target=_runner, daemon=True)
		thr.start()
		return thr
	else:
		_runner()
		return None
