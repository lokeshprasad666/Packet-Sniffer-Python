from typing import Callable, Iterable, Optional

from scapy.all import get_if_list, sniff, rdpcap, PcapWriter


PacketCallback = Callable[[object], None]


def list_interfaces() -> list[str]:
	return list(get_if_list())


def live_sniff(
	iface: Optional[str],
	bpf_filter: Optional[str],
	count: int,
	timeout: Optional[int],
	on_packet: PacketCallback,
) -> None:
	sniff(
		iface=iface,
		filter=bpf_filter,
		count=count if count and count > 0 else 0,
		timeout=timeout,
		prn=on_packet,
		store=False,
	)


def read_pcap(path: str, count: int = 0) -> Iterable[object]:
	packets = rdpcap(path)
	yielded = 0
	for pkt in packets:
		yield pkt
		yielded += 1
		if count and yielded >= count:
			break


class PcapContext:
	def __init__(self, path: Optional[str]):
		self.path = path
		self._writer: Optional[PcapWriter] = None

	def __enter__(self):
		if self.path:
			self._writer = PcapWriter(self.path, append=True, sync=True)
		return self

	def __exit__(self, exc_type, exc, tb):
		if self._writer is not None:
			self._writer.close()
		self._writer = None

	def write(self, pkt: object) -> None:
		if self._writer is not None:
			self._writer.write(pkt)
