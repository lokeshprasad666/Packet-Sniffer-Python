from __future__ import annotations

from typing import Any, Dict, Optional

from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, ICMPv6EchoRequest, ICMPv6EchoReply, DNS, DNSQR, DNSRR, Raw


def _safe_get(obj: Any, attr: str, default: Any = None) -> Any:
	try:
		return getattr(obj, attr)
	except Exception:
		return default


def _tls_sni_from_raw(raw_bytes: bytes) -> Optional[str]:
	# Very small best-effort TLS ClientHello SNI parser
	# Reference: RFC 6066 (Server Name Indication)
	try:
		if len(raw_bytes) < 5:
			return None
		# TLS record header
		content_type = raw_bytes[0]
		if content_type != 0x16:  # Handshake
			return None
		# Skip record header (5 bytes), then handshake header (1 + 3 bytes length)
		off = 5
		if len(raw_bytes) < off + 4:
			return None
		handshake_type = raw_bytes[5]
		if handshake_type != 0x01:  # ClientHello
			return None
		off += 4  # past handshake header
		# ClientHello: version(2), random(32), session_id_len(1), session_id(var)
		if len(raw_bytes) < off + 2 + 32 + 1:
			return None
		off += 2 + 32
		session_id_len = raw_bytes[off]
		off += 1 + session_id_len
		# Cipher suites
		if len(raw_bytes) < off + 2:
			return None
		cs_len = int.from_bytes(raw_bytes[off:off+2], 'big')
		off += 2 + cs_len
		# Compression methods
		if len(raw_bytes) < off + 1:
			return None
		comp_len = raw_bytes[off]
		off += 1 + comp_len
		# Extensions
		if len(raw_bytes) < off + 2:
			return None
		ext_total_len = int.from_bytes(raw_bytes[off:off+2], 'big')
		off += 2
		end = off + ext_total_len
		while off + 4 <= end and end <= len(raw_bytes):
			ext_type = int.from_bytes(raw_bytes[off:off+2], 'big')
			ext_len = int.from_bytes(raw_bytes[off+2:off+4], 'big')
			off += 4
			if ext_type == 0x0000:  # server_name
				# ServerNameList: list_len(2), then entries
				if off + 2 > len(raw_bytes):
					return None
				list_len = int.from_bytes(raw_bytes[off:off+2], 'big')
				off2 = off + 2
				end2 = off2 + list_len
				while off2 + 3 <= end2 and end2 <= len(raw_bytes):
					sn_type = raw_bytes[off2]
					sn_len = int.from_bytes(raw_bytes[off2+1:off2+3], 'big')
					off2 += 3
					if sn_type == 0 and off2 + sn_len <= end2:  # host_name
						name_bytes = raw_bytes[off2:off2+sn_len]
						return name_bytes.decode('utf-8', errors='ignore')
					off2 += sn_len
			off += ext_len
	except Exception:
		return None
	return None


def packet_to_record(pkt: Any) -> Optional[Dict[str, Any]]:
	if pkt is None:
		return None

	rec: Dict[str, Any] = {"length": int(_safe_get(pkt, 'len', 0))}

	eth = pkt.getlayer(Ether)
	if eth is not None:
		rec["eth"] = {"src": eth.src, "dst": eth.dst, "type": int(eth.type)}

	ip4 = pkt.getlayer(IP)
	ip6 = pkt.getlayer(IPv6)
	if ip4 is not None:
		rec["ip"] = {"version": 4, "src": ip4.src, "dst": ip4.dst, "proto": int(ip4.proto), "ttl": int(ip4.ttl)}
	elif ip6 is not None:
		rec["ip"] = {"version": 6, "src": ip6.src, "dst": ip6.dst, "nh": int(ip6.nh), "hlim": int(ip6.hlim)}

	tcp = pkt.getlayer(TCP)
	udp = pkt.getlayer(UDP)
	if tcp is not None:
		rec["l4"] = {
			"protocol": "TCP",
			"sport": int(tcp.sport),
			"dport": int(tcp.dport),
			"flags": int(tcp.flags),
		}
	elif udp is not None:
		rec["l4"] = {
			"protocol": "UDP",
			"sport": int(udp.sport),
			"dport": int(udp.dport),
		}

	icmp = pkt.getlayer(ICMP) or pkt.getlayer(ICMPv6EchoRequest) or pkt.getlayer(ICMPv6EchoReply)
	if icmp is not None and "l4" not in rec:
		rec["l4"] = {"protocol": "ICMP"}

	dns = pkt.getlayer(DNS)
	if dns is not None:
		rec["dns"] = {
			"qr": int(dns.qr),
			"opcode": int(dns.opcode),
			"rcode": int(dns.rcode),
		}
		# Question
		if isinstance(dns.qd, DNSQR):
			rec["dns"]["qname"] = dns.qd.qname.decode("utf-8", errors="ignore") if isinstance(dns.qd.qname, (bytes, bytearray)) else str(dns.qd.qname)
			rec["dns"]["qtype"] = int(dns.qd.qtype)
		# First answer
		if isinstance(dns.an, DNSRR):
			rec["dns"]["answer"] = str(dns.an.rdata)

	# HTTP (very basic): look for textual Host and path in Raw payload
	raw = pkt.getlayer(Raw)
	if raw is not None and raw.load:
		payload = raw.load
		try:
			text = payload.decode("utf-8", errors="ignore")
			if "HTTP/" in text or text.startswith(("GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "PATCH ")):
				lines = text.splitlines()
				if lines:
					parts = lines[0].split()
					if len(parts) >= 2:
						rec.setdefault("http", {})["path"] = parts[1]
				for line in lines[1:]:
					if line.lower().startswith("host:"):
						host = line.split(":", 1)[1].strip()
						rec.setdefault("http", {})["host"] = host
		except Exception:
			pass

	# TLS SNI (best effort)
	if tcp is not None and (tcp.dport == 443 or tcp.sport == 443) and raw is not None and raw.load:
		sni = _tls_sni_from_raw(raw.load)
		if sni:
			rec["tls"] = {"sni": sni}

	return rec
