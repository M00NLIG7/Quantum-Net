"""Bounded private-interface capture and independent public-handshake segmentation evidence."""

from bisect import bisect_right
from pathlib import Path
import struct
import time

from tls.contracts import decode
from tls.observations import EvidenceError, hello, hello_sequence
from tls.resources import Process


CAPTURE_READY = {
    "schema": "quantum-net.tls-capture/v1",
    "kind": "ready",
    "interface": "eth0",
    "byte_limit": 2 * 1024 * 1024,
}


class Capture:
    def __init__(self, endpoints, seconds):
        self.process = Process(
            [
                "docker",
                "--host",
                endpoints.host,
                "exec",
                endpoints.containers["server"],
                "python3",
                "-c",
                Path(__file__).with_name("capture_worker.py").read_text(),
                str(seconds),
            ],
            seconds + 2,
        )
        try:
            deadline = min(endpoints.deadline, time.monotonic() + 5)
            while b"\n" not in self.process.stderr:
                if self.process.exited():
                    raise self.process.failure("capture_exited_before_readiness")
                self.process.pump(deadline)
            ready = decode(bytes(self.process.stderr).splitlines()[0])
            if ready != CAPTURE_READY:
                raise self.process.failure("invalid_capture_readiness")
        except BaseException:
            self.process.stop()
            raise

    def stop(self):
        self.process.stop()


def packets(data):
    if len(data) < 24 or len(data) > 2 * 1024 * 1024:
        raise EvidenceError("invalid_capture_size")
    orders = {
        b"\xd4\xc3\xb2\xa1": "<",
        b"\xa1\xb2\xc3\xd4": ">",
        b"\x4d\x3c\xb2\xa1": "<",
        b"\xa1\xb2\x3c\x4d": ">",
    }
    order = orders.get(data[:4])
    if order is None:
        raise EvidenceError("unsupported_capture_format")
    major, minor, _, _, snaplen, link = struct.unpack(order + "HHIIII", data[4:24])
    if (major, minor, link) != (2, 4, 1):
        raise EvidenceError("unsupported_capture_link")
    position = 24
    while position < len(data):
        if len(data) - position < 16:
            raise EvidenceError("truncated_capture_record")
        _, _, size, original = struct.unpack(
            order + "IIII", data[position : position + 16]
        )
        position += 16
        if size != original or size > snaplen or size > len(data) - position:
            raise EvidenceError("truncated_capture_packet")
        yield data[position : position + size]
        position += size


def tcp(packet):
    if len(packet) < 54 or packet[12:14] != b"\x08\x00":
        raise EvidenceError("unexpected_capture_packet")
    ip = packet[14:]
    header = (ip[0] & 15) * 4
    total = int.from_bytes(ip[2:4], "big")
    if (
        ip[0] >> 4 != 4
        or header < 20
        or total > len(ip)
        or total < header + 20
        or ip[9] != 6
        or int.from_bytes(ip[6:8], "big") & 0x3FFF
    ):
        raise EvidenceError("invalid_or_fragmented_ip_packet")
    segment = ip[header:total]
    offset = (segment[12] >> 4) * 4
    if offset < 20 or offset > len(segment):
        raise EvidenceError("invalid_tcp_header")
    source, target, sequence = struct.unpack("!HHI", segment[:8])
    return (
        (ip[12:16], source, ip[16:20], target),
        sequence,
        segment[13],
        segment[offset:],
    )


def stream(segments, initial):
    pieces = []
    end = 0
    for sequence, body in segments:
        start = (sequence - initial) & 0xFFFFFFFF
        if start + len(body) > 2 * 1024 * 1024:
            raise EvidenceError("capture_stream_exceeds_bound")
        pieces.append((start, body))
        end = max(end, start + len(body))
    data = bytearray(end)
    present = bytearray(end)
    for start, body in pieces:
        for index, byte in enumerate(body, start):
            if present[index] and data[index] != byte:
                raise EvidenceError("conflicting_tcp_retransmission")
            present[index] = 1
            data[index] = byte
    if 0 in present:
        raise EvidenceError("missing_capture_stream_bytes")
    return bytes(data), pieces


def public_messages(data, pieces):
    position = 0
    handshake = bytearray()
    locations = []
    messages = []
    while position + 5 <= len(data):
        kind = data[position]
        size = int.from_bytes(data[position + 3 : position + 5], "big")
        start = position + 5
        end = start + size
        if end > len(data):
            raise EvidenceError("truncated_captured_tls_record")
        if kind == 23:
            break
        if kind == 22:
            handshake.extend(data[start:end])
            locations.extend(range(start, end))
            while len(handshake) >= 4:
                length = 4 + int.from_bytes(handshake[1:4], "big")
                if length > 65536:
                    raise EvidenceError("captured_handshake_exceeds_bound")
                if len(handshake) < length:
                    break
                parsed = hello(bytes(handshake[:length]))
                occupied = locations[:length]
                ranges = []
                for location in occupied:
                    if ranges and ranges[-1][1] == location:
                        ranges[-1][1] += 1
                    else:
                        ranges.append([location, location + 1])
                ends = [end for _, end in ranges]
                contributing = set()
                for offset, body in pieces:
                    index = bisect_right(ends, offset)
                    if index < len(ranges) and ranges[index][0] < offset + len(body):
                        contributing.add((offset, len(body)))
                parsed["tcp_segments"] = len(contributing)
                messages.append(parsed)
                del handshake[:length]
                del locations[:length]
        elif kind != 20:
            raise EvidenceError("unexpected_cleartext_tls_record")
        position = end
    if handshake:
        raise EvidenceError("incomplete_captured_handshake")
    return messages


def inspect_capture(data):
    flows = {}
    for packet in packets(data):
        flow, sequence, flags, body = tcp(packet)
        state = flows.setdefault(flow, {"initial": None, "segments": []})
        if flags & 2:
            initial = (sequence + 1) & 0xFFFFFFFF
            if state["initial"] is not None and state["initial"] != initial:
                raise EvidenceError("conflicting_capture_connection")
            state["initial"] = initial
        if body:
            state["segments"].append((sequence + bool(flags & 2), body))
    if len(flows) != 2:
        raise EvidenceError("capture_requires_one_bidirectional_connection")
    first = next(iter(flows))
    if (first[2], first[3], first[0], first[1]) not in flows:
        raise EvidenceError("capture_flow_endpoints_disagree")
    result = {}
    for flow, state in flows.items():
        if state["initial"] is None:
            raise EvidenceError("capture_missed_connection_start")
        if flow[3] == 18443:
            role = "client"
        elif flow[1] == 18443:
            role = "server"
        else:
            raise EvidenceError("unexpected_capture_port")
        if role in result:
            raise EvidenceError("ambiguous_capture_direction")
        content, pieces = stream(state["segments"], state["initial"])
        if role == "client" and any(len(body) > 512 for _, body in pieces):
            raise EvidenceError("captured_mss_exceeded")
        result[role] = public_messages(content, pieces)
    clients, servers = result["client"], result["server"]
    if any(item["type"] != 1 for item in clients) or any(
        item["type"] != 2 for item in servers
    ):
        raise EvidenceError("capture_hello_direction_conflict")
    if len(clients) != len(servers) or len(clients) not in (1, 2):
        raise EvidenceError("unexpected_captured_hello_sequence")
    # TCP streams retain directional order; endpoint events independently check cross-direction order.
    sequence = [message for pair in zip(clients, servers) for message in pair]
    summary = hello_sequence(sequence)
    if clients[0]["tcp_segments"] < 2:
        raise EvidenceError("missing_split_client_hello_evidence")
    return {
        "first_client_hello_segments": clients[0]["tcp_segments"],
        "group": summary["group"],
        "hrr": summary["hrr"],
        "client_hellos": summary["client_hellos"],
    }


def capture_evidence(data, diagnostics, status, observation):
    if type(status) is not int or status != 0:
        raise EvidenceError("capture_failed")
    records = [decode(line) for line in diagnostics.splitlines()]
    if (
        len(records) != 2
        or records[0] != CAPTURE_READY
        or not isinstance(records[1], dict)
    ):
        raise EvidenceError("invalid_capture_completion")
    terminal = records[1]
    counters = ("packets", "bytes", "kernel_packets", "kernel_drops")
    if (
        set(terminal) != {"schema", "kind", *counters}
        or terminal["schema"] != CAPTURE_READY["schema"]
        or terminal["kind"] != "terminal"
        or any(
            type(terminal[key]) is not int or not 0 <= terminal[key] <= 2**32 - 1
            for key in counters
        )
    ):
        raise EvidenceError("invalid_capture_terminal")
    if (
        terminal["bytes"] != len(data)
        or terminal["kernel_drops"] != 0
        or terminal["packets"] != sum(1 for _ in packets(data))
        or terminal["kernel_packets"] < terminal["packets"]
    ):
        raise EvidenceError("capture_completion_conflict")
    summary = inspect_capture(data)
    if (
        summary["group"] != observation["group_id"]
        or summary["hrr"] != observation["hrr"]
        or summary["client_hellos"] != (2 if observation["hrr"] else 1)
    ):
        raise EvidenceError("capture_negotiation_conflict")
    return summary
