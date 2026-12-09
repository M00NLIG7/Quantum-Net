"""Observe only the private endpoint's TLS flow without changing process identities."""

import json
import selectors
import socket
import struct
import sys
import time

SCHEMA = "quantum-net.tls-capture/v1"
LIMIT = 2 * 1024 * 1024
SOL_PACKET = 263
PACKET_STATISTICS = 6


def emit(kind, **fields):
    print(
        json.dumps({"schema": SCHEMA, "kind": kind, **fields}),
        file=sys.stderr,
        flush=True,
    )


def run(seconds):
    if not 1 <= seconds <= 30:
        raise ValueError("invalid capture deadline")
    output = sys.stdout.buffer
    size = 24
    count = 0
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as raw:
        raw.bind(("eth0", 0))
        raw.setblocking(False)
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        output.flush()
        emit("ready", interface="eth0", byte_limit=LIMIT)
        deadline = time.monotonic() + seconds
        with selectors.DefaultSelector() as selector:
            selector.register(raw, selectors.EVENT_READ)
            while (remaining := deadline - time.monotonic()) > 0:
                if not selector.select(remaining):
                    break
                packet, _, flags, _ = raw.recvmsg(65536)
                if flags & socket.MSG_TRUNC:
                    raise ValueError("capture packet truncated")
                if len(packet) < 54 or packet[12:14] != b"\x08\x00" or packet[23] != 6:
                    continue
                ip_header = (packet[14] & 15) * 4
                offset = 14 + ip_header
                if ip_header < 20 or offset + 4 > len(packet):
                    raise ValueError("invalid captured IPv4 header")
                ports = struct.unpack("!HH", packet[offset : offset + 4])
                if 18443 not in ports:
                    continue
                size += 16 + len(packet)
                if size > LIMIT:
                    raise ValueError("capture exceeds byte bound")
                # These are observer read times, not a wire-latency measurement.
                now = time.time_ns()
                output.write(
                    struct.pack(
                        "<IIII",
                        now // 1_000_000_000,
                        now % 1_000_000_000 // 1000,
                        len(packet),
                        len(packet),
                    )
                )
                output.write(packet)
                output.flush()
                count += 1
        received, dropped = struct.unpack(
            "II", raw.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
        )
    if dropped:
        raise ValueError("kernel capture dropped packets")
    emit(
        "terminal",
        packets=count,
        bytes=size,
        kernel_packets=received,
        kernel_drops=dropped,
    )


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2:
            raise ValueError("capture requires its finite duration")
        run(int(sys.argv[1]))
    except (OSError, ValueError) as error:
        emit("error", reason=str(error))
        sys.exit(2)
