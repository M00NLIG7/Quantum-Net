"""Independent hello evidence must reject contradictions in real selected HRR transcripts."""

import copy
import itertools
import json
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tls.contracts import ContractError, read_json
from tls.observations import native_observation, public_trace


def extensions(message):
    position = 38
    position += 1 + message[position]
    if message[0] == 1:
        position += 2 + int.from_bytes(message[position : position + 2], "big")
        position += 1 + message[position]
    else:
        position += 3
    length_position = position
    end = position + 2 + int.from_bytes(message[position : position + 2], "big")
    position += 2
    values = {}
    while position < end:
        identity = int.from_bytes(message[position : position + 2], "big")
        length = int.from_bytes(message[position + 2 : position + 4], "big")
        values[identity] = (position, message[position + 4 : position + 4 + length])
        position += 4 + length
    assert position == end == len(message)
    return length_position, values


def replace_share(message, share, identity=51):
    length_position, values = extensions(message)
    position, old = values[identity]
    result = bytearray(
        message[: position + 2]
        + len(share).to_bytes(2, "big")
        + share
        + message[position + 4 + len(old) :]
    )
    result[length_position : length_position + 2] = (
        len(result) - length_position - 2
    ).to_bytes(2, "big")
    result[1:4] = (len(result) - 4).to_bytes(3, "big")
    return bytes(result)


@unittest.skipUnless(
    os.environ.get("QNET_TLS_BUNDLE") or os.environ.get("QNET_TLS_HRR_EVENTS"),
    "requires real selected HRR observations",
)
class TLSHRREvidenceTests(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("QNET_TLS_BUNDLE"), "requires a real native HRR bundle"
    )
    def test_native_hrr_binds_both_observers_to_the_declared_offer(self):
        bundle = Path(os.environ["QNET_TLS_BUNDLE"])
        manifest = read_json(bundle / "manifest.json")
        case = next(
            case
            for case in manifest["cases"]
            if case["id"] == "openssl-to-go-hybrid-hrr"
        )
        peers = {
            role: [
                json.loads(line)
                for line in (bundle / f"cases/{case['id']}/1/{role}.jsonl")
                .read_text()
                .splitlines()
            ]
            for role in ("client", "server")
        }
        observation, _ = native_observation(
            case, peers["client"], peers["server"], manifest["fixture"]["sha256"]
        )
        self.assertEqual(observation["trace_agreement"], "matched")
        for role in peers:
            for defect in ("empty_share", "unoffered_share", "extra_offer"):
                with self.subTest(role=role, defect=defect):
                    changed = copy.deepcopy(peers)
                    hellos = [
                        row
                        for row in changed[role]
                        if row["kind"] == "handshake_message"
                        and row["content"]["type"] == 1
                    ]
                    first = bytes.fromhex(hellos[0]["content"]["hex"])
                    if defect == "empty_share":
                        hellos[0]["content"]["hex"] = replace_share(
                            first, b"\x00\x00"
                        ).hex()
                    elif defect == "unoffered_share":
                        _, values = extensions(first)
                        share = bytearray(values[51][1])
                        share[2:4] = (23).to_bytes(2, "big")
                        hellos[0]["content"]["hex"] = replace_share(first, share).hex()
                    else:
                        for row in hellos:
                            message = bytes.fromhex(row["content"]["hex"])
                            _, values = extensions(message)
                            groups = values[10][1][2:] + (23).to_bytes(2, "big")
                            row["content"]["hex"] = replace_share(
                                message, len(groups).to_bytes(2, "big") + groups, 10
                            ).hex()
                    with self.assertRaises(ContractError):
                        native_observation(
                            case,
                            changed["client"],
                            changed["server"],
                            manifest["fixture"]["sha256"],
                        )
        changed = copy.deepcopy(peers)
        for records in changed.values():
            for row in records:
                if row["kind"] == "handshake_message" and row["content"]["type"] == 1:
                    message = bytes.fromhex(row["content"]["hex"])
                    row["content"]["hex"] = replace_share(
                        message, b"\x00\x04\x00\x1d\x11\xec", 10
                    ).hex()
        observation, _ = native_observation(
            case, changed["client"], changed["server"], manifest["fixture"]["sha256"]
        )
        self.assertEqual(observation["trace_agreement"], "matched")

    def test_selected_hrr_requires_role_order_and_matching_shares(self):
        source = os.environ.get("QNET_TLS_HRR_EVENTS")
        path = (
            Path(source)
            if source
            else Path(os.environ["QNET_TLS_BUNDLE"])
            / "cases/upstream-to-go-hrr/1/server.jsonl"
        )
        records = [json.loads(line) for line in path.read_text().splitlines()]
        trace = public_trace(records, 1)
        self.assertEqual(
            (trace["group"], trace["hrr"], trace["client_hellos"]), (4588, True, 2)
        )
        positions = [
            i
            for i, row in enumerate(records)
            if row["kind"] == "handshake_message" and row["content"]["connection"] == 1
        ]
        self.assertEqual(len(positions), 4)
        for order in itertools.permutations(range(4)):
            if order == (0, 1, 2, 3):
                continue
            with self.subTest(order=order):
                changed = copy.deepcopy(records)
                for position, index in zip(positions, order):
                    changed[position]["content"] = copy.deepcopy(
                        records[positions[index]]["content"]
                    )
                with self.assertRaises(ContractError):
                    public_trace(changed, 1)
        for defect in (
            "requested_group",
            "second_share",
            "share_already_offered",
            "direction",
            "type_hint",
        ):
            with self.subTest(defect=defect):
                changed = copy.deepcopy(records)
                if defect in ("requested_group", "second_share"):
                    row = changed[positions[1 if defect == "requested_group" else 2]]
                    message = bytes.fromhex(row["content"]["hex"])
                    _, values = extensions(message)
                    share = bytearray(values[51][1])
                    offset = 0 if defect == "requested_group" else 2
                    share[offset : offset + 2] = (29).to_bytes(2, "big")
                    row["content"]["hex"] = replace_share(message, share).hex()
                elif defect == "share_already_offered":
                    first = bytes.fromhex(changed[positions[0]]["content"]["hex"])
                    second = bytes.fromhex(changed[positions[2]]["content"]["hex"])
                    _, values = extensions(second)
                    changed[positions[0]]["content"]["hex"] = replace_share(
                        first, values[51][1]
                    ).hex()
                elif defect == "direction":
                    row = changed[positions[0]]["content"]
                    row["direction"] = (
                        "sent" if row["direction"] == "received" else "received"
                    )
                else:
                    changed[positions[1]]["content"]["type"] = 1
                with self.assertRaises(ContractError):
                    public_trace(changed, 1)


if __name__ == "__main__":
    unittest.main()
