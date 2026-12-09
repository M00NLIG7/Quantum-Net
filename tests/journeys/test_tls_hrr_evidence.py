"""Independent hello evidence must reject contradictions in real selected HRR transcripts."""

import copy
import itertools
import json
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tls.contracts import ContractError
from tls.observations import public_trace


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


def replace_share(message, share):
    length_position, values = extensions(message)
    position, old = values[51]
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
