"""The TLS pilot report contract requires changed settings and early rerun guidance."""

from html.parser import HTMLParser
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tls.recompute import reconstruct
from tls.reporting import human


class ReportView(HTMLParser):
    def __init__(self, document):
        super().__init__()
        self.headings = []
        self.tables = {}
        self.heading = None
        self.section = None
        self.row = None
        self.cell = None
        self.feed(document)

    def handle_starttag(self, tag, attrs):
        if tag == "h2":
            self.heading = []
        elif tag == "table":
            self.tables[self.section] = []
        elif tag == "tr":
            self.row = []
        elif tag in {"td", "th"}:
            self.cell = []

    def handle_data(self, data):
        if self.heading is not None:
            self.heading.append(data)
        if self.cell is not None:
            self.cell.append(data)

    def handle_endtag(self, tag):
        if tag == "h2":
            self.section = " ".join(self.heading)
            self.headings.append(self.section)
            self.heading = None
        elif tag in {"td", "th"}:
            self.row.append(" ".join(self.cell))
            self.cell = None
        elif tag == "tr":
            self.tables[self.section].append(self.row)
            self.row = None


@unittest.skipUnless(
    os.environ.get("QNET_TLS_BUNDLE"), "requires real reference evidence"
)
class TLSReportViewTests(unittest.TestCase):
    def test_changed_settings_expected_identity_and_early_rerun_are_visible(self):
        result = reconstruct(Path(os.environ["QNET_TLS_BUNDLE"]))
        view = ReportView(human(result))
        changes = dict(view.tables["Configuration changes and affected pairings"][1:])
        outcomes = {
            row[0].split()[0]: row
            for row in view.tables["Expected and actual outcomes"][1:]
        }
        for pairing in (
            "openssl-to-openssl",
            "openssl-to-go",
            "go-to-openssl",
            "go-to-go",
        ):
            with self.subTest(pairing=pairing):
                for change in (
                    "network profile: baseline → fragmented",
                    "network mtu: 1500 → 1280",
                    "network mss: default → 512",
                    "network capture: false → true",
                    "network capabilities: none → NET_ADMIN, NET_RAW",
                ):
                    self.assertIn(change, changes[pairing + "-network-fragmented"])
                self.assertIn(
                    "network delay ms: 0 → 20", changes[pairing + "-network-delay"]
                )
                self.assertIn(
                    "network loss percent: 0 → 1", changes[pairing + "-network-loss-1"]
                )
                self.assertIn(
                    "network seed: not specified → 1",
                    changes[pairing + "-network-loss-1"],
                )
                self.assertIn(
                    "trust: run_ca → wrong_ca", changes[pairing + "-hybrid-wrong-ca"]
                )
                self.assertIn(
                    "server name: server.pilot.invalid → wrong.pilot.invalid",
                    changes[pairing + "-hybrid-wrong-name"],
                )
                self.assertIn(
                    "policy: hybrid_required → No native connection policy",
                    changes[pairing + "-hybrid-wrong-name"],
                )
                expected = outcomes[pairing + "-hybrid-wrong-name/1"][1]
                self.assertIn("Trust: hostname_mismatch", expected)
                self.assertIn("Data: not_sent", expected)
        self.assertLess(
            view.headings.index("Rerun the resolved configuration"),
            view.headings.index("Configuration changes and affected pairings"),
        )
        self.assertLess(
            view.headings.index("Accounting"),
            view.headings.index("Expected and actual outcomes"),
        )


if __name__ == "__main__":
    unittest.main()
