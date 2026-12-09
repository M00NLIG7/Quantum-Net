"""The accepted lifecycle/report contract preserves failed setup and rejects malformed evidence."""

import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

from tls.bundle import encoded
from tls.contracts import ROOT, read_json
from tls.runner import Run


class Counts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.active = False
        self.depth = 0
        self.tag = None
        self.number = None
        self.values = {}

    def handle_starttag(self, tag, attrs):
        if tag == "div" and dict(attrs).get("class") == "counts":
            self.active = True
        if self.active:
            if tag == "div":
                self.depth += 1
            self.tag = tag

    def handle_endtag(self, tag):
        if self.active and tag == "div":
            self.depth -= 1
            if not self.depth:
                self.active = False
        self.tag = None

    def handle_data(self, data):
        if self.active and self.tag == "strong":
            self.number = int(data)
        elif self.active and self.tag == "span":
            self.values[data.replace(" ", "_")] = self.number


def failed_setup(directory):
    # The nonexistent socket and image prevent this test from starting workloads,
    # even in a clean checkout on a host with a usable Docker daemon.
    run = Run(
        ROOT / "scenarios/tls/pilot.json",
        directory / "runs",
        "sha256:" + "0" * 64,
        "unix://" + str(directory / "absent.sock"),
    )
    return run.execute()


class TLSSetupReportsTests(unittest.TestCase):
    def test_real_setup_failure_preserves_all_scheduled_slots_and_views(self):
        with tempfile.TemporaryDirectory() as directory:
            result, bundle = failed_setup(Path(directory))
            planned = sum(case["trials"] for case in result["manifest"]["cases"])
            self.assertIsNotNone(result["setup_error"])
            self.assertEqual(result["exit_code"], 2)
            self.assertEqual(result["counts"]["planned"], planned)
            self.assertEqual(result["counts"]["not_started"], planned)
            self.assertEqual(result["counts"]["attempted"], 0)
            self.assertEqual(result["counts"]["error"], planned)
            self.assertTrue(result["cleanup"]["complete"])
            self.assertEqual(
                read_json(bundle / "identity-cleanup.json")["state"], "not_created"
            )
            self.assertEqual(read_json(bundle / "report.json"), result)
            document = Counts()
            document.feed((bundle / "report.html").read_text())
            self.assertEqual(document.values, result["counts"])
            suite = ET.fromstring((bundle / "junit.xml").read_bytes())
            self.assertEqual(suite.attrib["tests"], str(planned))
            self.assertEqual(suite.attrib["errors"], str(planned))
            self.assertEqual(suite.attrib["failures"], "0")
            self.assertEqual(len(suite.findall("testcase/error")), planned)
            self.assertEqual(len(suite.findall("testcase")), planned)

    def test_malformed_indexed_cleanup_is_an_evidence_error_not_a_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            result, bundle = failed_setup(Path(directory))
            path = f"cases/{result['cases'][0]['case_id']}/1/cleanup.json"
            data = encoded([{}])
            (bundle / path).write_bytes(data)
            index = read_json(bundle / "evidence.json")
            entry = next(item for item in index["entries"] if item["path"] == path)
            entry.update(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
            (bundle / "evidence.json").write_bytes(encoded(index))
            process = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "tls_pilot.py"),
                    "render",
                    "--bundle",
                    str(bundle),
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(process.returncode, 2, process.stderr)
            self.assertIn("error", json.loads(process.stderr))


if __name__ == "__main__":
    unittest.main()
