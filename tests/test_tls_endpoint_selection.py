"""The approved local-daemon boundary keeps the caller's selection throughout ownership."""

import os
from pathlib import Path
import unittest
from unittest.mock import patch
import uuid

from tls.contracts import read_json
from tls.docker import Endpoints


class TLSEndpointSelectionTests(unittest.TestCase):
    def test_explicit_endpoint_is_retained_despite_environment_defaults(self):
        manifest = read_json(
            Path(__file__).resolve().parents[1] / "scenarios/tls/pilot.json"
        )
        selected = "unix:///var/run/docker.sock"
        with patch.dict(
            os.environ,
            {"DOCKER_HOST": "unix:///tmp/other.sock", "DOCKER_CONTEXT": "other"},
        ):
            endpoints = Endpoints(
                "sha256:" + "0" * 64,
                uuid.uuid4().hex,
                manifest["cases"][0]["network"],
                docker_host=selected,
            )
            self.assertEqual(endpoints.host, selected)
            self.assertEqual(endpoints.resources, [])


if __name__ == "__main__":
    unittest.main()
