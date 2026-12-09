"""A real cancellation inside provenance cleanup must not abandon an owned helper."""

import os
from pathlib import Path
import signal
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tls import provenance
from tls.contracts import ROOT
from tls.resources import cleanup_owned, discover_owned_containers
from tls.runner import Run


@unittest.skipUnless(
    sys.platform == "linux" and os.environ.get("QNET_TLS_IMAGE"),
    "requires the source-bound Linux TLS image",
)
class TLSHelperCleanupTests(unittest.TestCase):
    def test_interrupt_during_cleanup_finishes_removal_before_cancellation(self):
        for signum in (signal.SIGINT, signal.SIGTERM):
            with (
                self.subTest(signal=signum),
                tempfile.TemporaryDirectory() as directory,
            ):
                run = Run(
                    ROOT / "scenarios/tls/pilot.json",
                    directory,
                    os.environ["QNET_TLS_IMAGE"],
                    os.environ.get("DOCKER_HOST", "unix:///var/run/docker.sock"),
                )
                receipt = {"state": "not_created", "complete": True, "resources": []}
                old_handler = signal.signal(signum, run.interrupt)
                original = provenance.cleanup_owned
                triggered = False

                def interrupt_cleanup(*args, **kwargs):
                    nonlocal triggered
                    if not triggered:
                        triggered = True
                        os.kill(os.getpid(), signum)
                    return original(*args, **kwargs)

                provenance.cleanup_owned = interrupt_cleanup
                try:
                    with self.assertRaises(KeyboardInterrupt):
                        provenance.inspect(
                            run.image_reference, run.run_id, run.host, cleanup=receipt
                        )
                    self.assertTrue(triggered)
                    self.assertTrue(run.cancelled)
                    self.assertTrue(receipt["complete"])
                    self.assertEqual(receipt["state"], "removed")
                    self.assertEqual(len(receipt["resources"]), 1)
                    self.assertTrue(receipt["resources"][0]["removed"])
                    self.assertEqual(
                        discover_owned_containers(
                            run.run_id,
                            "qntls-provenance-" + run.run_id,
                            docker_host=run.host,
                        ),
                        [],
                    )
                finally:
                    provenance.cleanup_owned = original
                    signal.signal(signum, old_handler)
                    resources = discover_owned_containers(
                        run.run_id,
                        "qntls-provenance-" + run.run_id,
                        docker_host=run.host,
                    )
                    self.assertTrue(
                        cleanup_owned(run.run_id, resources, docker_host=run.host)[
                            "complete"
                        ]
                    )


if __name__ == "__main__":
    unittest.main()
