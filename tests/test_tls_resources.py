"""Owned cleanup decisions and bounded real subprocesses from the TLS contract."""

import itertools
import os
from pathlib import Path
import shutil
import signal
import tempfile
import unittest

from tls.contracts import ContractError
from tls.resources import CommandError, Process, Resource, command, may_remove

ROOT = Path(__file__).resolve().parents[1]


class TLSResourceTests(unittest.TestCase):
    def test_real_subprocess_preserves_public_fixture_bytes(self):
        output, diagnosis, status = command(
            [shutil.which("cat"), str(ROOT / "fixtures/payload.txt")], timeout=2
        )
        self.assertEqual(output, (ROOT / "fixtures/payload.txt").read_bytes())
        self.assertEqual(diagnosis, b"")
        self.assertEqual(status, 0)

    def test_output_bound_stops_and_reaps_the_owned_child(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "payload.txt"
            payload = (ROOT / "fixtures/payload.txt").read_bytes() * 4096
            path.write_bytes(payload)
            process = Process([shutil.which("cat"), str(path)], 2, limit=1024)
            try:
                with self.assertRaises(CommandError) as failure:
                    process.finish()
                self.assertEqual(
                    failure.exception.reason, "command_output_exceeds_bound"
                )
                self.assertEqual(failure.exception.stdout, payload[:1024])
                self.assertIsNotNone(process.process.poll())
                process.stop()
            finally:
                if process.process.poll() is None:
                    process.process.kill()
                    process.process.wait(timeout=1)

    def test_blocked_real_reader_has_a_bounded_terminal_error(self):
        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / "public-input"
            os.mkfifo(fifo, 0o600)
            process = Process([shutil.which("cat"), str(fifo)], 1)
            previous = signal.getsignal(signal.SIGALRM)

            def overrun(signum, frame):
                raise AssertionError("owned process exceeded the test's outer budget")

            signal.signal(signal.SIGALRM, overrun)
            signal.alarm(3)
            try:
                with self.assertRaises(CommandError) as failure:
                    process.finish()
                self.assertEqual(failure.exception.reason, "command_timeout")
                self.assertIsNotNone(process.process.poll())
                process.stop()
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, previous)
                if process.process.poll() is None:
                    process.process.kill()
                    process.process.wait(timeout=1)

    def test_cleanup_authorization_across_144_identity_combinations(self):
        owners = ("1" * 32, "2" * 32)
        identifiers = ("1" * 64, "2" * 64, "3" * 64)
        permitted = {
            (owner, kind, owner, owner, identity, True)
            for owner, kind, identity in itertools.product(
                owners, ("container", "network"), identifiers
            )
        }
        for (
            actor,
            kind,
            recorded_owner,
            observed_owner,
            identity,
            matches,
        ) in itertools.product(
            owners,
            ("container", "network"),
            owners,
            (*owners, None),
            identifiers,
            (False, True),
        ):
            resource = Resource(kind, identity, recorded_owner)
            observed_id = identity if matches else "f" * 64
            expected = (
                actor,
                kind,
                recorded_owner,
                observed_owner,
                identity,
                matches,
            ) in permitted
            self.assertEqual(
                may_remove(actor, resource, observed_id, observed_owner), expected
            )

    def test_resource_records_cannot_be_arbitrary_docker_operands(self):
        for kind, identity, owner in (
            ("image", "1" * 64, "1" * 32),
            ("container", "--all", "1" * 32),
            ("network", "1" * 64, "foreign"),
        ):
            with (
                self.subTest(kind=kind, identity=identity),
                self.assertRaises(ContractError),
            ):
                Resource(kind, identity, owner)


if __name__ == "__main__":
    unittest.main()
