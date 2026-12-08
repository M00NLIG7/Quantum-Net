"""Approved runner scope: isolated outputs, matched workloads and owned cleanup."""

import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
IMAGE = os.environ.get("QNET_IMAGE", "quantum-net:local")


def docker(*arguments):
    return subprocess.run(
        ["docker", *arguments], capture_output=True, text=True, check=True, timeout=20
    )


class RunnerJourneys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sys.platform != "linux":
            raise unittest.SkipTest("runner journeys require Linux Docker")
        parent = os.environ.get("QNET_RUNNER_OUTPUT")
        if parent:
            Path(parent).mkdir(parents=True, exist_ok=True)
        cls.output = Path(tempfile.mkdtemp(prefix="runner-journeys-", dir=parent))
        if not parent:
            cls.addClassCleanup(shutil.rmtree, cls.output)
        docker("image", "inspect", IMAGE)

    def command(self, *arguments):
        return [
            sys.executable,
            str(ROOT / "run.py"),
            "--image",
            IMAGE,
            "--output-root",
            str(self.output / self._testMethodName),
            *arguments,
        ]

    def result(self, stdout, returncode, expected):
        result = json.loads(stdout)
        output = Path(result["output"])
        self.assertEqual(
            returncode, expected, (output / "container.stderr").read_text()
        )
        self.assertEqual(result["exit"], expected)
        self.assertTrue(result["cleanup"]["removed"], result)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode) & 0o077, 0)
        self.assertEqual(
            docker(
                "ps", "-aq", "--filter", f"label=quantum-net.run={result['run_id']}"
            ).stdout.strip(),
            "",
        )
        return output / "data"

    def run_case(self, *arguments, expected=0):
        process = subprocess.run(
            self.command(*arguments), capture_output=True, text=True, timeout=90
        )
        return self.result(process.stdout, process.returncode, expected)

    def records(self, data, role):
        return [
            json.loads(line)
            for line in (data / f"{role}.jsonl").read_text().splitlines()
        ]

    def test_matched_pq_and_classical_workloads(self):
        for suite in ("mlkem", "x25519"):
            with self.subTest(suite=suite):
                data = self.run_case(
                    "--suite",
                    suite,
                    "--client",
                    "rust",
                    "--server",
                    "go",
                    "--count",
                    "2",
                )
                self.assertEqual(
                    (data / "payload.bin").read_bytes(),
                    (ROOT / "fixtures/payload.txt").read_bytes(),
                )
                for role in ("client", "server"):
                    records = self.records(data, role)
                    self.assertEqual([r["trial_id"] for r in records], [1, 2])
                    self.assertEqual(
                        [r["outcome"] for r in records], ["success", "success"]
                    )

    def test_total_loss_is_bounded_and_leaves_host_qdiscs_unchanged(self):
        before = subprocess.check_output(["tc", "-j", "qdisc", "show"], timeout=5)
        data = self.run_case("--profile", "loss-100", "--timeout", "0.5", expected=1)
        metadata = json.loads((data / "experiment.json").read_text())
        self.assertTrue(metadata["cleanup"]["qdisc_removed"], metadata)
        for role in ("client", "server"):
            records = self.records(data, role)
            self.assertEqual(len(records), 1)
            self.assertIn(records[0]["outcome"], ("failure", "timeout"))
        self.assertEqual(
            subprocess.check_output(["tc", "-j", "qdisc", "show"], timeout=5), before
        )

    def test_optional_capture_contains_packets_and_stops(self):
        data = self.run_case("--capture")
        metadata = json.loads((data / "experiment.json").read_text())
        self.assertTrue(metadata["cleanup"]["capture_stopped"])
        self.assertGreater((data / "capture.pcap").stat().st_size, 24)

    @staticmethod
    def stop(process):
        if process.poll() is None:
            process.terminate()
        try:
            process.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=5)
            raise

    def test_simultaneous_runs_keep_separate_outputs(self):
        processes = []
        for _ in range(2):
            process = subprocess.Popen(
                self.command("--count", "2"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.addCleanup(self.stop, process)
            processes.append(process)
        paths = []
        for process in processes:
            stdout, _ = process.communicate(timeout=90)
            data = self.result(stdout, process.returncode, 0)
            self.assertEqual(len(self.records(data, "client")), 2)
            paths.append(data)
        self.assertNotEqual(paths[0], paths[1])
        self.assertNotEqual(
            (paths[0] / "client.jsonl").stat().st_ino,
            (paths[1] / "client.jsonl").stat().st_ino,
        )

    def event(self, process, predicate):
        deadline = time.monotonic() + 20
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                left = deadline - time.monotonic()
                self.assertGreater(left, 0, "readiness event deadline expired")
                self.assertTrue(selector.select(left), "no readiness event")
                line = process.stdout.readline()
                self.assertTrue(line, "event stream ended before readiness")
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if predicate(value):
                    return value

    def test_cancellation_of_ready_server_cleans_owned_resources(self):
        # Historical events close the race between subscribing and starting Docker.
        events = subprocess.Popen(
            [
                "docker",
                "events",
                "--since",
                str(int(time.time())),
                "--filter",
                "event=start",
                "--filter",
                "label=quantum-net.run",
                "--format",
                "{{json .}}",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self.addCleanup(self.stop, events)
        process = subprocess.Popen(
            self.command("--profile", "loss-100", "--timeout", "10"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(self.stop, process)

        def belongs(event):
            run_id = (
                event.get("Actor", {}).get("Attributes", {}).get("quantum-net.run", "")
            )
            return (
                bool(run_id)
                and (
                    self.output / self._testMethodName / run_id / "request.json"
                ).is_file()
            )

        event = self.event(events, belongs)
        container = event["Actor"]["ID"]
        logs = subprocess.Popen(
            ["docker", "logs", "--follow", container],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        self.addCleanup(self.stop, logs)
        self.event(logs, lambda row: row.get("event") == "ready")
        inspected = json.loads(docker("inspect", container).stdout)[0]
        host = inspected["HostConfig"]
        self.assertEqual(host["NetworkMode"], "none")
        self.assertTrue(host["ReadonlyRootfs"])
        self.assertEqual(set(host["CapDrop"]), {"ALL"})
        self.assertEqual(
            {cap.removeprefix("CAP_") for cap in host["CapAdd"]}, {"NET_ADMIN"}
        )
        status = json.loads(
            docker(
                "exec",
                container,
                "python",
                "-c",
                "import json; from pathlib import Path; "
                "s=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines()); "
                "print(json.dumps({k:s[k].strip() for k in ('CapEff','NoNewPrivs')}))",
            ).stdout
        )
        self.assertEqual(int(status["CapEff"], 16), 1 << 12)
        self.assertEqual(status["NoNewPrivs"], "1")
        run_id = event["Actor"]["Attributes"]["quantum-net.run"]
        outer = self.output / self._testMethodName / run_id
        binds = [mount for mount in inspected["Mounts"] if mount["Type"] == "bind"]
        self.assertEqual(len(binds), 1)
        self.assertEqual(binds[0]["Source"], str(outer / "work"))
        self.assertEqual(binds[0]["Destination"], "/results")
        (outer / "isolation.json").write_text(
            json.dumps({"container": inspected, "kernel": status}, indent=2)
        )
        process.send_signal(signal.SIGTERM)
        stdout, _ = process.communicate(timeout=60)
        data = self.result(stdout, process.returncode, 130)
        metadata = json.loads((data / "experiment.json").read_text())
        self.assertEqual(metadata["status"], "cancelled")
        self.assertTrue(metadata["cleanup"]["qdisc_removed"])
        self.assertEqual(self.records(data, "server")[0]["outcome"], "cancelled")

    def test_connecting_client_failure_accounting(self):
        result = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--cap-drop",
                "ALL",
                "--cap-add",
                "NET_ADMIN",
                "--read-only",
                "--tmpfs",
                "/tmp",
                IMAGE,
                "python",
                "tests/journeys/test_connect.py",
                "-v",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        (self.output / "connecting-clients.log").write_text(
            result.stdout + result.stderr
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_host_interface_argument_is_refused(self):
        result = subprocess.run(
            self.command("--interface", "lo"), capture_output=True, text=True, timeout=5
        )
        self.assertEqual(result.returncode, 2)
        self.assertFalse((self.output / self._testMethodName).exists())


if __name__ == "__main__":
    unittest.main()
