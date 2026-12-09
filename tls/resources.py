"""Bounded processes and identity-checked disposal of this run's resources."""

from dataclasses import dataclass
import json
import os
import re
import select
import selectors
import signal
import subprocess
import time

from tls.contracts import ContractError, validate

OWNER_LABEL = "quantum-net.tls.run"
IDENTIFIER = re.compile(r"^[0-9a-f]{64}$")


class CommandError(RuntimeError):
    def __init__(self, reason, stdout=b"", stderr=b"", returncode=None):
        super().__init__(reason)
        self.reason = reason
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


class Process:
    def __init__(
        self, arguments, timeout, *, data=None, input_file=None, limit=2 * 1024 * 1024
    ):
        if not hasattr(os, "pidfd_open"):
            raise CommandError("linux_process_monitor_unavailable")
        if timeout <= 0:
            raise CommandError("command_budget_exhausted")
        if data is not None and input_file is not None:
            raise CommandError("ambiguous_command_input")
        if data is not None and len(data) > 4096:
            raise CommandError("command_input_exceeds_bound")
        self.selector = selectors.DefaultSelector()
        try:
            self.process = subprocess.Popen(
                arguments,
                stdin=input_file
                if input_file is not None
                else (subprocess.PIPE if data is not None else subprocess.DEVNULL),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
        except BaseException:
            self.selector.close()
            raise
        self.deadline = time.monotonic() + timeout
        self.work_deadline = self.deadline - min(0.5, timeout / 2)
        self.closed = False
        self.limit = limit
        self.stdout = bytearray()
        self.stderr = bytearray()
        self.pidfd = None
        try:
            self.pidfd = os.pidfd_open(self.process.pid)
            self.selector.register(
                self.process.stdout, selectors.EVENT_READ, self.stdout
            )
            self.selector.register(
                self.process.stderr, selectors.EVENT_READ, self.stderr
            )
            if data is not None:
                self.process.stdin.write(data)
                self.process.stdin.close()
                self.process.stdin = None
        except BaseException:
            self.stop()
            raise

    def failure(self, reason, returncode=None):
        stdout = bytes(self.stdout[: self.limit])
        stderr = bytes(self.stderr[: self.limit - len(stdout)])
        return CommandError(reason, stdout, stderr, returncode)

    def pump(self, deadline=None):
        until = (
            min(self.work_deadline, deadline)
            if deadline is not None
            else self.work_deadline
        )
        left = until - time.monotonic()
        if left <= 0:
            raise self.failure("command_timeout")
        for key, _ in self.selector.select(left):
            block = os.read(key.fileobj.fileno(), 65536)
            if not block:
                self.selector.unregister(key.fileobj)
                key.fileobj.close()
                continue
            key.data.extend(block)
            if len(self.stdout) + len(self.stderr) > self.limit:
                raise self.failure("command_output_exceeds_bound")

    def exited(self):
        if self.closed:
            return self.process.returncode is not None
        return bool(select.select([self.pidfd], [], [], 0)[0])

    def finish(self, *, check=True):
        try:
            while self.selector.get_map():
                self.pump()
            left = self.work_deadline - time.monotonic()
            if left <= 0:
                raise self.failure("command_timeout")
            if not select.select([self.pidfd], [], [], left)[0]:
                raise self.failure("command_timeout")
            self.stop()
            status = self.process.returncode
            if check and status:
                raise self.failure("command_failed", status)
            return bytes(self.stdout), bytes(self.stderr), status
        except subprocess.TimeoutExpired as error:
            raise self.failure("command_timeout") from error
        finally:
            self.stop()

    def stop(self):
        if self.closed:
            return
        until = min(self.deadline, time.monotonic() + 0.5)
        previous_mask = signal.pthread_sigmask(
            signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM}
        )
        try:
            # Do not reap the leader until both group signals are sent. Its
            # reserved PID prevents signalling a recycled, unrelated group ID.
            for signum in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(self.process.pid, signum)
                except ProcessLookupError:
                    pass
                if signum == signal.SIGTERM and self.pidfd is not None:
                    select.select(
                        [self.pidfd], [], [], max(0, min(0.1, until - time.monotonic()))
                    )
            try:
                self.process.wait(timeout=max(0.001, until - time.monotonic()))
            except subprocess.TimeoutExpired as error:
                raise CommandError("process_cleanup_timeout") from error
        finally:
            try:
                for key in list(self.selector.get_map().values()):
                    self.selector.unregister(key.fileobj)
                    key.fileobj.close()
                self.selector.close()
                if self.pidfd is not None:
                    os.close(self.pidfd)
                    self.pidfd = None
                for stream in (self.process.stdout, self.process.stderr):
                    if stream is not None and not stream.closed:
                        stream.close()
                if self.process.stdin is not None:
                    try:
                        self.process.stdin.close()
                    except BrokenPipeError:
                        pass
                    self.process.stdin = None
            finally:
                self.closed = True
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)


def command(
    arguments,
    timeout=5,
    *,
    data=None,
    input_file=None,
    check=True,
    limit=2 * 1024 * 1024,
):
    process = Process(arguments, timeout, data=data, input_file=input_file, limit=limit)
    return process.finish(check=check)


@dataclass(frozen=True)
class Resource:
    kind: str
    id: str
    owner: str

    def __post_init__(self):
        if self.kind not in ("container", "network") or not IDENTIFIER.fullmatch(
            self.id
        ):
            raise ContractError("invalid owned resource identity")
        if not re.fullmatch(r"[0-9a-f]{32}", self.owner):
            raise ContractError("invalid resource owner")


def may_remove(run_id, resource, observed_id, observed_owner):
    return (
        bool(run_id)
        and resource.kind in ("container", "network")
        and resource.owner == run_id
        and observed_owner == run_id
        and observed_id == resource.id
    )


def inspect_identity(resource, timeout, *, docker_host=None):
    labels = ".Config.Labels" if resource.kind == "container" else ".Labels"
    template = "[{{json .Id}},{{json (index " + labels + ' "' + OWNER_LABEL + '")}}]'
    stdout, _, _ = command(
        [
            "docker",
            *(["--host", docker_host] if docker_host else []),
            resource.kind,
            "inspect",
            "--format",
            template,
            resource.id,
        ],
        timeout,
    )
    value = json.loads(stdout)
    if not isinstance(value, list) or len(value) != 2:
        raise CommandError("invalid_resource_observation")
    return value[0], value[1]


def discover_owned_containers(run_id, name, timeout=5, *, docker_host):
    identifiers = (
        command(
            [
                "docker",
                "--host",
                docker_host,
                "container",
                "ls",
                "--all",
                "--no-trunc",
                "--filter",
                "label=" + OWNER_LABEL + "=" + run_id,
                "--filter",
                "name=^/" + re.escape(name) + "(-|$)",
                "--format",
                "{{.ID}}",
            ],
            timeout,
        )[0]
        .decode()
        .splitlines()
    )
    return [Resource("container", identifier, run_id) for identifier in identifiers]


def cleanup_receipt(value, run_id, *, lifecycle=False):
    fields = {"complete", "resources"} | ({"state"} if lifecycle else set())
    if (
        not isinstance(value, dict)
        or set(value) != fields
        or type(value["complete"]) is not bool
        or not isinstance(value["resources"], list)
    ):
        raise ContractError("invalid cleanup receipt")
    seen = set()
    for resource in value["resources"]:
        validate("resource", resource)
        identity = (resource["kind"], resource["id"])
        if resource["owner"] != run_id or identity in seen:
            raise ContractError("cleanup ownership or identity conflicts")
        if resource["removed"] != (resource["reason"] == "removed"):
            raise ContractError("cleanup removal and reason conflict")
        seen.add(identity)
    if value["complete"] and any(not item["removed"] for item in value["resources"]):
        raise ContractError("cleanup completeness conflicts with receipts")
    if lifecycle:
        state = value["state"]
        if (
            state not in ("not_created", "removed", "cleanup_failed")
            or value["complete"] != (state != "cleanup_failed")
            or (state == "not_created" and value["resources"])
        ):
            raise ContractError("cleanup lifecycle state conflicts")
    return value


def cleanup_owned(run_id, resources, timeout=5, *, docker_host=None):
    deadline = time.monotonic() + timeout
    receipts = []
    for resource in reversed(resources):
        receipt = {
            "kind": resource.kind,
            "id": resource.id,
            "owner": resource.owner,
            "removed": False,
            "reason": "cleanup_failed",
        }
        try:
            observed_id, observed_owner = inspect_identity(
                resource, deadline - time.monotonic(), docker_host=docker_host
            )
            if not may_remove(run_id, resource, observed_id, observed_owner):
                receipt["reason"] = "identity_mismatch"
            else:
                arguments = [
                    "docker",
                    *(["--host", docker_host] if docker_host else []),
                    resource.kind,
                    "rm",
                ]
                if resource.kind == "container":
                    arguments.append("--force")
                arguments.append(resource.id)
                command(arguments, deadline - time.monotonic())
                receipt.update(removed=True, reason="removed")
        except (CommandError, OSError, ValueError):
            receipt["reason"] = "cleanup_failed"
        receipts.append(receipt)
    return {
        "complete": all(item["removed"] for item in receipts),
        "resources": receipts,
    }
