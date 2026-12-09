"""Finite native exchanges on already-owned endpoint containers."""

import json
import os
import selectors
import time

from tls.capture import Capture, inspect_capture
from tls.contracts import decode, validate
from tls.observations import EvidenceError, native_observation, parse_events
from tls.resources import Process


def request(case, run_id, trial, role, address):
    return {
        "schema": "quantum-net.tls-adapter-request/v1",
        "run_id": run_id,
        "case_id": case["id"],
        "trial": trial,
        "role": role,
        "host": address,
        "port": 18443,
        "groups": case[role + "_groups"],
        "initial_share": case["client_initial_share"]
        if role == "client"
        else "default",
        "server_name": case["server_name"],
        "deadline_ms": case["deadline_seconds"] * 1000,
        "connections": 1,
        "mss": case["network"]["mss"],
    }


def prepare_identity(endpoints, fixture, trust):
    if endpoints.identity:
        return endpoints.identity.metadata
    server, client = (endpoints.containers[role] for role in ("server", "client"))
    metadata = decode(
        endpoints.call(["exec", server, "tls-certificates", "/run/pilot"])
    )
    endpoints.call(["exec", client, "mkdir", "-m", "700", "/run/pilot"])
    certificate = "wrong-ca.pem" if trust == "wrong_ca" else "ca.pem"
    ca = endpoints.call(["exec", server, "cat", "/run/pilot/" + certificate])
    endpoints.call(["exec", "-i", client, "tee", "/run/pilot/ca.pem"], data=ca)
    # Docker's archive-copy API cannot see files created in the endpoint tmpfs.
    # Stream the public fixture through exec without exporting private identity files.
    for identifier in (server, client):
        with fixture.open("rb") as incoming:
            endpoints.call(
                ["exec", "-i", identifier, "tee", "/run/pilot/payload.txt"],
                input_file=incoming,
            )
    return metadata


def await_ready(process, value, deadline):
    while b"\n" not in process.stdout:
        if process.exited():
            raise EvidenceError("server_exited_before_readiness")
        process.pump(deadline)
    first = validate("event", decode(bytes(process.stdout).splitlines()[0]))
    if (
        any(first[key] != value[key] for key in ("run_id", "case_id", "trial", "role"))
        or first["sequence"] != 1
        or first["kind"] != "ready"
    ):
        raise EvidenceError("invalid_server_readiness")
    if first["content"] != {"address": value["host"], "port": value["port"]}:
        raise EvidenceError("listener_address_mismatch")


def collect(processes):
    # Drain both peers together: a full server trace pipe must not stall its
    # handshake while the controller waits for the client's terminal record.
    finished = {}
    with selectors.DefaultSelector() as selector:
        for process in processes:
            for key in process.selector.get_map().values():
                selector.register(
                    key.fileobj, selectors.EVENT_READ, (process, key.data)
                )
        while selector.get_map():
            active = [process for process in processes if process.selector.get_map()]
            remaining = (
                min(process.work_deadline for process in active) - time.monotonic()
            )
            if remaining <= 0:
                raise EvidenceError("endpoint_collection_timeout")
            for key, _ in selector.select(remaining):
                process, buffer = key.data
                block = os.read(key.fileobj.fileno(), 65536)
                if not block:
                    selector.unregister(key.fileobj)
                    process.selector.unregister(key.fileobj)
                    key.fileobj.close()
                    if not process.selector.get_map():
                        finished[process] = process.finish(check=False)
                else:
                    buffer.extend(block)
                    if len(process.stdout) + len(process.stderr) > process.limit:
                        raise EvidenceError("endpoint_output_exceeds_bound")
    return [
        finished[process] if process in finished else process.finish(check=False)
        for process in processes
    ]


def stop_processes(processes, outputs):
    failure = None
    for role, process in reversed(processes):
        try:
            process.stop()
        except BaseException as error:
            if failure is None:
                failure = error
        finally:
            field = "data" if role == "capture" else "stdout"
            outputs.setdefault(
                role,
                {
                    field: bytes(process.stdout),
                    "stderr": bytes(process.stderr),
                    "exit": process.process.returncode,
                },
            )
    if failure is not None:
        raise failure


def native_exchange(
    endpoints, case, trial, fixture_sha256, *, artifacts=None, on_attempt=None
):
    processes = []
    outputs = artifacts if artifacts is not None else {}
    capture = None
    try:
        if case["network"]["capture"]:
            capture = Capture(endpoints, case["deadline_seconds"])
        for role in ("server", "client"):
            value = request(
                case,
                endpoints.run_id,
                trial,
                role,
                "0.0.0.0" if role == "server" else endpoints.addresses["server"],
            )
            if role == "client" and processes[0].exited():
                raise EvidenceError("server_exited_before_client_start")
            if role == "client" and on_attempt is not None:
                on_attempt()
            process = Process(
                [
                    "docker",
                    "--host",
                    endpoints.host,
                    "exec",
                    *(
                        ["--user", endpoints.native_user]
                        if endpoints.native_user
                        else []
                    ),
                    "-i",
                    endpoints.containers[role],
                    "tls-" + case[role],
                    "serve" if role == "server" else "connect",
                ],
                case["deadline_seconds"] + 1,
                data=json.dumps(value).encode(),
            )
            processes.append(process)
            if role == "server":
                await_ready(process, value, endpoints.deadline)
        completed = collect(processes + ([capture.process] if capture else []))
        for role, output in zip(("server", "client"), completed):
            data, stderr, status = output
            outputs[role] = {
                "events": parse_events(data, endpoints.run_id, case["id"], trial, role),
                "stdout": data,
                "stderr": stderr,
                "exit": status,
            }
        for output in outputs.values():
            records = output["events"]
            if records[-1]["content"]["exit"] != output["exit"]:
                raise EvidenceError("endpoint_exit_conflict")
            connections = sum(record["kind"] == "handshake" for record in records)
            if (
                records[-1]["content"]["connections"] != connections
                or connections > 1
                or any(
                    record["content"].get("connection", 0) != 0 for record in records
                )
            ):
                raise EvidenceError("native_connection_count_conflict")
        observation, timing = native_observation(
            case,
            outputs["client"]["events"],
            outputs["server"]["events"],
            fixture_sha256,
        )
        if capture:
            data, stderr, status = completed[2]
            if status != 0:
                raise EvidenceError("capture_failed")
            capture_records = [decode(line) for line in stderr.splitlines()]
            if (
                len(capture_records) != 2
                or capture_records[-1].get("schema") != "quantum-net.tls-capture/v1"
                or capture_records[-1].get("kind") != "terminal"
                or capture_records[-1].get("bytes") != len(data)
                or capture_records[-1].get("kernel_drops") != 0
            ):
                raise EvidenceError("missing_capture_terminal_evidence")
            summary = inspect_capture(data)
            if (
                summary["group"] != observation["group_id"]
                or summary["hrr"] != observation["hrr"]
                or summary["client_hellos"] != (2 if observation["hrr"] else 1)
            ):
                raise EvidenceError("capture_negotiation_conflict")
            outputs["capture"] = {
                "data": data,
                "stderr": stderr,
                "exit": status,
                "summary": summary,
            }
        return observation, timing, outputs
    finally:
        owned = list(zip(("server", "client"), processes))
        if capture:
            owned.append(("capture", capture.process))
        stop_processes(owned, outputs)
