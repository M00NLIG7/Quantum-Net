#!/usr/bin/env python3
"""Run the private TLS pilot, verify its reports offline, or replay pinned inputs."""

import argparse
import json
import os
from pathlib import Path
import sys

from tls.contracts import ContractError, ROOT
from tls.recompute import reconstruct
from tls.reporting import render
from tls.runner import Run


def main(arguments=None, *, on_ready=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser(
        "run", help="run the resolved matrix on private Linux endpoints"
    )
    run.add_argument("--manifest", type=Path, default=ROOT / "scenarios/tls/pilot.json")
    replay = commands.add_parser(
        "replay", help="rerun verified inputs with a fresh private identity"
    )
    replay.add_argument("--bundle", type=Path, required=True)
    for command in (run, replay):
        command.add_argument("--output", type=Path, default=ROOT / "results/tls")
        command.add_argument("--image", default="quantum-net-tls:local")
        command.add_argument(
            "--docker-host",
            default=os.environ.get("DOCKER_HOST", "unix:///var/run/docker.sock"),
        )
    report = commands.add_parser(
        "render", help="verify indexed evidence and reconstruct offline reports"
    )
    report.add_argument("--bundle", type=Path, required=True)
    report.add_argument("--formats", default="html,json,junit")
    args = parser.parse_args(arguments)
    try:
        if args.command == "render":
            result = render(args.bundle, args.formats.split(","))
            print(
                json.dumps(
                    {
                        "bundle": str(args.bundle),
                        "counts": result["counts"],
                        "exit_code": result["exit_code"],
                    }
                )
            )
            return result["exit_code"]
        if (
            sys.platform != "linux"
            or not args.docker_host.startswith("unix://")
            or os.environ.get("DOCKER_CONTEXT")
        ):
            raise ContractError(
                "execution requires Linux and an explicit local Unix Docker endpoint without a context environment override"
            )
        source = None
        replay_of = None
        input_root = ROOT
        if args.command == "replay":
            previous = reconstruct(args.bundle)
            source = previous["source_commit"]
            replay_of = {
                key: previous[key]
                for key in (
                    "run_id",
                    "source_commit",
                    "manifest_sha256",
                    "image",
                    "adapters",
                )
            }
            if source is None:
                raise ContractError("an unprovenanced setup failure cannot be replayed")
            input_root = args.bundle
            manifest = args.bundle / "manifest.json"
            if args.output.resolve().is_relative_to(args.bundle.resolve()):
                raise ContractError("replay output must be outside its original bundle")
        else:
            manifest = args.manifest
        run = Run(
            manifest,
            args.output,
            args.image,
            args.docker_host,
            on_ready=on_ready,
            input_root=input_root,
            expected_source=source,
            replay_of=replay_of,
        )
        result, bundle = run.execute()
        print(
            json.dumps(
                {
                    "bundle": str(bundle),
                    "counts": result["counts"],
                    "exit_code": result["exit_code"],
                }
            )
        )
        return result["exit_code"]
    except KeyboardInterrupt:
        print(json.dumps({"error": "cancelled", "exit_code": 130}), file=sys.stderr)
        return 130
    except (ContractError, RuntimeError, OSError, ValueError) as error:
        print(json.dumps({"error": str(error), "exit_code": 2}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
