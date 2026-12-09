"""Apply and read bounded impairments only inside the owned endpoint namespaces."""

import re

from tls.contracts import decode
from tls.observations import EvidenceError


def snapshot(endpoints, role):
    identifier = endpoints.containers[role]
    prefix = ["exec", identifier]
    return {
        "link": decode(
            endpoints.call([*prefix, "ip", "-j", "-s", "link", "show", "dev", "eth0"])
        ),
        "qdisc": endpoints.call(
            [*prefix, "tc", "-s", "qdisc", "show", "dev", "eth0"]
        ).decode(),
        "offloads": endpoints.call([*prefix, "ethtool", "-k", "eth0"]).decode(),
    }


def check_effective(network, state):
    links = state["link"]
    if (
        len(links) != 1
        or links[0]["ifname"] != "eth0"
        or links[0]["mtu"] != network["mtu"]
    ):
        raise EvidenceError("effective_mtu_mismatch")
    roots = re.findall(r"^qdisc (\S+) .* root\b", state["qdisc"], re.MULTILINE)
    impaired = bool(network["delay_ms"] or network["loss_percent"])
    if roots != (["netem"] if impaired else ["noqueue"]):
        raise EvidenceError("effective_qdisc_mismatch")
    for field, label, suffix in (
        ("delay_ms", "delay", "ms"),
        ("loss_percent", "loss", "%"),
        ("seed", "seed", ""),
    ):
        if network[field] is not None and network[field] != 0:
            value = str(network[field])
            if not re.search(
                r"\b"
                + label
                + r"\s+"
                + re.escape(value)
                + r"(?:\.0+)?"
                + suffix
                + r"(?=\s|$)",
                state["qdisc"],
            ):
                raise EvidenceError("effective_" + label + "_mismatch")
    if network["capture"]:
        for name in (
            "tcp-segmentation-offload",
            "generic-segmentation-offload",
            "generic-receive-offload",
            "large-receive-offload",
        ):
            if not re.search(
                r"^" + name + r": off(?: \[fixed\])?$", state["offloads"], re.MULTILINE
            ):
                raise EvidenceError("capture_offload_not_disabled")
    if not isinstance(links[0].get("stats64", links[0].get("stats")), dict):
        raise EvidenceError("missing_interface_counters")


def configure(endpoints):
    network = endpoints.network
    for role, identifier in endpoints.containers.items():
        prefix = ["exec", identifier]
        if network["mtu"] != 1500:
            endpoints.call(
                [
                    *prefix,
                    "ip",
                    "link",
                    "set",
                    "dev",
                    "eth0",
                    "mtu",
                    str(network["mtu"]),
                ]
            )
        if network["capture"]:
            endpoints.call(
                [
                    *prefix,
                    "ethtool",
                    "-K",
                    "eth0",
                    "tso",
                    "off",
                    "gso",
                    "off",
                    "gro",
                    "off",
                ]
            )
        if network["delay_ms"] or network["loss_percent"]:
            arguments = [
                *prefix,
                "tc",
                "qdisc",
                "replace",
                "dev",
                "eth0",
                "root",
                "netem",
            ]
            if network["delay_ms"]:
                arguments += ["delay", str(network["delay_ms"]) + "ms"]
            if network["loss_percent"]:
                arguments += ["loss", "random", str(network["loss_percent"]) + "%"]
            if network["seed"] is not None:
                arguments += ["seed", str(network["seed"])]
            endpoints.call(arguments)
    states = {role: snapshot(endpoints, role) for role in endpoints.containers}
    for state in states.values():
        check_effective(network, state)
    return states
