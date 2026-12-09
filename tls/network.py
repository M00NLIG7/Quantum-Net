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
    if (
        not isinstance(state, dict)
        or set(state) != {"link", "qdisc", "offloads"}
        or not isinstance(state["link"], list)
        or not isinstance(state["qdisc"], str)
        or not isinstance(state["offloads"], str)
    ):
        raise EvidenceError("invalid_network_reading")
    links = state["link"]
    if (
        len(links) != 1
        or not isinstance(links[0], dict)
        or links[0].get("ifname") != "eth0"
        or links[0].get("mtu") != network["mtu"]
    ):
        raise EvidenceError("effective_mtu_mismatch")
    roots = re.findall(
        r"^qdisc (\S+) (\S+) root([^\n]*)\n\s*Sent (\d+) bytes (\d+) pkt \(dropped (\d+), overlimits (\d+) requeues (\d+)\)",
        state["qdisc"],
        re.MULTILINE,
    )
    impaired = bool(network["delay_ms"] or network["loss_percent"])
    if len(roots) != 1 or roots[0][0] != ("netem" if impaired else "noqueue"):
        raise EvidenceError("missing_or_mismatched_qdisc_counters")
    root = roots[0]
    controls = root[2]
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
                controls,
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
    link = links[0]
    if (
        any(
            type(link.get(key)) is not int or link[key] <= 0
            for key in ("ifindex", "link_index")
        )
        or not isinstance(link.get("address"), str)
        or re.fullmatch(
            r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", link["address"], re.IGNORECASE
        )
        is None
    ):
        raise EvidenceError("missing_interface_identity")
    statistics = link.get("stats64", link.get("stats"))
    counters = {}
    if not isinstance(statistics, dict):
        raise EvidenceError("missing_interface_counters")
    for direction in ("rx", "tx"):
        values = statistics.get(direction)
        if (
            not isinstance(values, dict)
            or not {"bytes", "packets", "errors", "dropped"}.issubset(values)
            or any(
                type(value) is not int or not 0 <= value <= 2**64 - 1
                for value in values.values()
            )
        ):
            raise EvidenceError("invalid_interface_counters")
        counters.update(
            {
                direction + "." + key: values[key]
                for key in ("bytes", "packets", "errors", "dropped")
            }
        )
    qdisc = dict(
        zip(
            ("bytes", "packets", "dropped", "overlimits", "requeues"),
            map(int, root[3:]),
        )
    )
    if any(value > 2**64 - 1 for value in qdisc.values()):
        raise EvidenceError("invalid_qdisc_counters")
    seed = re.findall(r"\bseed (\d+)\b", controls)
    return {
        "identity": (
            link["ifindex"],
            link["ifname"],
            link["address"],
            link["link_index"],
        ),
        "qdisc_identity": (root[0], root[1], tuple(seed)),
        "counters": counters,
        "qdisc": qdisc,
    }


def check_network_evidence(network, before, after, observation):
    if (
        not isinstance(before, dict)
        or not isinstance(after, dict)
        or set(before) != {"client", "server"}
        or set(after) != {"client", "server"}
    ):
        raise EvidenceError("missing_network_endpoint")
    deltas = {}
    for role in ("client", "server"):
        first, last = (
            check_effective(network, before[role]),
            check_effective(network, after[role]),
        )
        if (
            first["identity"] != last["identity"]
            or first["qdisc_identity"] != last["qdisc_identity"]
        ):
            raise EvidenceError("network_identity_changed")
        delta = {}
        for field in ("counters", "qdisc"):
            delta[field] = {
                key: value - first[field][key] for key, value in last[field].items()
            }
            if any(value < 0 for value in delta[field].values()):
                raise EvidenceError("network_counter_regression")
        if observation["handshake"] in ("established", "rejected") and any(
            delta["counters"][direction + "." + key] <= 0
            for direction in ("tx", "rx")
            for key in ("packets", "bytes")
        ):
            raise EvidenceError("missing_interface_traffic_evidence")
        deltas[role] = delta
    if network["profile"] == "loss-100":
        if deltas["client"]["qdisc"]["dropped"] <= 0 or any(
            deltas[role]["qdisc"][key] != 0
            for role in deltas
            for key in ("packets", "bytes")
        ):
            raise EvidenceError("missing_total_loss_drop_evidence")
    elif network["profile"] in ("delay", "loss-1"):
        if (
            deltas["client"]["qdisc"]["packets"] + deltas["client"]["qdisc"]["dropped"]
            <= 0
        ):
            raise EvidenceError("missing_impairment_traffic_evidence")
        if observation["handshake"] == "established" and any(
            deltas[role]["qdisc"][key] <= 0
            for role in deltas
            for key in ("packets", "bytes")
        ):
            raise EvidenceError("missing_egress_traffic_evidence")
    return deltas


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
