"""Read typed endpoints and independently decode public TLS hello messages."""

from tls.contracts import ContractError, decode, validate
from tls.verdicts import blank_observation

HRR = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


class EvidenceError(ContractError):
    pass


class Reader:
    def __init__(self, data):
        self.data = data
        self.position = 0

    def take(self, count):
        if count < 0 or self.position + count > len(self.data):
            raise EvidenceError("truncated_public_handshake")
        result = self.data[self.position : self.position + count]
        self.position += count
        return result

    def integer(self, width):
        return int.from_bytes(self.take(width), "big")

    def vector(self, width):
        return self.take(self.integer(width))

    def done(self):
        if self.position != len(self.data):
            raise EvidenceError("trailing_public_handshake_data")


def hello(message):
    if len(message) > 65536:
        raise EvidenceError("public_handshake_exceeds_bound")
    frame = Reader(message)
    kind = frame.integer(1)
    body = Reader(frame.take(frame.integer(3)))
    frame.done()
    if kind not in (1, 2) or body.integer(2) != 0x0303:
        raise EvidenceError("unexpected_public_handshake")
    random = body.take(32)
    session = body.vector(1)
    if len(session) > 32:
        raise EvidenceError("invalid_legacy_session_id")
    if kind == 1:
        ciphers = body.vector(2)
        if len(ciphers) < 2 or len(ciphers) % 2 or body.vector(1) != b"\x00":
            raise EvidenceError("invalid_client_hello")
    else:
        body.take(2)
        if body.integer(1) != 0:
            raise EvidenceError("invalid_server_compression")
    extensions = Reader(body.vector(2))
    body.done()
    values = {}
    while extensions.position < len(extensions.data):
        identity = extensions.integer(2)
        data = extensions.vector(2)
        if identity in values:
            raise EvidenceError("duplicate_hello_extension")
        values[identity] = data
    if 43 not in values:
        raise EvidenceError("missing_tls13_version_extension")
    if kind == 2 and values[43] != b"\x03\x04":
        raise EvidenceError("server_hello_version_mismatch")
    if kind == 1:
        versions = Reader(values[43])
        offered = Reader(versions.vector(1))
        versions.done()
        choices = []
        while offered.position < len(offered.data):
            choices.append(offered.integer(2))
        if 0x0304 not in choices:
            raise EvidenceError("client_did_not_offer_tls13")
    result = {
        "type": kind,
        "hrr": kind == 2 and random == HRR,
        "groups": [],
        "shares": [],
        "group": None,
    }
    if kind == 1 and 10 in values:
        field = Reader(values[10])
        groups = Reader(field.vector(2))
        field.done()
        while groups.position < len(groups.data):
            result["groups"].append(groups.integer(2))
    if 51 in values:
        field = Reader(values[51])
        if kind == 1:
            shares = Reader(field.vector(2))
            while shares.position < len(shares.data):
                result["shares"].append(shares.integer(2))
                shares.vector(2)
        else:
            result["group"] = field.integer(2)
            if not result["hrr"]:
                field.vector(2)
        field.done()
    return result


def parse_events(data, run_id, case_id, trial, role):
    if len(data) > 2 * 1024 * 1024:
        raise EvidenceError("endpoint_output_exceeds_bound")
    records = []
    elapsed = -1
    terminal = False
    for line in data.splitlines():
        if not line:
            continue
        record = validate("event", decode(line))
        if (record["run_id"], record["case_id"], record["trial"], record["role"]) != (
            run_id,
            case_id,
            trial,
            role,
        ):
            raise EvidenceError("endpoint_identity_mismatch")
        if (
            record["sequence"] != len(records) + 1
            or record["elapsed_ms"] < elapsed
            or terminal
        ):
            raise EvidenceError("duplicate_or_unordered_endpoint_event")
        elapsed = record["elapsed_ms"]
        terminal = record["kind"] == "terminal"
        records.append(record)
    if not terminal:
        raise EvidenceError("missing_peer_terminal")
    return records


def hello_sequence(messages):
    sequence = [(item["type"], item["hrr"]) for item in messages]
    ordinary = [(1, False), (2, False)]
    retry = [(1, False), (2, True), (1, False), (2, False)]
    if sequence not in (ordinary, retry):
        raise EvidenceError("unexpected_hello_sequence")
    first, final = messages[0], messages[-1]
    group = final["group"]
    if group is None or group not in first["groups"]:
        raise EvidenceError("unoffered_final_group")
    for message in messages:
        for field in ("groups", "shares"):
            if len(message[field]) != len(set(message[field])):
                raise EvidenceError("duplicate_hello_group")
    hrr = sequence == retry
    if hrr:
        requested = messages[1]["group"]
        second = messages[2]
        if (
            requested != group
            or requested in first["shares"]
            or second["shares"] != [requested]
            or second["groups"] != first["groups"]
        ):
            raise EvidenceError("hrr_share_selection_conflict")
    elif group not in first["shares"]:
        raise EvidenceError("final_group_has_no_initial_share")
    return {
        "group": group,
        "hrr": hrr,
        "client_hellos": 2 if hrr else 1,
        "first_shares": first["shares"],
        "first_groups": first["groups"],
        "messages": len(messages),
    }


def hello_messages(records, connection=0):
    messages = []
    roles = set()
    for record in records:
        if (
            record["kind"] != "handshake_message"
            or record["content"]["connection"] != connection
        ):
            continue
        message = hello(bytes.fromhex(record["content"]["hex"]))
        role = record["role"]
        roles.add(role)
        sender = "client" if message["type"] == 1 else "server"
        expected_direction = "sent" if role == sender else "received"
        if (
            role not in ("client", "server")
            or record["content"]["direction"] != expected_direction
            or record["content"]["type"] != message["type"]
        ):
            raise EvidenceError("hello_direction_or_type_conflict")
        messages.append(message)
    if len(roles) > 1:
        raise EvidenceError("mixed_hello_observers")
    return messages


def public_trace(records, connection=0):
    return hello_sequence(hello_messages(records, connection))


def native_hello_messages(case, records, required):
    messages = hello_messages(records)
    if not messages:
        if required:
            raise EvidenceError("missing_native_client_offer")
        return messages
    first = messages[0]
    if (
        first["type"] != 1
        or set(first["groups"]) != set(case["client_groups"])
        or len(first["groups"]) != len(case["client_groups"])
    ):
        raise EvidenceError("native_client_offer_mismatch")
    if not set(first["shares"]).issubset(first["groups"]) or len(
        first["shares"]
    ) != len(set(first["shares"])):
        raise EvidenceError("unoffered_or_duplicate_native_share")
    if case["client_initial_share"] == "x25519_only" and first["shares"] != [29]:
        raise EvidenceError("openssl_hrr_initial_share_mismatch")
    if (
        case["client"] == "go"
        and case["expected"]["groups"] == [23]
        and (
            4588 not in first["shares"]
            or 23 in first["shares"]
            or 23 not in first["groups"]
        )
    ):
        raise EvidenceError("go_hrr_initial_share_mismatch")
    return messages


def single(records, kind, connection=0):
    values = [
        record["content"]
        for record in records
        if record["kind"] == kind and record["content"].get("connection") == connection
    ]
    if len(values) > 1:
        raise EvidenceError("duplicate_phase_observation")
    return values[0] if values else None


def native_observation(case, client, server, fixture_sha256):
    result = blank_observation()
    timing = {"connect_ms": None, "handshake_ms": None, "application_ms": None}
    transport = single(client, "transport")
    handshake = single(client, "handshake")
    application = single(client, "application")
    if transport is not None:
        timing["connect_ms"] = transport["duration_ms"]
    if handshake is not None:
        for field in (
            "reason",
            "tls",
            "cipher",
            "group_id",
            "group_name",
            "hrr",
            "resumed",
            "chain",
            "name",
            "authentication",
            "certificate_sha256",
        ):
            result[field] = handshake[field]
        result["handshake"] = handshake["outcome"]
        timing["handshake_ms"] = handshake["duration_ms"]
    elif transport is not None:
        result["reason"] = transport["reason"]
        result["handshake"] = (
            "timeout" if transport["outcome"] == "timeout" else "unknown"
        )
    if application is not None:
        result.update(
            application=application["outcome"],
            application_reason=application["reason"],
            payload_sha256=application["sha256"],
            bytes_sent=application["bytes_sent"],
            bytes_received=application["bytes_received"],
        )
        timing["application_ms"] = application["duration_ms"]
    peer = single(server, "handshake")
    messages = [
        native_hello_messages(
            case, records, result["handshake"] in ("established", "rejected")
        )
        for records in (client, server)
    ]
    if result["handshake"] == "established":
        if peer is None or peer["outcome"] != "established":
            result["peer_agreement"] = "conflict"
        else:
            fields = (
                "tls",
                "cipher",
                "group_id",
                "group_name",
                "hrr",
                "resumed",
                "certificate_sha256",
            )
            result["peer_agreement"] = (
                "matched"
                if all(peer[key] == result[key] for key in fields)
                else "conflict"
            )
        peer_app = single(server, "application")
        if result["application"] == "verified" and (
            peer_app is None
            or peer_app["outcome"] != "verified"
            or peer_app["sha256"] != fixture_sha256
            or peer_app["bytes_sent"] != result["bytes_received"]
            or peer_app["bytes_received"] != result["bytes_sent"]
        ):
            result["peer_agreement"] = "conflict"
        traces = [hello_sequence(records) for records in messages]
        result["trace_agreement"] = (
            "matched"
            if all(
                trace["group"] == result["group_id"]
                and trace["hrr"] == result["hrr"]
                and trace["client_hellos"] == (2 if result["hrr"] else 1)
                for trace in traces
            )
            else "conflict"
        )
    if result["handshake"] == "timeout" and case["network"]["profile"] == "loss-100":
        if transport is None or not 1800 <= transport["duration_ms"] <= 2500:
            raise EvidenceError("transport_timeout_bound_mismatch")
    if case["network"]["mss"] is not None and result["handshake"] == "established":
        for endpoint in (client, server):
            phase = single(endpoint, "transport")
            if (
                phase is None
                or phase["mss"] is None
                or not 1 <= phase["mss"] <= case["network"]["mss"]
            ):
                raise EvidenceError("effective_mss_mismatch")
    return validate("observation", result), timing


def upstream_observation(case, server, probe):
    result = blank_observation()
    phase = single(server, "handshake", 1)
    app = single(server, "application", 1)
    if phase is None:
        raise EvidenceError("missing_upstream_server_observation")
    result.update(
        handshake=phase["outcome"],
        reason=phase["reason"],
        tls=phase["tls"],
        cipher=phase["cipher"],
        group_id=phase["group_id"],
        group_name=phase["group_name"],
        hrr=phase["hrr"],
        resumed=phase["resumed"],
        authentication=phase["authentication"],
        certificate_sha256=phase["certificate_sha256"],
        chain="not_checked",
        name="not_checked",
        peer_agreement="not_applicable",
        probe=probe,
    )
    alerts = [
        record["content"]
        for record in server
        if record["kind"] == "alert"
        and record["content"]["connection"] == 1
        and record["content"]["direction"] == "sent"
    ]
    if phase["outcome"] == "rejected":
        fatal = [alert["description"] for alert in alerts if alert["level"] == 2]
        if len(fatal) > 1:
            raise EvidenceError("conflicting_upstream_alerts")
        if fatal:
            result["alert"] = fatal[0]
            if fatal[0] == 47:
                result["reason"] = "illegal_parameter"
        if app is not None:
            result.update(
                application=app["outcome"],
                application_reason=app["reason"],
                bytes_sent=app["bytes_sent"],
                bytes_received=app["bytes_received"],
            )
    else:
        if app is None or app["outcome"] != "verified":
            raise EvidenceError("upstream_application_evidence_conflict")
        trace = public_trace(server, 1)
        result["trace_agreement"] = (
            "matched"
            if trace["group"] == phase["group_id"]
            and trace["hrr"] == phase["hrr"]
            and trace["client_hellos"] == 2
            else "conflict"
        )
    for connection in (0, 2):
        sanity = single(server, "handshake", connection)
        sanity_app = single(server, "application", connection)
        if (
            sanity is None
            or sanity["outcome"] != "established"
            or sanity_app is None
            or sanity_app["outcome"] != "verified"
        ):
            raise EvidenceError("upstream_sanity_evidence_missing")
    if server[-1]["content"]["connections"] != 3:
        raise EvidenceError("upstream_connection_count_mismatch")
    return validate("observation", result), {
        "connect_ms": None,
        "handshake_ms": phase["duration_ms"],
        "application_ms": app["duration_ms"] if app else None,
    }
