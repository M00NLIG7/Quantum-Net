"""Offline human, JSON and JUnit views of the same reconstructed result."""

from collections import Counter
import html
import json
from pathlib import Path
import xml.etree.ElementTree as ET

from tls.bundle import MAX_BYTES, encoded, public_bytes
from tls.contracts import ContractError, safe_path
from tls.recompute import reconstruct
from tls.verdicts import GROUPS, junit_counts


def text(value):
    return html.escape("Unmeasured" if value is None else str(value), quote=True)


def groups(values):
    return (
        ", ".join(GROUPS.get(value, str(value)) for value in values)
        or "No established group expected"
    )


def setting(field, value):
    if field.endswith("groups"):
        return groups(value)
    if value is None:
        return {
            "policy": "No native connection policy",
            "network.mss": "default",
        }.get(field, "not specified")
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, list):
        return ", ".join(map(str, value)) or "none"
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True)
    return str(value)


def junit(result):
    counts = junit_counts(result["counts"])
    suite = ET.Element(
        "testsuite",
        name="Quantum-Net TLS pilot",
        **{key: str(value) for key, value in counts.items()},
    )
    for row in result["cases"]:
        case = ET.SubElement(
            suite,
            "testcase",
            name=row["case_id"] + "/" + str(row["trial"]),
            classname=row["client"] + "-to-" + row["server"],
        )
        properties = ET.SubElement(case, "properties")
        values = {
            "verdict": row["verdict"],
            "policy": row["policy"],
            "reason": row["reason"],
            "group": row["observed"]["group_name"],
            "group_id": row["observed"]["group_id"],
            "tls": row["observed"]["tls"],
            "cipher": row["observed"]["cipher"],
            "hrr": row["observed"]["hrr"],
            "resumed": row["observed"]["resumed"],
            "authentication": row["observed"]["authentication"],
            "certificate_sha256": row["observed"]["certificate_sha256"],
            "chain": row["observed"]["chain"],
            "name": row["observed"]["name"],
            "application": row["observed"]["application"],
            "openssl_version": result["adapters"]["openssl"]["version"],
            "go_version": result["adapters"]["go"]["version"],
            "evidence": json.dumps(row["evidence"]),
        }
        for name, value in values.items():
            ET.SubElement(
                properties,
                "property",
                name=name,
                value="unmeasured" if value is None else str(value),
            )
        outcome = {
            "fail": "failure",
            "error": "error",
            "cancelled": "error",
            "unsupported": "skipped",
        }.get(row["verdict"])
        if outcome:
            element = ET.SubElement(
                case, outcome, type=row["reason"], message=row["detail"]
            )
            element.text = json.dumps(row["observed"], sort_keys=True)
    return ET.tostring(suite, encoding="utf-8", xml_declaration=True)


def human(result):
    by_id = {case["id"]: case for case in result["manifest"]["cases"]}
    changes = []
    for case in by_id.values():
        if case["baseline"]:
            before = by_id[case["baseline"]]
            difference = []
            settings = [
                (field, before[field], case[field])
                for field in (
                    "client",
                    "server",
                    "client_groups",
                    "server_groups",
                    "client_initial_share",
                    "server_name",
                    "trust",
                    "policy",
                    "required",
                    "trials",
                    "deadline_seconds",
                    "upstream",
                )
            ]
            settings.extend(
                ("network." + field, before["network"][field], case["network"][field])
                for field in before["network"]
            )
            for field, left, right in settings:
                if left != right:
                    difference.append(
                        text(field.replace(".", " ").replace("_", " "))
                        + ": "
                        + text(setting(field, left))
                        + " → "
                        + text(setting(field, right))
                    )
            changes.append(
                "<tr><td>"
                + text(case["id"])
                + "</td><td>"
                + ("; ".join(difference) or "No endpoint or network setting changed")
                + "</td></tr>"
            )
    count_cells = "".join(
        "<div><strong>"
        + str(value)
        + "</strong><span>"
        + text(name.replace("_", " "))
        + "</span></div>"
        for name, value in result["counts"].items()
    )
    coverage = []
    for family in sorted({case["family"] for case in result["cases"]}):
        rows = [row for row in result["cases"] if row["family"] == family]
        totals = Counter(row["verdict"] for row in rows)
        coverage.append(
            "<tr><th>"
            + text(family)
            + "</th><td>"
            + str(len(rows))
            + "</td>"
            + "".join(
                "<td>" + str(totals[key]) + "</td>"
                for key in ("pass", "fail", "error", "unsupported", "cancelled")
            )
            + "</tr>"
        )
    trials = []
    for row in result["cases"]:
        observed = row["observed"]
        links = " ".join(
            '<a href="' + text(path) + '">' + text(Path(path).name) + "</a>"
            for path in row["evidence"]
        )
        timings = ", ".join(
            text(key) + "=" + ("unmeasured" if value is None else text(value) + " ms")
            for key, value in row["timing"].items()
        )
        trials.append(
            "<tr><td><code>"
            + text(row["case_id"])
            + "/"
            + str(row["trial"])
            + "</code><br>"
            + text(row["client"])
            + " → "
            + text(row["server"])
            + "</td><td>"
            + text(row["policy"] or "No native connection policy")
            + "<br>"
            + text(groups(row["expected"]["groups"]))
            + "<br>Trust: "
            + text(row["expected"]["trust"])
            + "<br>Data: "
            + text(row["expected"]["application"])
            + "</td><td>"
            + text(observed["handshake"])
            + "<br>TLS "
            + text(observed["tls"])
            + "<br>"
            + text(observed["cipher"])
            + "<br>"
            + text(observed["group_name"])
            + " ("
            + text(observed["group_id"])
            + ")<br>HRR: "
            + text(observed["hrr"])
            + "</td><td>Chain: "
            + text(observed["chain"])
            + "<br>Name: "
            + text(observed["name"])
            + "<br>Data: "
            + text(observed["application"])
            + '</td><td class="'
            + row["verdict"]
            + '"><strong>'
            + text(row["verdict"])
            + "</strong><br>"
            + text(row["reason"])
            + "<details><summary>Evidence and separate timings</summary><p>"
            + timings
            + "</p><p>"
            + links
            + "</p></details></td></tr>"
        )
    setup = (
        ""
        if result["setup_error"] is None
        else '<p class="error">Setup: ' + text(result["setup_error"]) + "</p>"
    )
    return (
        """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Quantum-Net TLS regression report</title><style>
body{font:14px/1.5 system-ui,sans-serif;max-width:1200px;margin:2rem auto;padding:0 1rem;color:#20242a;background:#fff}h1{font-size:24px}h2{font-size:19px;margin-top:2rem}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;vertical-align:top;padding:.65rem;border:1px solid #c9cfd7;overflow-wrap:anywhere}th{background:#f0f3f6}code{font-size:12px;overflow-wrap:anywhere}.counts{display:flex;flex-wrap:wrap;gap:1rem}.counts div{min-width:76px}.counts strong,.counts span{display:block}.counts strong{font-size:24px}.pass{color:#176336}.fail,.error{color:#a12020}.unsupported,.cancelled{color:#705000}details{margin-top:.7rem}a{color:#145ba8}pre{white-space:pre-wrap;overflow-wrap:anywhere}
</style></head><body><h1>Quantum-Net TLS regression report</h1>"""
        + "<p>Run <code>"
        + text(result["run_id"])
        + "</code> · exit "
        + str(result["exit_code"])
        + "</p>"
        + setup
        + '<p>Hybrid key exchange with classical server authentication. Not PQ authentication, an audit or FIPS module validation.</p><h2>Rerun the resolved configuration</h2><pre>python3 tls_pilot.py replay --bundle PATH_TO_THIS_BUNDLE --output results/tls</pre><p>Replay checks pins and creates fresh private keys. Fingerprints and timings will differ. Offline rendering performs no network operations.</p><h2>Accounting</h2><div class="counts">'
        + count_cells
        + "</div><h2>Configuration changes and affected pairings</h2><table><thead><tr><th>Case</th><th>Change from its named baseline</th></tr></thead><tbody>"
        + "".join(changes)
        + "</tbody></table><h2>Expected and actual outcomes</h2><p>Deliberate regression failures remain failures. Diagnostic loss outcomes remain visible; only documented diagnostic reasons are nonblocking.</p><table><thead><tr><th>Case and pairing</th><th>Expected policy, group and identity</th><th>Observed connection</th><th>Identity and application</th><th>Verdict and evidence</th></tr></thead><tbody>"
        + "".join(trials)
        + "</tbody></table><h2>Family coverage</h2><table><thead><tr><th>Family</th><th>Planned</th><th>Pass</th><th>Fail</th><th>Error</th><th>Unsupported</th><th>Cancelled</th></tr></thead><tbody>"
        + "".join(coverage)
        + "</tbody></table><details><summary>Provenance and interpretation</summary><p>Source: <code>"
        + text(result["source_commit"])
        + "</code></p><p>Image: <code>"
        + text(result["image"]["id"])
        + "</code></p><p>OpenSSL: "
        + text(result["adapters"]["openssl"]["version"])
        + "; Go: "
        + text(result["adapters"]["go"]["version"])
        + "</p><p>Null timings mean unmeasured, never zero. Profiles and ciphers are not pooled for performance comparisons. Integrity checks detect missing or changed indexed bytes; they are not a signed attestation of authorship.</p></details></body></html>"
    )


def render(root, formats):
    if not formats or set(formats) - {"html", "json", "junit"}:
        raise ContractError("unknown report format")
    result = reconstruct(root)
    outputs = {
        "html": ("report.html", lambda: human(result).encode()),
        "json": ("report.json", lambda: encoded(result)),
        "junit": ("junit.xml", lambda: junit(result)),
    }
    generated = {outputs[format][0]: outputs[format][1]() for format in formats}
    for name, data in generated.items():
        public_bytes(name, data)
    retained_size = sum(
        path.stat().st_size
        for path in Path(root).rglob("*")
        if path.is_file() and path.relative_to(root).as_posix() not in generated
    )
    if retained_size + sum(map(len, generated.values())) > MAX_BYTES:
        raise ContractError("rendered bundle exceeds byte bound")
    for name, data in generated.items():
        destination = safe_path(root, name)
        temporary = safe_path(root, name + ".tmp")
        try:
            with temporary.open("xb") as output:
                output.write(data)
            temporary.replace(destination)
        finally:
            if temporary.exists():
                temporary.unlink()
    return result
