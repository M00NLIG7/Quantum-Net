# Reading experimental results

`run.py` creates a fresh `results/<run-id>/` directory for every invocation. Do not
combine files by overwriting an existing run. Outputs are ignored by Git and are
not benchmark claims supplied by the repository.

## Files and failure boundaries

| File | Meaning |
| --- | --- |
| `request.json` | Requested language pair, suite, count, deadline, profile and container identity |
| `image-id.txt` | Resolved immutable image used for this invocation |
| `data/payload.bin` | Public payload copied for this run |
| `data/client.jsonl`, `data/server.jsonl` | Separate peer terminal records, when those peers could start and write |
| `data/summary.csv` | Summary of the available terminal records |
| `data/experiment.json` | Status, peer exits, effective loopback qdisc and in-container cleanup observations |
| `data/client.stderr`, `data/server.stderr` | Peer diagnostics, not a substitute for terminal outcomes |
| `container.stdout`, `container.stderr` | Container execution diagnostics |
| `cleanup.json` | Host runner's owned-container removal result and any lifecycle error |
| `data/capture.pcap`, `data/capture.stderr` | Optional loopback capture and capture diagnostics |

Each run's outer directory is private to the invoking user. A temporary `work/`
subdirectory is bind-mounted with group access for the capability-restricted
container. The container receives that directory's group, not filesystem-bypass
capabilities. After stopping the container, Docker exports results into `data/`
as the invoking user, preserving file modes, and the runner removes `work/`.
An export failure is reported, preserves `work/` for diagnosis and still removes
the owned container.

Early image or container failures may prevent experiment or peer files from being
created. Inspect the runner's exit status and `cleanup.json` first. An empty or
missing peer file is not evidence of successful exchanges. Forced process loss
or a failed output device can also prevent terminal records from being persisted.

## Terminal records

The authoritative format is [`schemas/trial.schema.json`](../schemas/trial.schema.json).
Schema version 1 records:

- A peer run ID and positive trial ID; their pair identifies one terminal record.
- Language, dependency/runtime versions, algorithm, operation and role.
- Application payload and transferred wire sizes in bytes.
- Whole-trial elapsed time and named operation timings in nanoseconds.
- Exactly one outcome: `success`, `failure`, `timeout` or `cancelled`.
- An empty reason for success, or a diagnostic reason for every other outcome.

Client and server records describe different roles. They are not two independent
successful application deliveries. Preserve their role when aggregating data.
The outer runner's directory ID and the peers' record IDs serve different scopes.
A duplicate `(run_id, trial_id)` is rejected rather than counted twice.

Timing categories are `keygen`, `encapsulation`, `decapsulation`, `sign`, `verify`
and `transport`. Zero means the category was not measured for that trial; it does
not imply that a cryptographic operation takes zero time. Whole-trial elapsed
measurements include orchestration beyond the individual cryptographic calls.
Do not assume that adding category times reconstructs elapsed time exactly.

## CSV denominators

Summaries group by language, algorithm, operation, role and payload size. They
retain counts for every outcome and divide total elapsed time by **all attempted
terminal records**, including failures, timeouts and cancellations. A fast failed
run is not a fast successful cryptographic exchange. Report outcome counts with
latency and retain raw JSONL so conclusions can be recomputed.

Do not pool different network profiles merely because their CSV grouping fields
match. The profile belongs to the run metadata; retain that association when
comparing or combining runs. Setup failures without terminal records also need
separate disclosure, not silent exclusion from a claimed overall success rate.

## Comparable classical baseline

Compare ML-KEM-768 with X25519 using identical language pairs, payload bytes,
trial counts, deadlines and network profiles. Both use the same framed HKDF and
AES-GCM workload. Run each command separately so results remain independent:

```sh
python3 run.py --client rust --server go --suite mlkem --count 3
python3 run.py --client rust --server go --suite x25519 --count 3
```

Keep image IDs, versions and raw records with the comparison. Small teaching
runs are not statistically established performance results. This project sets no
invented throughput target and does not compare signature verification against
KEM establishment or iperf traffic against authenticated payload delivery.
