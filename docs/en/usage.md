# Usage

[Русский](../usage.md) | **English**

Install the package as described in [development.md](development.md) before
running the Python examples. All sample data is synthetic.
The project provides no public CLI for the file analyzers.

## SSH

`analyze_ssh_log(path, *, year, tz)` returns a `LogAnalysisResult` with `events`,
`invalid_lines`, and `unsupported_lines`. The total number of lines read equals
the two counters plus `len(events)`. Once the parser recognizes the syslog
prefix, it counts an incomplete `Failed` or `Accepted` entry as invalid.
An unrecognized prefix or a different message type counts as unsupported.

The parser supports OpenSSH syslog entries with `Failed` or `Accepted`, an
authentication method, user, address, and port. It accepts `invalid user`
and supported `ssh2` suffixes, including a SHA256 fingerprint.
Supply the year and time zone explicitly. Month parsing is locale-independent.
The analyzer stores IP addresses in canonical form. It does not automatically
advance the year at a New Year boundary. Journald ISO format and MD5 key
fingerprints are unsupported.

```python
from datetime import UTC
from pathlib import Path
from tempfile import TemporaryDirectory
from security_detection_engine.analyzer import analyze_ssh_log

with TemporaryDirectory() as directory:
    path = Path(directory) / "auth.log"
    path.write_text(
        "Nov 16 10:00:00 host sshd[1234]: Failed password for root "
        "from 192.0.2.10 port 54321 ssh2\n",
        encoding="utf-8",
    )
    ssh = analyze_ssh_log(path, year=2024, tz=UTC)
    assert (len(ssh.events), ssh.invalid_lines, ssh.unsupported_lines) == (1, 0, 0)
```

A failure produces `ssh_authentication_failed` with severity `low`.
A success produces `ssh_authentication_success` with `severity=None`.
The `host` comes from syslog. The `data` dictionary includes `username`,
`source_ip`, `source_port`, `authentication_method`, `process_id`, and `invalid_user`.
The built-in `SSH-001` rule matches `Failed password`.

## Windows XML

`analyze_windows_log(path)` returns a `WindowsAnalysisResult` with `events`,
`total_events`, `parsed_events`, `invalid_events`, and `unsupported_events`.
The three category counts add up to `total_events`.
Event 4624 maps to `windows_logon_success`. Event 4625 maps to
`windows_logon_failed` with severity `low`. Other event IDs count as unsupported.
`SystemTime` must include a time zone. `Computer` maps to `host`, with an empty
value mapped to `None`. The `data` dictionary preserves the system `event_id`
and `provider` along with string values from `EventData` under their original names.
Duplicate named `Data` fields and the reserved names `event_id` and `provider`
make the record invalid.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from security_detection_engine.windows import analyze_windows_log

with TemporaryDirectory() as directory:
    path = Path(directory) / "events.xml"
    path.write_text(
        "<Events><Event><System><EventID>4625</EventID>"
        '<TimeCreated SystemTime="2024-11-16T10:00:00Z"/>'
        '<Computer>host</Computer><Provider Name="synthetic"/>'
        '</System><EventData><Data Name="TargetUserName">root</Data>'
        "</EventData></Event></Events>",
        encoding="utf-8",
    )
    windows = analyze_windows_log(path)
    assert (windows.total_events, windows.parsed_events) == (1, 1)
    assert windows.events[0].data["TargetUserName"] == "root"
```

The analyzer reads XML exports. Binary EVTX and Sysmon are unsupported.
Malformed XML raises an exception and can prevent further reading.

## PCAP

`analyze_pcap(path)` returns a `NetworkAnalysisResult` with `events`,
`total_packets`, `parsed_packets`, `invalid_packets`, and `unsupported_packets`.
The analyzer supports an outer IPv4 header directly followed by TCP, UDP,
or ICMP. IPv6, IP tunnels, and IPv4 fragments count as unsupported.
For ICMP messages containing an embedded diagnostic packet, the analyzer
retains the outer ICMP attributes. It extracts metadata from saved packets.
Live capture, payload analysis, and stream reassembly are unsupported.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from scapy.layers.inet import IP, TCP
from scapy.utils import wrpcap
from security_detection_engine.network import analyze_pcap

with TemporaryDirectory() as directory:
    path = Path(directory) / "traffic.pcap"
    packet = IP(src="192.0.2.10", dst="192.0.2.20") / TCP(
        sport=54321, dport=22, flags="S"
    )
    packet.time = 1731751200
    wrpcap(str(path), [packet])
    network = analyze_pcap(path)
    assert (network.total_packets, network.parsed_packets) == (1, 1)
    assert network.events[0].data["destination_port"] == 22
```

A `network_packet_observed` event has a UTC `timestamp`, `source=network`,
`host=None`, and `severity=None`. Its `data` contains `source_ip`, `destination_ip`,
`protocol`, `source_port`, `destination_port`, `packet_size`, and `tcp_flags`.
For ICMP, both ports and `tcp_flags` are `None`. File open and read errors
propagate to the caller. A readable packet with invalid values counts as invalid.

## Detection rules

A `DetectionRule` requires `rule_id`, `name`, `description`, `severity`, and
`event_type`. The `conditions` list defaults to empty and `enabled` defaults to
`True`. All conditions must match (AND). An empty list checks only `event_type`.
Each condition contains `field`, `operator`, and `value`. Dotted paths such as
`data.source_ip` traverse dictionaries. Empty path segments are invalid.

The following rule comes from `src/security_detection_engine/rules/ssh_authentication_failed.yaml`.

```yaml
rule_id: SSH-001
name: SSH Authentication Failure
description: Detects failed SSH authentication attempts
severity: low
event_type: ssh_authentication_failed
conditions:
  - field: data.authentication_method
    operator: equals
    value: password
enabled: true
```

| Operator | Behavior |
|---|---|
| `equals` / `not_equals` | Equality and inequality distinguish booleans from numbers, including inside nested lists and dictionaries |
| `contains` | Substring search for strings, membership with the same equality semantics for lists |
| `greater_than` / `less_than` | Compare integers and finite floats, excluding booleans |

Strings are never implicitly converted to numbers. An `int` and a `float` can
be numerically equal. A missing field never matches, even with `not_equals`.
Unsupported type combinations return `False` for `contains` and numeric comparisons.
Conditions reject nonfinite values. Correlation grouping uses separate type-sensitive semantics.

`load_rule(path)` reads a single YAML file with `safe_load`.
`load_rules_from_directory(path)` reads `.yaml` and `.yml` files in filename order.
Loading errors raise `RuleLoadError`. Duplicate `rule_id` values within a set are
rejected, including those of disabled rules. Engine constructors also check
uniqueness before filtering on `enabled`. Detection and correlation rules
have separate sets of IDs.

## Correlation rules

A `CorrelationRule` contains `rule_id`, `name`, `description`, `severity`,
`time_window_seconds > 0`, a nonempty `group_by`, and at least two `steps`.
The `enabled` field defaults to `True`. Each `CorrelationStep` specifies an
`event_type` and a list of `conditions` with the same AND semantics.
Repeat a step to require multiple events. There is no separate repetition counter operator.

The following rule preserves the fields from `rules/correlation/ssh_brute_force_then_success.yaml`.

```yaml
rule_id: CORR-SSH-001
name: SSH brute force followed by successful login
description: >-
  Several failed SSH password logins followed by a successful login
  from the same source IP within the time window
severity: high
enabled: true
time_window_seconds: 300

group_by:
  - data.source_ip

steps:
  - event_type: ssh_authentication_failed
    conditions:
      - field: data.authentication_method
        operator: equals
        value: password
  - event_type: ssh_authentication_failed
    conditions:
      - field: data.authentication_method
        operator: equals
        value: password
  - event_type: ssh_authentication_failed
    conditions:
      - field: data.authentication_method
        operator: equals
        value: password
  - event_type: ssh_authentication_success
```

A `CorrelationAlert` contains `correlation_id`, rule fields, `severity`,
`timestamp`, `start_timestamp`, `end_timestamp`, an ordered `event_ids` list,
and `group_values`. UUIDs must be unique within an alert. The `timestamp`
equals `end_timestamp`. See [architecture.md](architecture.md) for grouping,
the time window, and an example of a sequence that greedy matching misses.

## Pipeline and separate storage

This example creates four normalized events and analyzes them, producing
three detection alerts and one correlation alert.

```python
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from security_detection_engine.models import SecurityEvent
from security_detection_engine.detection import (
    DetectionEngine,
    load_rules_from_directory,
)
from security_detection_engine.correlation import (
    CorrelationEngine,
    load_correlation_rules_from_directory,
)
from security_detection_engine.pipeline import Pipeline

rules = files("security_detection_engine") / "rules"
pipeline = Pipeline(
    DetectionEngine(load_rules_from_directory(str(rules))),
    CorrelationEngine(
        load_correlation_rules_from_directory(str(rules / "correlation"))
    ),
)
events = [
    SecurityEvent(
        timestamp=datetime(2024, 11, 16, tzinfo=UTC) + timedelta(seconds=i),
        source="linux",
        event_type="ssh_authentication_failed"
        if i < 3
        else "ssh_authentication_success",
        data={"source_ip": "192.0.2.10", "authentication_method": "password"},
    )
    for i in range(4)
]
result = pipeline.process(iter(events))
assert (result.event_count, result.alert_count, result.correlation_alert_count) == (
    4,
    3,
    1,
)
```

The Pipeline accepts a finite `Iterable[SecurityEvent]`, including a generator.
Empty input is valid. The returned `alerts` and `correlation_alerts` lists
have distinct element types. Calling `process` analyzes events without writing
to storage. To save the preceding result, set `SDE_DATABASE_URL` for
`sde_runtime` and run the next block once for this batch.

```python
from security_detection_engine.storage import (
    PipelineResultStore,
    create_database_engine,
    create_session_factory,
    transaction,
)

engine = create_database_engine()
try:
    factory = create_session_factory(engine)
    with transaction(factory) as session:
        PipelineResultStore(session).save(events, result)
finally:
    engine.dispose()
```

Writing the same UUIDs again raises `IntegrityError` and rolls back the transaction.
`EventRepository` provides `save`, `save_many`, `get`, and `list`, with list filters
for `source`, `event_type`, `start_timestamp`, and `end_timestamp`.
`AlertRepository` and `CorrelationAlertRepository` provide `save`, `get`, and `list`.
The `get` method returns a model or `None`. The `list` method defaults to
`limit=100` and `offset=0`. The caller manages the transaction.
Alerts may reference previously stored events when you write only new events.

## REST API

Detailed schemas are available in [Swagger UI](http://127.0.0.1:8000/docs),
[ReDoc](http://127.0.0.1:8000/redoc), and `/openapi.json`.
See the [README](../../README.en.md) for an HTTP submission example.

| Method and path | Input | Success | Main errors |
|---|---|---|---|
| `GET /health` | None | 200, `status` and `version` | API process unavailable |
| `GET /health/ready` | None | 200, `status=ready` | 503 |
| `POST /analyze` | JSON with `events` | 200, `PipelineResult` | 400, 409, 413, 415, 422, 500, 503 |
| `GET /events` | Filters and pagination | 200, array of `SecurityEvent` objects | 422, 500, 503 |
| `GET /events/{event_id}` | UUID | 200, `SecurityEvent` | 404, 422, 500, 503 |
| `GET /alerts` | Pagination | 200, array of `Alert` objects | 422, 500, 503 |
| `GET /alerts/{alert_id}` | UUID | 200, `Alert` | 404, 422, 500, 503 |
| `GET /correlation-alerts` | Pagination | 200, array of `CorrelationAlert` objects | 422, 500, 503 |
| `GET /correlation-alerts/{alert_id}` | UUID | 200, `CorrelationAlert` | 404, 422, 500, 503 |

`AnalyzeRequest` takes the form `{"events": [...]}`. Each event requires a
`timestamp` with a time zone, `source`, and `event_type`. The model generates
`event_id` if omitted. The `severity` and `host` fields are optional, and `data`
defaults to an empty dictionary. Valid sources are `linux`, `windows`, and
`network`. A `PipelineResult` returns `event_count`, `alerts`, `correlation_alerts`,
`alert_count`, and `correlation_alert_count`.

An `Alert` contains `alert_id`, `rule_id`, `rule_name`, `description`, `severity`,
`event_id`, and `timestamp`. Correlation alert fields are listed above.
Returned `data` reflects the stored JSON representation.

All list endpoints accept `limit` from 1 to 1000 (default 100) and
`offset >= 0` (default 0). The `/events` endpoint also accepts `source`,
`event_type`, `start_time`, and `end_time`. Time bounds are inclusive and
require a time zone, with `start_time <= end_time`. URL-encode the `+` in a
time zone offset, for example with `curl --get --data-urlencode`.
Results sort by `timestamp`, then UUID. Concurrent inserts can shift offset-based pages.

HTTP requests allow empty batches and up to 1000 events.
`SDE_MAX_REQUEST_BODY_BYTES` defaults to 5242880. Middleware counts actual
incoming bytes, including chunked requests. Exceeding the limit returns 413
before analysis or storage. Compressed bodies are unsupported. A
`Content-Encoding` other than `identity` returns 415. Invalid `Content-Length`
returns 400. Validated structures in `data`, condition values, and `group_values`
allow up to 64 nested containers including the root. Nonfinite numeric values
and keys are rejected. The JSON parser may reject deeply nested input with
400 before application validation can return 422.

A duplicate UUID returns 409 and rolls back the whole batch. Other invalid
parameters typically return 422. A value unsuitable for storage may return 400,
a storage error 500, and database unavailability or a failed schema readiness
check 503. Error responses omit SQL, connection parameters, and tracebacks.
Each request uses its own `Session`.

The 1000-event and HTTP byte limits apply at the REST API boundary.
In Python, the Pipeline accepts any finite iterable that fits in available memory.
Python `data` values may include UUID and datetime objects. HTTP JSON uses
string keys and JSON data types. The client supplies `source` and `host`.
The API does not verify the source or implement authentication or authorization.
