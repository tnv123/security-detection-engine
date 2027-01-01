# Architecture

[Русский](../architecture.md) | **English**

File processing and normalized events received over HTTP share a common event model.
The system supports local batch analysis, result storage, and retrieval through the API.
Both engines accept events and rules through public Python interfaces.

## Modules and inputs

| Module under `src/security_detection_engine` | Responsibility |
|---|---|
| `collectors`, `parsers`, `normalization`, `analyzer.py` | Read SSH logs line by line, parse entries, and normalize events |
| `windows` | Stream XML, parse events 4624 and 4625, and normalize them |
| `network` | Read PCAP files sequentially and extract IPv4 metadata |
| `models` | Define `SecurityEvent`, source and severity enums, and nested data validation |
| `detection` | Load rules, match individual events, and create `Alert` objects |
| `correlation` | Match sequences within a batch and create `CorrelationAlert` objects |
| `pipeline` | Run both engines and build a `PipelineResult` |
| `storage` | Manage ORM mappings, model conversion, repositories, and transactions |
| `api` | Validate HTTP input, enforce the body size limit, and provide dependencies and routes |
| `rules` | Supply built-in SSH rules |

The reader yields lines, XML elements, or packets. The parser checks whether it
supports the format and extracts an intermediate record. The normalizer uses
Pydantic to build a `SecurityEvent`. The analyzer collects events and counters
in the result. Malformed XML or a PCAP read error can stop file processing.
The reader processes the file incrementally. The analyzer keeps the full list
of resulting events in memory.

HTTP clients submit normalized events. ASGI middleware limits incoming bytes
before JSON parsing. Pydantic then validates the `AnalyzeRequest` and its events.
The Pipeline receives the validated batch. File input goes through the Python API.

## Shared event model

A `SecurityEvent` contains an `event_id` UUID, a time zone–aware `timestamp`,
a `source` of `linux`, `windows`, or `network`, a nonempty `event_type`,
optional `severity` and `host` fields, and a `data` dictionary. Severity levels are
`low`, `medium`, `high`, and `critical`. Callers can supply a UUID or let the model
generate one. Validation trims surrounding whitespace from `event_type` and
`host` and rejects an empty `host` if supplied.

Validation rejects cycles and nonfinite numbers in dictionary keys and values.
Nesting is limited to 64 containers, including the root. JSON serialization
rechecks the event to catch changes made after validation. Python callers can
use UUID and datetime values in `data`. JSON storage converts them to strings.
Models are mutable, so internal callers must keep changes valid. The mapper
and correlation repository revalidate models before writing them.

## Detection and Pipeline

A `DetectionRule` selects an `event_type` and combines conditions with AND.
Dotted paths address nested dictionary fields. The engine creates an `Alert`
with a UUID and the original event time. See [usage.md](usage.md) for conditions and YAML syntax.

`Pipeline` takes instances of `DetectionEngine` and `CorrelationEngine`.
`process(events)` materializes the input once and passes the same list to both engines.
The Detection Engine preserves input order. The Correlation Engine sorts a separate list.
Results are local to each call. Candidate state does not carry over between calls.

`PipelineResult` contains `event_count`, `alerts`, and `correlation_alerts`.
The serialized response includes `alert_count` and `correlation_alert_count`,
computed from the list lengths. An exception in either engine interrupts `process`.

## Correlation algorithm

A stable sort by `timestamp` preserves input order for ties. That order can
determine whether the steps match. For each rule, the engine groups events by
a tuple of `group_by` values. The key includes each value's type, so `True`, `1`,
and `1.0` form separate groups. A missing value, `None`, or a complex value
excludes the event from grouping.

Each group tracks one candidate. The engine checks each event against the next
step and allows unrelated events between steps. It measures the time window
from the first event to the current one. When the window expires, the engine
discards the candidate and tries the current event as a new start. A complete
match also resets the candidate. The alert timestamp marks the end of the sequence.

Greedy matching can miss a valid later start. In `tests/test_correlation_engine.py`,
a `failed → success` rule has a 5-minute window. Failures occur at minutes 0 and 4,
followed by success at minute 6. The first candidate expires, and the engine
never revisits the pair at minutes 4 and 6. Removing the event at minute 0
allows that pair to match. The algorithm processes one batch at a time without
enumerating all overlapping sequences.

## Storage

| Table | Contents and constraints |
|---|---|
| `security_events` | PK `event_id`, time, source, type, `severity`, host, JSONB `data` |
| `detection_alerts` | PK `alert_id`, rule fields, and FK `event_id` |
| `correlation_alerts` | PK `correlation_id`, rule fields, time interval, JSONB `group_values` |
| `correlation_events` | PK `(correlation_id, position)`, FKs to the alert and event, UNIQUE `(correlation_id, event_id)` |

PostgreSQL stores time as `timestamp with time zone`. The instant is preserved,
though the offset returned on read may differ. Interval checks require
`start <= end` and `timestamp == end`. The `position` field restores the order
of event UUIDs in a correlation. Each alert stores group values once and
references events without copying their full contents.

Repositories accept a `Session` and call `flush` without committing.
A duplicate UUID raises `IntegrityError` even for an identical object.
`PipelineResultStore` checks the batch size and saves events, detection alerts,
and correlation alerts in the caller's transaction. Alerts can reference
previously stored events. In that case, pass only new events to the store
and set `event_count` to their count. The Storage Layer does not reevaluate rule semantics.

```mermaid
sequenceDiagram
    participant Client as Client
    participant API as REST API
    participant Pipeline
    participant Session
    participant Store as PipelineResultStore
    Client->>API: POST /analyze
    API->>Pipeline: process(events)
    Pipeline-->>API: PipelineResult
    API->>Session: begin
    API->>Store: save(events, result)
    Store->>Session: INSERT and flush
    API->>Session: commit
    API-->>Client: PipelineResult, HTTP 200
```

A transaction error rolls back the entire batch. The API returns success after
commit. If the response is lost, the client may be unsure whether the write
completed. A client that assigned and saved `event_id` in advance can retrieve
the event with `GET /events/{event_id}`. A server-generated UUID may remain
unknown to the client. Resubmitting without `event_id` creates a new event with a new UUID.

## API, configuration, and resources

The `create_app` factory and lifespan handler initialize settings, the Pipeline,
the `Engine`, and the `Session` factory once per application process.
Imports open no connections. Each request gets a separate `Session` that closes
on context exit. At shutdown, the `Engine` disposes of the connection pool.
Rules load at startup. Restart the application to pick up rule changes.
Internal callers must prevent concurrent mutation of loaded rules.

GET requests use repositories that sort by `timestamp` and UUID. Concurrent
inserts can shift offset-based pages. Tests can override `get_session`,
`get_pipeline`, and `get_api_settings` through `app.dependency_overrides`.

Pydantic Settings reads environment variables with the `SDE_` prefix.
See [deployment.md](deployment.md) for the variable list. The application does
not automatically load `.env`. Compose reads its environment file separately.

Invalid parameters typically return 422, UUID conflicts 409, missing resources
404, and database outages 503. Readiness checks the revision and table presence.
Run `alembic check` separately to compare the ORM with the schema.
File errors propagate to the Python caller. Analyzers count malformed records
by category. See [usage.md](usage.md) for HTTP responses and
[security.md](security.md) for trust boundaries.
