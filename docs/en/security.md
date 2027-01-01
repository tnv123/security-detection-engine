# Security model

[Русский](../security.md) | **English**

## Operating environment and trust boundaries

The MVP is intended for local use in a controlled environment.
The API has no authentication or authorization. Any process that can reach it
can read stored events and submit new ones. Binding to loopback limits network
reachability without authenticating clients. Direct exposure to the internet or
an untrusted multiuser environment falls outside the deployment model.

Clients supply `source`, `host`, `timestamp`, and `data`. The API validates their
format but cannot verify their authenticity. The SSH, XML, and PCAP parsers
process untrusted files. YAML rules, database settings, and startup configuration
are operator-controlled inputs. Anyone who can modify them can change analysis
results or redirect writes.

Assets include events, the integrity of alerts and their links, analysis
availability, database credentials, rules, and volume contents. The `data`
dictionary may contain sensitive information. GET endpoints return stored fields
without per-user access controls. Restrict access to the API through the host
and network environment.

## Input validation

ASGI middleware counts the bytes actually received in POST bodies before JSON
parsing. `SDE_MAX_REQUEST_BODY_BYTES` defaults to 5 MiB. The limit covers
chunked bodies without `Content-Length`. Oversized requests return 413 before
the Pipeline runs or any data is written. Compressed bodies return 415.
REST API batches can contain at most 1000 events.

Pydantic requires a `timestamp` with a time zone, valid enum values, and a
nonempty `event_type`. Validated structures can nest up to 64 containers,
including the root. Validation rejects cycles and nonfinite `float` or `Decimal`
values in dictionary keys and values. JSON serialization of a `SecurityEvent`
rechecks `data` after mutation. JSON keys in HTTP bodies are strings.
Checks for other key types matter when calling the Python API directly.

The SSH analyzer validates the address, port, PID, and time. The Windows
analyzer rejects conflicting or duplicate named `EventData` fields and counts
unsupported event IDs separately. The PCAP analyzer uses the transport layer
associated with the selected outer IPv4 header. Analyzers count malformed
records when the format allows reading to continue safely. Malformed XML or
a PCAP read error can terminate analysis with an exception.
The HTTP body limit does not apply to the Python file analysis API.

The loader reads rules with `yaml.safe_load` and validates them against models.
An enum defines the supported operators. Dotted paths address nested fields.
Each `rule_id` must be unique within its rule set. The loader imposes no limits
on YAML rule file size, nesting depth, or alias complexity.

Database error responses omit SQL, connection parameters, and tracebacks.
A 422 response omits the full input value. Restrict access to server logs,
especially when using custom diagnostic settings.

## Data integrity and database privileges

Each HTTP batch is stored in one transaction. The API commits before returning
success. A failure rolls back events and associated alerts together.
Primary keys prevent duplicate UUIDs. Foreign keys require referenced events
to exist. A unique constraint on `(correlation_id, event_id)` prevents repeated
events in a correlation. The `position` field preserves their order.

Tests against a real PostgreSQL instance verified independent `Session` objects
and concurrent writes. Two requests with the same UUID produced one success
and one 409. The failed request left no partial batch. Other sessions could
not see uncommitted writes, and the API continued working after rollback.
A UUID neither authenticates an event nor prevents resubmission of the same
content under new UUIDs.

The `sde_migrator` role owns schema objects and applies migrations.
The `sde_runtime` role has `SELECT` and `INSERT` on application tables and
`SELECT` on `alembic_version`. It lacks DDL, `UPDATE`, `DELETE`, `TRUNCATE`,
and `TEMP` privileges, administrative attributes, and other role memberships.
Default privileges grant `SELECT` and `INSERT` on future tables the migrator
creates in `public`. Other objects require separate grants. See
[deployment.md](deployment.md) for role setup and transitioning an existing volume.

Readiness confirms connectivity, the expected revision, and the presence of
four tables. It does not compare individual columns and indexes. Use
`alembic check` for schema comparison.

## Containers and secrets

The API runs as UID 10001 with a read-only root file system.
The container uses `cap_drop: [ALL]`, `no-new-privileges`, and a size-limited
`tmpfs` at `/tmp`. The API port binds to `127.0.0.1`. The database port is
accessible on the `backend` network. The API also joins `frontend`, which
allows outbound connections.

The administrator, migrator, and application use distinct passwords.
The API receives only the `sde_runtime` password through `PGPASSWORD`.
During initialization, the database receives all three passwords to set up
the roles. Docker administrators can read container environments and volume
contents. The unprivileged UID and container settings limit what the process
can do. Security also depends on the host and Docker Engine.

`.gitignore` excludes environment and pgpass files. `.dockerignore` excludes
secrets, local environments, caches, IDE files, and tool directories from the
build context. The Dockerfile copies selected project paths. Check `src` and
`migrations` for secrets. Deleting a file in a later `RUN` instruction leaves
it in the earlier image layer. Ignore rules have no effect on existing Git history.

## Completed checks

A manual review covered architecture and code security. After fixes, checks
covered PostgreSQL regression tests, privileges, Docker configuration, HTTP
limits, and database recovery. See [development.md](development.md) for
integration results and measurements.

On November 26, 2026, checks covered 25 runtime packages installed in the
Linux image. Versions matched `constraints-runtime.txt`, and `pip check` found
no dependency conflicts. The audit ran `pip-audit` 2.10.1 in a separate
temporary container without installing it in the application image.
The tool reported no known vulnerabilities in the packages checked.
Docker removed the container on exit with `--rm`. The temporary tool image
was retained. With the owner's permission, the audit sent public package
names and versions to the advisory service. The command omitted the service
option, so it used PyPI, the default confirmed by the help output for
`pip-audit` 2.10.1.

A local pattern search covered 11 commits and 142 unique Git blobs. Matches
in URLs and assignments were example values and variable references.
The patterns found no actual secrets. The search covered only available
history and known credential patterns.

The review excluded a full audit of system packages in the Docker image
and inspection of the host kernel. Dependency findings reflect the vulnerability
data available on the audit date.

## Residual risks

The project sets no aggregate memory or CPU budget for concurrent requests,
request rate limit, disk quota, or automatic retention policy for old events.
Several individually valid requests can exhaust resources together.
File analyzers accumulate results in memory. Large XML elements and YAML
rule files also consume resources.

Correlation is limited to one batch and one greedily selected candidate per
group. A matching sequence can go undetected. See [usage.md](usage.md) for
supported input formats and protocols.

Neither the client IP address nor event content provides authorization.
Database roles limit the API process's privileges, but it can still read
all events and insert new ones. Data protection depends on backups, protection
of the environment file, access controls for Docker administration, and
environment configuration.
