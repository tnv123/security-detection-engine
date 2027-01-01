# Security Detection Engine

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?style=flat-square&logo=postgresql&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white)
![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-D71F00?style=flat-square&logo=sqlalchemy&logoColor=white)
![Pydantic](https://img.shields.io/badge/Pydantic-E92063?style=flat-square&logo=pydantic&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-555555?style=flat-square)

[Русский](README.md) | **English**

Security Detection Engine is a local MVP for normalizing security events and running batch analysis.
It converts SSH logs, Windows XML exports, and saved PCAP files into `SecurityEvent` objects.
The Detection Engine checks individual events against YAML rules. The Correlation Engine
looks for event sequences within a time window.

You can store results in PostgreSQL and retrieve them through the REST API.
The API accepts normalized events. The file analyzers are available through Python.
The project version is 0.1.0.

## Features and architecture

The project includes the Linux SSH Analyzer, Windows Event Log XML Analyzer,
Network PCAP Analyzer, shared `SecurityEvent` model, both engines, Unified Pipeline,
transactional PostgreSQL storage, REST API, and Docker Compose deployment.

```mermaid
flowchart TD
    F["SSH / Windows XML / PCAP"] --> A["Analyzers and normalization"]
    A --> E["SecurityEvent"]
    H["REST API — POST /analyze"] --> E
    E --> P["Pipeline"]
    P --> D["Detection Engine"]
    P --> C["Correlation Engine"]
    D --> R["PipelineResult"]
    C --> R
    E --> S["Storage Layer — separate persistence step"]
    R --> S
    S --> DB[("PostgreSQL")]
    DB --> G["REST API — GET"]
```

In Python, analysis and storage are separate calls. The `/analyze` endpoint combines
them in one request and commits the transaction before returning a successful response.

The project uses Python 3.11 with Pydantic 2 for models, PyYAML for rules, and Scapy
for PCAP files. FastAPI and Uvicorn handle HTTP requests. SQLAlchemy 2, psycopg 3,
and Alembic provide PostgreSQL access and migrations.
[constraints-runtime.txt](constraints-runtime.txt) pins the tested runtime dependency versions.

## Quick start

Install Docker Engine and the Docker Compose plugin. On Windows, run the commands
in Ubuntu under WSL with Docker installed there. Start in the repository root.
These steps assume a new volume. For an existing database, read the
[PostgreSQL role transition guide](docs/en/role-transition.md) first.

```bash
cp -n .env.example .env
```

On first use, edit `.env` and set three distinct random passwords for
`POSTGRES_PASSWORD`, `MIGRATOR_PASSWORD`, and `APP_PASSWORD`. On subsequent runs,
keep the existing password file and Compose project name (`sde-local` here).
Enclose values containing special characters in single quotes in `.env`.
Restrict access to the file to its owner because it contains secrets.

```bash
chmod 600 .env
docker compose -p sde-local --env-file .env config --quiet
docker compose -p sde-local --env-file .env up -d --build --wait
docker compose -p sde-local --env-file .env ps -a
curl -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/health/ready
```

Compose starts PostgreSQL, runs the one-shot migration service, and then starts the API.
Swagger UI is available at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).
The API listens on the host's loopback address, `127.0.0.1`. The PostgreSQL port stays
inside Docker. See [deployment.md](docs/en/deployment.md) for WSL, roles, and configuration.

## Submit an event

```bash
curl -fsS http://127.0.0.1:8000/analyze \
  -H 'Content-Type: application/json' \
  --data-binary '{"events":[{"timestamp":"2026-11-27T12:00:00Z","source":"linux","event_type":"ssh_authentication_failed","data":{"source_ip":"192.0.2.10","authentication_method":"password"}}]}'
curl -fsS 'http://127.0.0.1:8000/events?source=linux&limit=10'
curl -fsS 'http://127.0.0.1:8000/alerts?limit=10'
```

The POST response contains `event_count=1`, `alert_count=1`, `correlation_alert_count=0`,
one `SSH-001` alert in `alerts`, and an empty `correlation_alerts` list.
Each run generates new event and alert UUIDs. Running the example again creates
another event. Reusing an explicitly supplied UUID returns 409.
If the client assigned and saved the `event_id` before sending the request, it can
check for the event with `GET /events/{event_id}` after a lost response.
If the server assigned the UUID, the client may never learn it.

Stopping the services preserves the data in the named volume.

```bash
docker compose -p sde-local --env-file .env stop
```

## Directories and documentation

- `src/security_detection_engine/` contains the models, analyzers, engines,
  `pipeline/`, `storage/`, `api/`, and bundled `rules/`.
- `migrations/` contains the Alembic schema history.
- `tests/` contains unit tests and PostgreSQL integration tests.
- `deploy/` contains role initialization and transition instructions.
- `docs/` covers [architecture](docs/en/architecture.md),
  [deployment](docs/en/deployment.md), [usage](docs/en/usage.md),
  [development and benchmarks](docs/en/development.md), and the [security model](docs/en/security.md).

## Testing and MVP limitations

The suite includes 318 unit and integration tests, including tests against a real
PostgreSQL instance. Verification covered concurrent writes, transaction rollbacks,
migrations, and Docker Compose deployment.

See [development.md](docs/en/development.md) for test instructions, Ruff checks, and benchmarks.

The system is intended for local use in a controlled environment.
The API has no authentication or authorization. The client supplies the event source.
HTTP batches are limited to 1000 events and, by default, 5 MiB.
Correlation runs within a single batch. Greedy matching can miss an alternative sequence.
The analyzers support specific log formats and traffic with an outer IPv4 header.
Production workload limits have not been established.
See [usage.md](docs/en/usage.md) and [security.md](docs/en/security.md) for details.
