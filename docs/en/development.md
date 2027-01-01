# Development, testing, and benchmarks

[Русский](../development.md) | **English**

## Environment and source layout

The supported Python range is `>=3.11,<3.12`. The project version in
`pyproject.toml`, `config.py`, and `__init__.py` is 0.1.0.
Run commands from the repository root.

On Linux with Python 3.11 installed, run the following commands.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -c constraints-runtime.txt -e ".[dev]"
```

On Windows, use PowerShell.

```powershell
py -3.11 -m venv .venv
.venv/Scripts/python.exe -m pip install -c constraints-runtime.txt -e ".[dev]"
.venv/Scripts/python.exe -m pytest -m "not postgresql"
```

Linux containers use their own Python installation and packages.
A Windows `.venv` cannot run inside Linux.

Source code lives in `src/security_detection_engine`. The package includes the rules.
Tests live in `tests` and migrations in `migrations`. The pytest configuration
in `pyproject.toml` adds `src` to `pythonpath`. Identifiers are in English.
Comments and docstrings are in Russian. Ruff uses `line-length=88`, targets
`py311`, and enables checks E, F, I, and UP. Tests use `tmp_path` for temporary files.

## Checking changes

```bash
python -m pytest -m "not postgresql" -q
python -m ruff check .
python -m ruff format --check .
git diff --check
```

This command excludes PostgreSQL tests. A regular pytest run skips them with
an explanation if `SDE_TEST_DATABASE_URL` is unset. The full suite requires a
dedicated PostgreSQL instance that meets the safeguards below. If a URL is set,
connection errors or failed safety checks fail the tests. The fixture never
falls back to SQLite.

After changing a module, run its tests first, then the full suite.
Verify ORM changes with a new migration and `alembic check`.
Applied migrations retain their IDs independently of the current application code.
`test_expected_revision_matches_alembic_head` checks `EXPECTED_REVISION` in
`storage/revision.py` against the actual Alembic revision graph.

## Setting up PostgreSQL tests

The fixture creates a unique temporary schema, applies migrations, and drops
the schema after the test. A dedicated role must own the dedicated test database.
The database comment must be `sde:disposable-tests`. The role must have none
of the attributes `SUPERUSER`, `CREATEDB`, `CREATEROLE`, `REPLICATION`, or
`BYPASSRLS`, no other role memberships, and no `CONNECT` privilege on any other
database accepting connections. The fixture verifies these conditions before
running DDL. The database name alone is insufficient.

Use Bash on Linux or WSL from the repository root. Use a separate Compose
project named `sde-tests` with its own volume. Before the first run, verify that
the name is available and `sde-tests_postgres_data` does not exist. Reuse the
same project and password file on subsequent runs.

```bash
umask 077
cp -n .env.example .env.test
```

For the first run, set `POSTGRES_DB=sde`, `POSTGRES_USER=sde_admin`, and three
distinct random passwords for `POSTGRES_PASSWORD`, `MIGRATOR_PASSWORD`, and
`APP_PASSWORD` in `.env.test`. Use a shell without matching environment variables
that could override the file.

```bash
dc_test() { docker compose -p sde-tests --env-file .env.test "$@"; }
dc_test config --quiet
dc_test up -d --wait db
```

Open an administrator session once on the new cluster.

```bash
dc_test exec db psql -X -U sde_admin -d sde -v ON_ERROR_STOP=1
```

At the `\password` prompt, assign a separate password to the test database owner.
The owner can create isolated schemas. Revoke `CONNECT` from `PUBLIC` as shown
below only on this dedicated cluster. Compose initialization has already revoked
`PUBLIC` access to the `sde` database.

```sql
CREATE ROLE sde_test_owner LOGIN;
\password sde_test_owner
CREATE DATABASE sde_regression OWNER sde_test_owner;
COMMENT ON DATABASE sde_regression IS 'sde:disposable-tests';
REVOKE CONNECT ON DATABASE postgres, template1 FROM PUBLIC;
\q
```

Build a separate test image from the repository root. The build needs access
to the image registry and package index. Install development dependencies before
connecting the container to the isolated database network.

```bash
docker build -t sde-tests-dev:local -f - . <<'DOCKERFILE'
FROM python:3.11-slim
WORKDIR /build
COPY pyproject.toml constraints-runtime.txt ./
COPY src/ src/
RUN python -m pip install --no-cache-dir -c constraints-runtime.txt ".[dev]"
DOCKERFILE
```

Enter the password for `sde_test_owner`. The container receives it through the
environment. On the `sde-tests_backend` network, `db` resolves to the test
PostgreSQL instance. The container mounts the current directory with the source
and tests read-only.

```bash
(
  read -rsp 'Пароль sde_test_owner: ' PGPASSWORD && echo
  export PGPASSWORD
  docker run --rm --network sde-tests_backend -e PGPASSWORD \
    -e SDE_TEST_DATABASE_URL=postgresql+psycopg://sde_test_owner@db:5432/sde_regression \
    --mount "type=bind,src=$PWD,dst=/checks,readonly" -w /checks \
    sde-tests-dev:local python -m pytest -q -rs -o cache_dir=/tmp/pytest-cache
)
```

The fixture checks the database and role privileges before creating the schema,
then sets `SDE_DATABASE_URL` for the API and Alembic. Review the pytest summary
and the reasons for any skips. Stop the cluster while retaining the volume.

```bash
dc_test stop
```

## Migrations and dependencies

Use Alembic to create the schema. To check the model, use the `migrate` service
or set `SDE_DATABASE_URL` for `sde_migrator` on a dedicated external database.

```bash
python -m alembic upgrade head
python -m alembic check
```

Test downgrade and upgrade cycles only in a disposable schema or database.
Downgrading to `base` drops tables and their data.

`pyproject.toml` defines project dependencies and the `dev` extra.
`constraints-runtime.txt` pins 25 runtime packages tested in the Linux image.
It lets you install compatible versions with the existing package manager.
Docker applies these constraints when installing runtime dependencies.
The file does not fully pin development dependencies, the build backend,
the base image, or artifact hashes.

Check dependency consistency in a running container with these commands.

```bash
docker compose -p sde-local --env-file .env exec -T api python -m pip check
docker compose -p sde-local --env-file .env exec -T api python -m pip list --format=freeze
```

Compare installed packages against the constraints, accounting separately for the
local project, pip, setuptools, and wheel. Install audit tools in a separate
temporary environment.

## Verified results

On November 27, 2026, the full suite ran against a real PostgreSQL instance
in 27.94 seconds with 318 passed, 0 skipped, and 1 warning.
Ruff lint and format checks and `git diff --check` passed.
Verification covered direct Pipeline calls, HTTP ingestion from all sources,
mixed-source batches, concurrent writes with conflicting UUIDs, independent
transaction rollback, reads before commit, migrations, and API recovery after
a PostgreSQL outage. Test counts do not measure code coverage.

The known Starlette warning comes from HTTPX use in FastAPI's `TestClient`.
It remains visible. In a container with a read-only file system, `pip check`
may warn that the pip cache is inaccessible.

## Performance measurements

Measurements on November 26, 2026 used Linux containers on Ubuntu under WSL,
Python 3.11.18, PostgreSQL 18.3, 8 available CPUs, and about 3.76 GiB of RAM.
The workload used synthetic events, one detection rule, and one correlation rule.
Short benchmarks report the median of three runs.

| Pipeline events | Time | Events/s | Peak Python memory allocation |
|---:|---:|---:|---:|
| 100 | 3.66 ms | 27,308 | 0.13 MiB |
| 1000 | 37.94 ms | 26,361 | 1.28 MiB |
| 10,000 | 332.37 ms | 30,087 | 12.57 MiB |

A separate run measured memory with `tracemalloc` after creating the input batch.
Measurements exclude process RSS and container memory. Pipeline figures cover
in-memory analysis.

| REST API events | Body size | End-to-end request time |
|---:|---:|---:|
| 1 | 272 bytes | 13.19 ms |
| 100 | 26,037 bytes | 201.35 ms |
| 1000 | 260,262 bytes | 1.528 s |

HTTP timings include validation, Pipeline execution, and the PostgreSQL transaction commit.

| Clients sending 100 events each | Group completion time | Median request time |
|---:|---:|---:|
| 2 | 312.80 ms | 299.59 ms |
| 5 | 2.620 s | 2.486 s |

Latency increased noticeably with five clients. The cause of the slowdown
in this benchmark remains unknown.

| Analyzer, 10,000 records | File size | Time |
|---|---:|---:|
| SSH | 890,000 bytes | 426.19 ms |
| Windows XML | 1,280,017 bytes | 454.79 ms |
| PCAP | 560,024 bytes | 2.809 s |

Tests used at most 10,000 records per source. These results apply to the
specific environment and dataset tested. The measurements establish neither
a production SLA nor a sustainable concurrency limit.
