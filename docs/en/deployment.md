# Deployment and operations

[Русский](../deployment.md) | **English**

## Docker Compose and WSL

Container deployment requires Docker Engine and the Compose plugin. Builds need
access to Docker Hub and the Python package index. The application image uses
Python 3.11 slim. The database uses `postgres:18.3-bookworm`.
The Dockerfile installs the project and its runtime dependencies from
`pyproject.toml` using `constraints-runtime.txt`. Install development tools separately.

On Windows, use Bash in Ubuntu under WSL with Docker Engine available.
Docker Desktop is optional for this setup. Check `docker version` and
`docker compose version`. Change to the repository root under `/mnt/<drive>/...`
or wherever you cloned it. Containers do not use the Windows `.venv`.
On mounted Windows file systems, `chmod` behavior depends on WSL settings.
You can store the environment file containing secrets in your WSL home
directory with mode `0600` and pass it with `--env-file`.

See the [README](../../README.en.md) for the quick start. On first use, create
an environment file from `.env.example` and set distinct values for
`POSTGRES_PASSWORD`, `MIGRATOR_PASSWORD`, and `APP_PASSWORD`. Use ASCII letters,
digits, and underscores for the database and administrator names.
Compose passes the password to libpq through `PGPASSWORD`, so it needs no URL encoding.
Single quotes preserve literal `$` and `#` characters in the environment file.
Escape embedded single quotes according to Compose environment file syntax.

```bash
dc() {
    docker compose -p sde-local --env-file .env "$@"
}
dc config --quiet
dc up -d --build --wait
dc ps -a
curl -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/health/ready
```

Expect `healthy` for `db` and `api` and `Exited (0)` for `migrate`.
Compose waits for `pg_isready` to confirm that PostgreSQL accepts TCP connections,
then runs `python -m alembic upgrade head`. Uvicorn starts after the migration
succeeds. Migrations run in a separate service. A subsequent `up` may run the
completed `migrate` service again.

Uvicorn listens on `0.0.0.0:8000` inside the container. Docker publishes the port
only on `127.0.0.1:8000` on the host. PostgreSQL uses the internal `backend` network.
The API also joins `frontend` for port publishing. Access from Windows depends
on the WSL networking mode. Test localhost from WSL first, then from Windows.
If access fails, check local routing while keeping the API bound to loopback.

## Configuration

Compose reads `.env` or the file specified with `--env-file`.
The application does not automatically load `.env`.

| Compose variable | Requirement and value | Purpose |
|---|---|---|
| `POSTGRES_USER` | Defaults to `sde_admin` | Administrator role for a new PostgreSQL cluster. Set explicitly in `.env.example` |
| `POSTGRES_DB` | Required, e.g., `sde` | Application database |
| `POSTGRES_PASSWORD` | Required | Administrator password |
| `MIGRATOR_PASSWORD` | Required | Password for `sde_migrator` |
| `APP_PASSWORD` | Required | Password for `sde_runtime` |
| `COMPOSE_PROJECT_NAME` | Optional, also set with `-p` | Namespace for containers, networks, volumes, and the image tag |
| `SDE_MAX_REQUEST_BODY_BYTES` | Defaults to 5242880 | Request body limit passed to the API |

Compose builds separate `SDE_DATABASE_URL` values for `migrate` and `api`, both
with `host=db`. Other `SDE_` variables in the host's `.env` file are not
automatically forwarded to the API.

| Application setting | Default | Purpose |
|---|---|---|
| `SDE_DATABASE_URL` | `None`, required for API startup and online migrations | SQLAlchemy URL for PostgreSQL |
| `SDE_MAX_REQUEST_BODY_BYTES` | 5242880, integer > 0 | Maximum HTTP body bytes received |
| `SDE_RULES_DIRECTORY` | `rules` next to `config.py` in the installed package | Detection rules and the `correlation` subdirectory |
| `SDE_APP_NAME` | `security-detection-engine` | Application name setting |
| `SDE_VERSION` | 0.1.0 | Version reported by `/health` |
| `SDE_LOG_LEVEL` | `INFO` | `LogLevel` setting accepting `DEBUG`, `INFO`, `WARNING`, or `ERROR`. This alone does not configure Uvicorn logging |

Compose sets the libpq client variable `PGPASSWORD` to the appropriate role's password.
For an external database, you can use a pgpass file. Only test fixtures use
`SDE_TEST_DATABASE_URL`, as described in [development.md](development.md).

## Roles, schema, and data

The administrator is a superuser and creates the application roles.
During initial setup of a new cluster, `deploy/roles.sh` checks that the
passwords differ, revokes `PUBLIC` privileges on the database and the `public`
schema, creates the roles, and configures default privileges.

| Role | Privileges and purpose |
|---|---|
| `sde_admin` or the role named by `POSTGRES_USER` | Cluster initialization and administration |
| `sde_migrator` | `CONNECT`, `USAGE` and `CREATE` on `public`, ownership of application tables after migration |
| `sde_runtime` | `CONNECT`, `USAGE` on `public`, `SELECT` and `INSERT` on application tables, `SELECT` on `alembic_version` |

The runtime role has no administrative attributes, other role memberships,
`TEMP`, DDL, `UPDATE`, `DELETE`, or `TRUNCATE` privileges. The current schema uses
no sequences. On future tables created by `sde_migrator` in `public`, `sde_runtime`
receives `SELECT` and `INSERT`. Define privileges for other objects in the relevant migration.

Migrations `0001_storage` and `0002_unique_events` create the tables and enforce
event uniqueness within each correlation. The application expects revision
`0002_unique_events`. Readiness checks the revision and the presence of four tables.
Run the detailed ORM comparison separately.

```bash
dc run --rm --no-deps migrate python -m alembic check
```

Changing passwords in the environment file does not update existing roles.
For a volume at `0001_storage`, follow the [role transition guide](role-transition.md).
The operator must initiate this procedure explicitly and take a backup first.

The Compose project's named volume `postgres_data` mounts at `/var/lib/postgresql`.
`PGDATA` points to `/var/lib/postgresql/18/docker`. Changing the project name can
attach a new, empty volume. Reuse the project name and protected environment file.

## Operations and troubleshooting

```bash
dc ps -a
dc logs --tail=100 api migrate db
dc restart api
dc stop
dc up -d --wait
```

`stop` stops containers and preserves them along with their data.
`down` removes containers and networks while retaining the named volume.
Adding `-v` to `down` deletes the data volume. Recovery requires a backup.
Leave this flag out of routine shutdowns.

If `migrate` fails, check its exit code and logs, the database name, password,
table owner, and current revision. The API waits for migration success.
A uniqueness conflict during upgrade requires manual review of existing records.
Project scripts do not automatically modify conflicting records.

The `/health` liveness endpoint depends on the API process and returns `status=ok`
and `version`. The `/health/ready` readiness endpoint returns `status=ready` or
503 if the schema is inaccessible or incompatible. Liveness remains available
while PostgreSQL is down. After recovery, new requests can use the connection pool.
Lost requests are not retried automatically.

If port 8000 is busy, identify the local application using it.
An older environment file missing the new passwords blocks Compose startup.
Server logs may contain database error details. Remove sensitive data before
sharing diagnostic output.

## Local deployment with PostgreSQL installed on the host

This Windows PowerShell example uses Python 3.11, PostgreSQL 18, and PostgreSQL
client utilities on `PATH`. Start in the repository root. Check the service
and server readiness, then connect with `psql`.

```powershell
Get-Service -Name 'postgresql*'
pg_isready -h 127.0.0.1 -p 5432
psql -X -h 127.0.0.1 -p 5432 -U postgres -d postgres -v ON_ERROR_STOP=1
```

Proceed when the service is `Running` and the server reports `accepting connections`.
Use the administrator role of your dedicated cluster for initial setup.
In `psql`, verify that the application database name and both role names are free.
Both queries should return zero rows. If either finds a match, stop and determine
what the existing objects are used for.

```sql
SELECT datname FROM pg_database WHERE datname = 'sde_local';
SELECT rolname FROM pg_roles WHERE rolname IN ('sde_migrator', 'sde_runtime');
```

Create an application database separate from the test database. After connecting,
verify the database, server, and user with `\conninfo`. Stop setup on error.

```sql
CREATE DATABASE sde_local TEMPLATE template0;
\connect sde_local
\conninfo
```

Once connected to `sde_local`, run the commands below. Enter two distinct random
passwords at the `\password` prompts. The roles have no administrative privileges
or memberships in other roles. The administrator retains database ownership.

```sql
BEGIN;
CREATE ROLE sde_migrator LOGIN;
CREATE ROLE sde_runtime LOGIN;
\password sde_migrator
\password sde_runtime
REVOKE ALL ON DATABASE sde_local FROM PUBLIC;
GRANT CONNECT ON DATABASE sde_local TO sde_migrator, sde_runtime;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO sde_migrator;
GRANT USAGE ON SCHEMA public TO sde_runtime;
SET LOCAL ROLE sde_migrator;
CREATE TABLE public.alembic_version (version_num varchar(32) NOT NULL PRIMARY KEY);
GRANT SELECT ON public.alembic_version TO sde_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT ON TABLES TO sde_runtime;
COMMIT;
\q
```

As in `deploy/roles.sh`, `sde_migrator` creates the version table **before**
setting default privileges. This gives `sde_runtime` read-only access to that table.
The application can read from and insert into tables created by subsequent migrations.

Create a separate libpq password file outside the repository and restrict access
to the current user through Windows permissions. The examples below show the
two entries and a possible file path. Replace the angle-bracketed placeholders
with the assigned passwords. Escape `:` and `\` in fields with a backslash.
Save as plain UTF-8 text without a BOM. You can reuse an existing `pgpass.conf`
if it already contains matching entries.

```text
127.0.0.1:5432:sde_local:sde_migrator:<migrator password>
127.0.0.1:5432:sde_local:sde_runtime:<application password>
```

In a fresh PowerShell session with `PGPASSWORD` unset, specify the password file
path. Install the application and apply migrations as the table owner.

```powershell
$env:PGPASSFILE = Join-Path $env:APPDATA 'postgresql/sde-local.pgpass'
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -c constraints-runtime.txt .
$env:SDE_DATABASE_URL = 'postgresql+psycopg://sde_migrator@127.0.0.1:5432/sde_local'
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m alembic check
```

After upgrading to `0002_unique_events` and verifying the schema, start the API
under the runtime role in the same session.

```powershell
$env:SDE_DATABASE_URL = 'postgresql+psycopg://sde_runtime@127.0.0.1:5432/sde_local'
.\.venv\Scripts\python.exe -m uvicorn security_detection_engine.api.app:app --host 127.0.0.1 --port 8000
```

In another PowerShell window, check the API process and database readiness.
Expect `status=ok` with version `0.1.0` and `status=ready`, respectively.

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
Invoke-RestMethod http://127.0.0.1:8000/health/ready
```

On Linux, use the same SQL commands, `python3.11 -m venv .venv`, and
`.venv/bin/python`. Set environment variables with `export` and restrict
the password file to its owner (mode `0600`).
