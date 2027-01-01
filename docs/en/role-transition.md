# Switching to separate PostgreSQL roles

[Русский](../../deploy/role-transition.md) | **English**

## When to use this procedure

Use this guide for existing deployments where the API and Alembic share a PostgreSQL administrator role.

The procedure supports revision `0001_storage` on a dedicated PostgreSQL cluster with the application tables in the `public` schema.

Plan the transition separately if other applications share the cluster or if it contains additional schemas, `SECURITY DEFINER` functions, or custom `PUBLIC` privileges.

## Preparation

Stop database writes. Back up the database and PostgreSQL roles, then verify that you can restore them on a separate volume.

Confirm the Compose project name, the volume to mount, the database name, and its owner.

Keep the existing values of `POSTGRES_USER`, `POSTGRES_PASSWORD`, and `POSTGRES_DB` in the environment file. The original PostgreSQL role retains administrative privileges.

Add `MIGRATOR_PASSWORD` and `APP_PASSWORD` with distinct random passwords. The role names `sde_migrator` and `sde_runtime` must be available.

## Transition procedure

Run these commands in Bash from the project root.

```bash
dc() {
    docker compose -p "$COMPOSE_PROJECT" --env-file "$ENV_FILE" "$@"
}
```

Before calling the function, set `COMPOSE_PROJECT` to the existing Compose project name and `ENV_FILE` to the path to its environment file.

Validate the configuration and build the image.

```bash
dc config --quiet
dc build migrate
```

Stop the API and start PostgreSQL.

```bash
dc stop api
dc up -d --no-deps --wait db
```

Create the application roles and transfer privileges on the existing tables.

```bash
dc exec -T db bash /docker-entrypoint-initdb.d/10-roles.sh
```

The script changes roles and privileges in a single transaction. It stops if the application roles already exist, the database revision differs from the expected revision, or a correlation alert links to the same event more than once.

Once the script succeeds, apply the migrations and start the API.

```bash
dc run --rm --no-deps migrate
dc up -d --no-build --wait api
```

## Verify the transition

Check service status and API readiness.

```bash
dc ps -a
curl -fsS http://127.0.0.1:8000/health/ready
```

Count the stored records.

```bash
dc exec -T db sh -c \
    'psql -X -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1' <<'SQL'
SELECT 'security_events' AS table_name, COUNT(*) FROM security_events
UNION ALL
SELECT 'detection_alerts', COUNT(*) FROM detection_alerts
UNION ALL
SELECT 'correlation_alerts', COUNT(*) FROM correlation_alerts
UNION ALL
SELECT 'correlation_events', COUNT(*) FROM correlation_events;

SELECT version_num FROM alembic_version;
SQL
```

The counts should match those from the same check before the transition. The expected revision after migration is `0002_unique_events`.

Before resuming writes, verify that you can retrieve existing events and alerts by ID.

## Rotate the administrator password

The previous configuration exposed the PostgreSQL administrator password to the API. Rotate it after the transition.

Connect to PostgreSQL.

```bash
dc exec db sh -c \
    'psql -X -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

Run `\password` for the current administrator role, then exit with `\q`.

Update `POSTGRES_PASSWORD` in the environment file and recreate the PostgreSQL container with the existing volume.

```bash
dc up -d --no-deps --force-recreate --wait db
```

Check API readiness.

```bash
curl -fsS http://127.0.0.1:8000/health/ready
```

Changing `POSTGRES_PASSWORD` in the environment file has no effect on the role password in an initialized database.

## Troubleshooting

If the script detects duplicate links, inspect the affected records. Do not delete them automatically.

If the role changes succeed but the migration fails, keep the API stopped. Once you resolve the cause, rerun only the migration.

To revert to the original state, restore the backup on a separate volume. Keep the original volume until you have verified the restored database.
