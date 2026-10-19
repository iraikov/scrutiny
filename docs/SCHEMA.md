# Schema evolution

This document explains how the Scrutiny database schema is versioned and
changed. It covers the migration files, what happens when a program opens
a database, the commands for inspecting and upgrading a database, and the
rules for writing a new migration.

## How it works

The schema is defined only by the files in `migrations/`. Each file is
named `NNNN_name.sql`, holds plain SQL, and changes the schema in one
direction: forward. There are no "down" migrations.

`schema-migrations.scm` reads these files when the library is compiled and
carries them inside the installed module. An installed Scrutiny therefore
knows exactly which schema versions it understands, whatever files are on
disk at run time.

Every database records the migrations applied to it in the table
`_scrutiny_migrations`. Each row holds the version, a description, the time
it was applied, whether it succeeded, the SHA-384 checksum of the file that
was run, and how long it took. `PRAGMA user_version` is set to the latest
applied version, so `sqlite3 scrutiny.db 'PRAGMA user_version'` shows the
version without Scrutiny.

## Opening a database

Every Scrutiny program (the CLI, the web interface and the REST server)
opens the database through `ensure-db`, which calls `migrate-db!`. That
procedure compares the database with the embedded migrations and acts as
follows.

| Database state | Result |
|---|---|
| New or empty | All migrations are applied. Nothing is printed. |
| Behind | A backup is taken, then each pending migration is applied in order. |
| Up to date | Nothing changes. |
| Records a version this build does not know | Refused: the database is newer than the code. Use a newer build. |
| Records a migration whose checksum differs from the file | Refused: a committed migration was edited. |
| Records a failed migration | Refused: the database is dirty. Restore a backup. |
| Has tables but no `_scrutiny_migrations` | Adopted (see below), then migrated. |

Each migration runs in its own `BEGIN IMMEDIATE` transaction, together
with its row in `_scrutiny_migrations`. The immediate transaction takes
SQLite's write lock, so two processes cannot migrate the same database at
the same time. A process that has to wait retries for up to 10 seconds,
then checks again whether the other process already applied the
migration. If any statement fails, the whole migration rolls back and the
database stays at the previous version.

### Backups

Before applying anything to a database that already holds tables, Scrutiny
copies it with `VACUUM INTO` to

    <database file>.backup-<UTC time>-v<version before the upgrade>

next to the original. Only the five newest backups of each file are kept.
To restore one, stop every Scrutiny process and copy the backup over the
database file.

### Databases created before versioning

A database created before versioning has tables but no
`_scrutiny_migrations`. Scrutiny compares its shape (tables, columns with
their types, `NOT NULL`, defaults and primary keys, and indices) with the
shape each migration version produces. If it matches a version exactly,
every migration up to that version is recorded as applied and the rest are
run. If it matches none, Scrutiny refuses to open it and lists the
differences from version 1.

`0001_baseline.sql` is the schema older databases have. `0002` adds the
project repository columns and rebuilds `attachments` with its current
constraints, so a database from just before versioning matches version 2.

Later migrations, each described in the comment at the top of its file:

| Migration | Change |
|---|---|
| `0003_reset_attempts` | The table behind the password-reset rate limit. |
| `0004_attachment_storage` | Attachments belong to an issue, optionally through a comment, and are stored as bytes with size, SHA-256 and uploader. |
| `0005_notifications` | Issue creators and comment authors as user ids; issue and project watchers; events; notifications; feed tokens. |

## SQL functions available to migrations

SQLite has no base64 or SHA-256 functions, so the migration runner defines
two on every database it migrates:

| Function | Result |
|---|---|
| `scrutiny_unbase64(text)` | The bytes a base64 string encodes, as a BLOB. |
| `scrutiny_sha256(blob)` | The SHA-256 digest of a BLOB, as lowercase hex. |

Committed migrations use them (`0004` converts attachment data with
both), so they never change meaning. A new function may be added for a
new migration; an existing one is never altered or removed.

## Commands

Each command takes an optional database file and defaults to
`scrutiny.db`. They open the file themselves, before the normal startup
migration, so a database can be inspected before it is changed.

```bash
scrutiny db-status
```

Shows the applied version, the latest version this build knows, and any
pending migrations or problems.

```bash
scrutiny db-migrate
```

Takes a backup if needed, applies pending migrations, prints the version
reached, and exits. It exits with status 1 on any refusal or failure. Use
it as a separate step before restarting servers.

```bash
scrutiny db-backup
```

Writes a backup now.

```bash
scrutiny db-verify
```

Rebuilds the schema of the database's recorded version in memory and lists
any differences from the actual database. It exits with status 1 when they
differ.

## Rules for changing the schema

1. **Never edit or remove a committed migration.** Fix a mistake with a
   new migration. `migrations.lock` holds one line per migration with its
   checksum, and `tests/test-migrations.scm` fails if a line no longer
   matches. When you add a migration, the test prints the line to append.
2. **One change per migration.** Name the file after what it does and start
   it with a comment explaining why.
3. **Do not use `IF NOT EXISTS`.** A migration runs exactly once, so it
   should fail loudly if the schema is not what it expects.
4. **Expand, then contract.** To rename or drop a column or table, first
   add the new form and make the code use it. Remove the old form in a
   later release, once no running build depends on it.
5. **Change constraints by rebuilding the table.** SQLite cannot add
   `NOT NULL`, a non-constant default, a `CHECK` or a foreign key to an
   existing column. Instead, create `<table>_new`, copy the rows with
   `INSERT INTO ... SELECT`, drop the old table, rename the new one, and
   recreate its indices (see `0002`). Give `CHECK` constraints a name. The
   rebuild relies on foreign-key enforcement being off, which is SQLite's
   default and how Scrutiny opens its databases.
6. **Do not drop data silently.** A copy that cannot keep a row should
   fail, which rolls the migration back. Do not filter the row out.
7. **Give a migration that changes existing rows an upgrade fixture.** Add
   `tests/fixtures/at_NNNN.sql` with rows as they stood at the previous
   version, and a test that migrates a new database to that version
   (`migrate-db!` with `target:`), loads the rows, migrates to the latest
   version and checks them (see `at_0003.sql`).
   `tests/test-migrations.scm` hard-codes the latest version, so adding a
   migration fails that test until you have made this check and raised
   the number.
8. **Keep data seeding out of migrations** when the code already seeds it
   idempotently, as `local-auth-provider.scm` does for the default roles
   and permissions.

## Adding a migration

1. Create `migrations/NNNN_name.sql` with the next number.
2. Add it to the `source-dependencies` of `schema-migrations` in
   `scrutiny.egg`, so that editing it triggers a rebuild.
3. Run `chicken-install`, then `csi tests/run.scm`. Append the line printed
   by the migration suite to `migrations.lock`, add an upgrade fixture if
   needed, and raise the latest version in that suite.

## Releasing

1. Back up the database, or rely on the automatic backup.
2. Run `scrutiny db-migrate` against the production database.
3. Restart the web and REST servers.

Rolling back to an older build only works if the release added no
migration, because an older build refuses a newer database. Otherwise, fix
forward with a new migration.
