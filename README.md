# Scrutiny

[![Chicken Scheme](https://img.shields.io/badge/Chicken-Scheme-orange.svg)](https://call-cc.org/)

Scrutiny is an issue tracker written in [CHICKEN Scheme](https://www.call-cc.org/). It has a modular, interface-driven design and includes three interfaces:

- a **command-line interface**,
- a **JSON REST API**, and
- a **browser-based web UI**,

all three built on top of the same core library and s-expression API layer.

## Features

- Issues with comments (including threaded replies) and file attachments
- Projects, labels, and issue-to-issue relations
- Full-text and field-based advanced search
- Role-based access control (RBAC): users, roles, and permissions
- Token-based sessions with password reset support
- Notifications when watched issues change, in the CLI, the web UI, the REST API and Atom feeds
- A REST API and a cookie-authenticated web UI, both routed through the same `scrutiny-api` layer.

## Requirements

- [CHICKEN Scheme](https://www.call-cc.org/) 6.1.0 or later.
  CHICKEN 6.0.0 builds Scrutiny and passes its tests, but do not run the web or REST server on it: its compiler merges closures in a way that is not safe for threaded code. Eggs are built at `-O2` or higher by default, which turns this on, and under concurrent requests the servers then drop connections and return wrong results. If you must use 6.0.0 for the servers, build every egg Scrutiny depends on with `-O1`.
- The following eggs (installed automatically by `chicken-install`, see [scrutiny.egg](scrutiny.egg)): `srfi-1 srfi-13 srfi-14 srfi-18 srfi-69 datatype crypt message-digest sha2 base64 pbkdf2 sqlite3 sql-null json openssl spiffy intarweb uri-common uri-generic sxml-transforms awful http-session spiffy-cookies matchable yasos`
- `sqlite3` 3.7.5 or later, which `chicken-install` fetches for you. Version 3.7.4 tells SQLite the length of a text value in characters rather than bytes, so text with non-ASCII characters is cut short when it is written, and the non-ASCII tests in `tests/` fail. If you have to keep 3.7.4, rebuild it with the fix in `patches/`:

  ```bash
  chicken-install -r sqlite3                     # fetch the source into the cache
  cp -r ~/.cache/chicken-install/sqlite3 /tmp/sqlite3-src
  cd /tmp/sqlite3-src
  patch -p1 < /path/to/scrutiny/patches/sqlite3-3.7.4-byte-lengths.patch
  chicken-install
  ```

## Installation

```bash
git clone <this-repo>
cd scrutiny
chicken-install
```

This builds the core library, the REST and web UI extensions, and the `scrutiny` command-line program in the project directory.

### Upgrading from a CHICKEN 5 build

Databases written by the CHICKEN 5 build of Scrutiny work unchanged: passwords still verify, repository credentials still decrypt, and attachments keep their bytes. To upgrade, install CHICKEN 6.1.0 or later, then run `chicken-install` in the project directory; it installs the eggs Scrutiny needs, including `sqlite3` 3.7.5. Remove any `*.so`, `*.import.scm` and other build files left by CHICKEN 5 first, because CHICKEN 6 cannot load them. `tests/test-c5-golden.scm` checks this compatibility against values recorded from the CHICKEN 5 build.

## Getting started: the CLI

The CLI reads and writes an SQLite database file (`scrutiny.db` by default, in the current directory) and keeps your login session in `~/.scrutiny-session`.

### Register and log in

```bash
scrutiny register
```

You'll be prompted for a username, email, and password. A freshly registered user gets the default `user` role, which can list, view, create, update, and comment on issues (see [Creating an administrator](#creating-an-administrator) below for admin-only actions like deleting issues or managing users).

```bash
scrutiny login
```

Enter your username and password. Run `scrutiny session` afterwards to confirm you're logged in and see when the session expires.

### Create and work with issues

```bash
scrutiny create
```

Prompts for a title, a multi-line description (end with a line containing just `.`), and a priority. Prints the new issue's ID.

```bash
scrutiny list                           # table of all issues
scrutiny view <issue-id>                # full detail, including comments
scrutiny comment <issue-id> "some text" # add a comment (prompts for your name)
scrutiny update <issue-id>              # edit an existing issue
```

### Other useful commands

```bash
scrutiny search 'status:open priority:high'   # advanced search query
scrutiny logout
```

Run `scrutiny` with no arguments (or `scrutiny help`) for the full command list, including project, label, relation, and attachment management.

### Attachments

Files can be attached to an issue, or to one of its comments. `view` shows each comment's ID and the files attached to the issue and its comments.

```bash
scrutiny attach-file <issue-id> report.pdf               # attach to the issue
scrutiny attach-file <issue-id> log.txt <comment-id>     # attach to a comment
scrutiny issue-attachments <issue-id>                    # list with sizes and IDs
scrutiny download-attachment <attachment-id> [path]      # default: current directory
scrutiny delete-attachment <attachment-id>
```

Attachments are limited to 10 MB each. Only the person who added a file, or a user with the `delete_issue` permission (an admin), can delete it. Deleting an issue deletes its comments and attachments too.

### Notifications

You watch an issue when you create it, comment on it or attach a file to it, and you can watch or unwatch any issue yourself. Watching a project tells you about issues created in it or added to it. When someone else changes a watched issue, you get a notification. You are never notified of your own changes.

```bash
scrutiny notifications            # unread notifications; "notifications all" for all
scrutiny mark-read <id>           # or: scrutiny mark-all-read
scrutiny watch <issue-id>         # unwatch, watchers, watch-project, unwatch-project
scrutiny feed-url                 # your Atom feed addresses; "feed-url regenerate" replaces them
```

`list` ends with the number of unread notifications. Feed addresses contain a secret token, since a feed reader cannot log in; set `SCRUTINY_WEB_URL` (for example `https://tracker.example.org`) to have `feed-url` print full addresses. The web server takes a `base-url:` argument for the links inside feeds; otherwise it uses each request's Host header.

## Getting started: the web interface

The web UI (`scrutiny-web.scm`) is a library extension, not a standalone program, so it needs to be started it from a short Scheme script. Create a file, e.g. `start-web.scm`:

```scheme
(import scrutiny-lib scrutiny-web)
(import (chicken base) srfi-18)

(ensure-db "scrutiny.db")
(start-web-server port: 8080)

;; keep the process alive -- start-web-server runs the server in its
;; own background thread and returns immediately
(let loop () (thread-sleep! 3600) (loop))
```

Then run it and open your browser:

```bash
csi -s start-web.scm
```

```
Scrutiny Web UI server started on port 8080
```

Visit `http://localhost:8080/login`, log in with a user you registered via the CLI (or via the API), and you can:

- list, view, create, edit, delete, and comment on issues at `/issues`
- attach files to an issue or with a comment, download them, and delete them
- watch or unwatch an issue, and read your notifications at `/notifications`, which also shows your Atom feed addresses
- manage users and roles at `/admin/users` and `/admin/roles` (admin only)

Log out from the nav bar, or `Ctrl-C` the process to stop the server.

### Creating an administrator

Both the CLI's admin commands and the web UI's `/admin/*` pages require the `manage_users` permission, which only the `admin` role has. To promote your first user to `admin`, run this once from `csi` in the project directory:

```scheme
(import scrutiny-lib auth-interface local-auth-provider session-interface db-session-provider)
(ensure-db "scrutiny.db")
(set-auth-provider! (create-local-auth-provider (get-db)))
(let ((usr (get-user "your-username")))
  (assign-role-to-user (user-id usr) "admin"))
```

After that, `your-username` can create other users, assign roles, and access every admin page and CLI admin command.

## Database versions and upgrades

The database schema is versioned. Its definition lives in the numbered SQL files in `migrations/`, and every Scrutiny program upgrades an older database when it opens it, after writing a backup copy next to it. A database that is newer than the installed Scrutiny, or that does not match any known version, is refused rather than changed.

```bash
scrutiny db-status [file]       # schema version and pending migrations
scrutiny db-migrate [file]      # back up, upgrade, and exit
scrutiny db-backup [file]       # write a backup copy now
scrutiny db-verify [file]       # compare the schema with its recorded version
```

See [docs/SCHEMA.md](docs/SCHEMA.md) for how versioning works and the rules for changing the schema.

## REST attachment endpoints

All need an `Authorization: Bearer <token>` header. File data is sent and returned as base64 in JSON, except by `/content`, which returns the raw bytes.

| Method and path | Purpose |
|---|---|
| `POST /api/v1/issues/:id/attachments` | Upload. Body: `{"filename": ..., "data": "<base64>", "content_type": ..., "comment_id": ...}`; the last two are optional. Returns the metadata. |
| `GET /api/v1/issues/:id/attachments` | Metadata of every file of the issue, including its comments' files. |
| `GET /api/v1/comments/:id/attachments` | Metadata of one comment's files. |
| `GET /api/v1/attachments/:id` | Metadata (`id`, `issue-id`, `comment-id`, `filename`, `content-type`, `size`, `sha256`, `uploader`, `created-at`); add `?include=data` for the base64 data. |
| `GET /api/v1/attachments/:id/content` | The file itself, as a download. |
| `DELETE /api/v1/attachments/:id` | Delete (uploader or `delete_issue` permission). |

An upload over the size limit gets `413`. `start-rest-server` takes `max-attachment-size:` (in bytes) to change the limit.

## REST notification endpoints

All need an `Authorization: Bearer <token>` header.

| Method and path | Purpose |
|---|---|
| `GET /api/v1/notifications?unread=1&limit=N` | The caller's notifications, newest first; both parameters are optional. |
| `GET /api/v1/notifications/count` | The number of unread notifications. |
| `POST /api/v1/notifications/:id/read` | Mark one read. |
| `POST /api/v1/notifications/read-all` | Mark all read. |
| `PUT` / `DELETE /api/v1/issues/:id/watch` | Watch or unwatch an issue. |
| `GET /api/v1/issues/:id/watchers` | The user names watching an issue. |
| `PUT` / `DELETE /api/v1/projects/:id/watch` | Watch or unwatch a project. |
| `GET` / `POST /api/v1/me/feed-token` | The caller's feed token; `POST` makes a new one. |

The Atom feeds are served by the web server, without a login: `/feeds/<token>/notifications.atom` and `/feeds/<token>/issues/<issue-id>.atom`.

## Running the tests

```bash
chicken-install                 # rebuild first, so installed .so files match the source
csi tests/run.scm
```

This runs the full suite, including live-server groups for both the REST API and the web UI (each spins up its own server on a scratch database and tears it down afterward). `run.scm` also runs the other `tests/test-*.scm` files, each in its own process, with the same `csi` that runs it.

## Architecture

| Layer | File(s) | Role |
|---|---|---|
| Schema | `schema-migrations.scm`, `migrations/*.sql` | Versioned schema, migration runner, backups |
| Core library | `scrutiny-lib.scm` | Database, CRUD for issues/comments/attachments, auth/session wiring |
| Bytes and text | `binary-utils.scm` | Random bytes, hex digits, and conversions between text, bytes and the raw strings the `base64` and `pbkdf2` eggs use |
| Auth | `auth-interface.scm`, `local-auth-provider.scm` | Provider-based authentication, password hashing, RBAC |
| Sessions | `session-interface.scm`, `db-session-provider.scm` | Token-based session storage |
| Extensions | `project-management.scm`, `label-management.scm`, `issue-relations.scm`, `advanced-search.scm` | Projects, labels, relations, search |
| Notifications | `notifications.scm` | Events, watchers, notifications, feed tokens, Atom feeds, delivery channels |
| API layer | `scrutiny-api.scm` | The single s-expression interface every front end is built on |
| Front ends | `scrutiny-cli.scm`, `scrutiny-rest.scm`, `scrutiny-web.scm` | CLI, JSON REST API, and browser UI |

Auth and session storage are pluggable via the provider pattern (`auth-provider`, `session-provider` records). `local-auth-provider`/`db-session-provider` are the SQLite-backed default implementations.

## License

AGPL-3
