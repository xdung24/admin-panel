# admin-panel

`admin-panel` is a full-stack CRUD administration template with a ready-to-use
Projects extension, owner-scoped RBAC, and application-specific APIs. Its
frontend is embedded HTML, CSS, and vanilla JavaScript. HTTPS is the default transport. Application data
and secret values are stored in separate SQLCipher databases, each with its own
random key protected by the configured database password. Existing plaintext
SQLite application databases are rejected unless explicitly allowed with the
plaintext opt-in; that mode is insecure. This version does not migrate secrets
from an older application database that still contains a `secrets` table.
Existing single-value secrets databases are migrated to version 1 at startup.

## CRUD workspace and extension starter

After setup and login, `/` opens the Projects workspace at `/projects.html`.
Admins manage all projects; Operators can create, list, read, update, and delete
only their own. Operator accounts may have no generic application grants for
Projects-only access. Enable Operators during setup to create these accounts.
MFA remains optional by default and existing explicit enforcement settings are
preserved.

Projects demonstrates an actual database table in the encrypted main database,
embedded schema initialization, strict server-side validation, responsive
self-contained UI, web-session and managed-token HTTP endpoints, ownership
filters in SQL, version-conflict protection, and metadata-only audit records.
Read the [extension development guide](../../internal/projects/README.md) for
the file map, permission matrix, request/response contract, and copying steps.

The generic encrypted store is presented as **Applications** (namespaces) and
**Records** (versioned JSON). `/applications.html`, `/records.html`, and
`/record.html` are the current page names; `/mounts.html`, `/secrets.html`, and
`/secret.html` remain aliases. Storage filenames, API paths, cookie/header
names, existing data, and Blog storage are unchanged. Creating a namespace
does not generate a typed CRUD extension; Projects is the source-code example
for that.

## Code layout

The command remains one Go `main` package, organized by responsibility:

| File | Responsibility |
| --- | --- |
| `main.go` | Load configuration and enter the server lifecycle. |
| `startup.go` | Compose databases and extensions, configure listeners and TLS, and shut down gracefully. |
| `server.go` | Shared server state, session data, and runtime constants. |
| `routes.go` | Register HTTP routes; middleware is applied by startup. |
| `setup.go` | First-run setup, extension selection, and setup-window checks. |
| `auth.go` | Login, logout, session inspection, login throttling, and authorization helpers. |
| `proxy.go` | Resolve client IPs and HTTPS status using configured trusted proxies. |
| `pages.go` | Embed assets and templates, render pages, and enforce page access. |
| `health.go` | Database-aware readiness and process liveness handlers. |
| `responses.go`, `encryption.go` | Shared JSON responses and application encryption helpers. |
| `api_tokens.go` | Managed application token creation, listing, and revocation. |
| `projects.go` | Projects schema, authentication, and page adapters for `internal/projects`. |
| `secrets.go`, `secret_api.go` | Web secret handlers and Vault-compatible handlers, respectively. |
| `audit.go` | Audit recording adapters, scoped queries, and audit HTTP handlers. |

Related files such as `sessions.go`, `database.go`, and `middleware*.go` retain
their existing responsibilities. Encapsulated features live under `internal/`;
command-level adapters connect those packages to server-owned authentication,
audit, and persistence dependencies. Internal packages must not import the
command package.

## Requirements

- Go 1.26 or later
- A C compiler for the SQLCipher driver
- OpenSSL for integration tests

## Local HTTPS development

The bundled mkcert helper creates a certificate for `localhost`, `127.0.0.1`, and `::1` if no certificate/key pair exists. Install its local CA once if you want browsers and clients to trust the development certificate:

Windows:

```powershell
scripts\build.cmd
bin\mkcert.exe -install
scripts\start.cmd
```

Linux:

```bash
bash scripts/build.sh
bin/mkcert -install
bash scripts/start.sh
```

Open `https://localhost:9200/`. The server certificate and key are stored in
`scripts/data/cert/localhost.pem` and `scripts/data/cert/localhost-key.pem`. On
Linux, the directory is restricted to mode `0700`, and both files to `0600`.
Windows startup restricts access using `icacls`. Keep the local CA private
key in its CA root directory protected.

The startup scripts retain `scripts/data/vault.db` and `scripts/data/vault-secrets.db`
for compatibility, with backups under `scripts/backup/`. They start HTTPS on
port 9200 only. Set `SERVER_HTTP_ADDR=127.0.0.1:9201` to explicitly enable local
HTTP when needed; otherwise leave it unset. Set `SERVER_DB_PASSWORD` to override the
development-only default password `local-development-password`. A setup key is
generated only until the first account is created.

An unconfigured server allows initial administrator setup for 20 minutes. The setup window is stored in the database, so restarting the server does not reset it. After expiry, the setup page returns `423 Locked` until an administrator resets the unconfigured server's database state.

First-run setup has five phases: validate the setup key, optionally configure
domains and the server certificate, name the application and create the Admin
account, select optional app extensions, and continue to the login page. Skipping domain configuration
keeps the current domain and certificate settings. When Operators is selected,
setup initializes its encrypted operator database at the default
`*-operators.db` path beside the main database; an explicitly configured
`--operator-db` or `SERVER_OPERATOR_DB` database remains in use. The
setup-selected default database is reopened on restart; its database and key
file must both remain present. Existing setup-created default databases are
also recovered after upgrading.
Selecting Backup enables the `/backup.html` menu for scheduled backups,
on-demand archives, and restoring server data archives. Selecting Blog enables
the `/blog.html` menu and blog management endpoints. Blog remains unavailable
when its extension was not selected.

The initial account has the **Admin** role. The default installation is
administrator-only: operator routes and accounts are disabled unless Operators
is enabled during setup or an operator database is configured with `--operator-db` or
`SERVER_OPERATOR_DB`. The configured database is encrypted and uses its
own protected key file. Admins can then create, lock, unlock, reset two-factor
authentication for, and remove Operator accounts from `/operators.html`.
Locking an Operator blocks login and revokes their active web sessions.
Resetting two-factor authentication clears their TOTP setup and recovery codes
and revokes active sessions; when MFA enforcement is enabled, the Operator must
enroll again before continuing. Operators can manage secrets within their
assigned engines; application API tokens are administrator-only. An Admin can enable **Allow Operator to audit**
under Security to also permit scoped audit access; it is disabled by default
and the setting is shown only when the Operators extension is enabled. Operator
audit views include only resources within their assigned engines, plus their
own web secret-list events. Admins retain unrestricted audit access. Filtering
uses the Operator's current engine grants at query time; audit records do not
duplicate role or account-scope data.
Operators cannot access `/security.html`,
`/v1/settings`, `/operators.html`, or operator-management endpoints.
Admin accounts retain unrestricted web access. Admins assign one or more
existing engines when creating an Operator and can change them later from
`/operators.html`. Existing Operators are migrated with no engine grants and need
an Admin to assign them before they can access secrets. Each account can have
up to 100 exact engine grants, or none for Projects-only access. A grant covers every secret path in that engine
and does not grant access to similarly named engines. Operators with no
configured engines cannot access secrets.

## Blog extension

Enable **Blog** during initial setup to add blog management. Disabled
installations do not register a visible navigation item, and their page and
management endpoints return 404.

Administrators can create, update, publish, and delete blog posts from
`/blog.html`. Blog content is encapsulated in `internal/blog`; the command
package only supplies the existing session, audit, mail, and encrypted
secret-store dependencies. Published posts are available at `/blog/site` and
at GoBlog-style `/{post-type}/{year}/{month}/{day}/{slug}` permalinks. The
public extension also provides search, tag and post-type filtering, RSS at
`/blog/feed.xml`, and a sitemap at `/blog/sitemap.xml`.

The Blog post model, Markdown pipeline, preview behavior, permalink structure,
post types, and tags are adapted from
[GoBlog](https://github.com/goblogplatform/GoBlog). The imported portions are
Apache-2.0 licensed and retain their upstream license and notices in
`internal/blog/LICENSE-GOBLOG` and `internal/blog/NOTICE`. Gin, GORM, GoBlog's
independent authentication, plugin runtime, themes, external upload system,
and standalone server were not imported. The admin panel's existing SQLite
databases, sessions, MFA, authorization, audit logging, and backup behavior
remain authoritative. MySQL and PostgreSQL support is intentionally absent,
as are GitHub OAuth and GitHub Actions CI/CD.

The management UI supports Markdown, post types, author metadata, tags, SEO
descriptions, generated excerpts, publication state, and optimistic-locking
edits. The Blog API adds search (`q`), tag, and post-type filters, rendered and
sanitized HTML, and app-token-protected RSS and sitemap endpoints.

The encrypted, versioned secret is the source of truth for each post. Posts are
stored inside the dedicated `blog` engine at `posts/{slug}` (the fully
qualified secret path is `blog/posts/{slug}`), so changing blog content uses the same
encryption, version history, backup, and secret deletion behavior as other
server data. Edits use secret compare-and-set semantics to prevent one
administrator from silently overwriting a newer version. Blog list and edit
operations validate the stored post against its secret path and reject corrupt
or mismatched records. Drafts are visible only in the admin web application;
published posts are exposed on the public Blog pages and through the
token-authenticated Blog API. Drafts are never returned by either public or
managed API list/detail responses.
The `blog` engine is shown read-only in the Engines page with its live post
count and a link to Blog management. It remains reserved and cannot be deleted,
restored, or edited through the generic secret engine UI.

Optional SMTP configuration enables a delivery test from the Blog editor:

```dotenv
SERVER_BLOG_SMTP_HOST=127.0.0.1
SERVER_BLOG_SMTP_PORT=1025
SERVER_BLOG_SMTP_FROM=blog@example.test
# Optional for relays requiring authentication:
# SERVER_BLOG_SMTP_USER=
# SERVER_BLOG_SMTP_PASSWORD=
```

The host and sender must be configured together. Port `465` uses implicit TLS;
other ports use Go's STARTTLS behavior when offered. The focused tests use an
in-process fake SMTP server on a loopback port, so no external mail service is
required. For a manual local sink, point the variables at any SMTP-capture
tool listening on a test port, then use **SMTP test** on `/blog.html`.

## Engines

The server starts with the `kv` engine. Admins can create additional engines from
`/mounts.html`, where each engine shows its count of currently visible secrets
(excluding deleted or destroyed current versions). Engine names may contain
multiple slash-separated segments, but
ancestor/descendant overlaps such as `apps` and `apps/cma` are rejected. Each
engine is a separate secret namespace. The reserved `blog` engine is owned by
the Blog extension and is hidden from the generic secret and engine
management UI. Secrets from an older server database are placed under `kv`.

Deleting an engine is a soft delete: its secrets remain stored, but the engine is
unavailable and all Operator grants to it are removed. Restoring the engine
makes its secrets available again only after an Admin explicitly reassigns
access.
Creating an Operator generates a random 12-20 character temporary password
shown only once in the admin dialog. Copy or record it before closing the
dialog, then provide it to the Operator through a secure channel. The Operator
must change this password after their first web login; access to other
application features is blocked until the change is complete. LDAP-compatible
login is unavailable until the temporary password has been changed through
the web interface.
Admins can reset an existing Operator's password from `/operators.html`.
Resetting revokes active sessions, shows a new 12-20 character temporary
password once, and requires the Operator to change it at their next web login.

Two-factor authentication with TOTP is optional and disabled by default for
each account. Users can change their password, enroll TOTP, and disable it from
`/account.html`; setup displays a local QR code or the secret for manual entry.
Each account can also select an IANA display timezone from `/account.html`;
audit, token, certificate, and blocked-login timestamps then render in that
timezone while API values and stored timestamps remain UTC.
The selector lists canonical IANA timezone IDs sorted by their current UTC
offset. Search accepts timezone names, country names, and IANA link aliases;
aliases resolve to the canonical ID and are never offered as separate choices.
Recovery codes are shown once when TOTP is enabled. Users can generate and
display a replacement set from their account page by confirming their password
and second factor; this invalidates all previous recovery codes. Once enabled,
web and LDAP-compatible logins require an authenticator code or an unused
recovery code. TOTP secrets and recovery-code hashes are stored in the encrypted account
database: the main database for Admin accounts, and the optional operator
database for Operator accounts.

Admins can enable **Enforce MFA for all users** in `/security.html`; it is
disabled by default when no setting has been saved. Existing explicit settings
are preserved across upgrades. Users without enrolled TOTP are restricted to their
account page and MFA enrollment until setup is complete. LDAP-compatible login
cannot issue a client token for an unenrolled account. Once enrolled, users
must complete TOTP or recovery-code verification at every web and
LDAP-compatible login. MFA cannot be disabled while enforcement is active.

Web session cookies last 30 minutes for accounts without TOTP and 8 hours
after a successful TOTP or recovery-code login. The session duration is chosen
at login, so an account that just enabled TOTP receives the longer duration on
its next sign-in. Session records are stored in the encrypted account database
with only a hash of each cookie token, so valid sessions survive server
restarts. Admin sessions are in the main database; Operator sessions are in
the optional operator database. Logging out removes the persistent session;
inactive or expired sessions are rejected and cleaned up.

When an existing application database contains Operator accounts, starting
with `--operator-db` migrates those accounts and their valid sessions to the
separate encrypted database. Without that option, legacy Operator accounts are
left in the old encrypted database but are not available for login or
management. Configure the operator database to migrate and re-enable them.

## Configuration from .env

By default, the server loads `.env` from the current working directory. Existing process environment variables take precedence over values in the file:

```dotenv
ADMIN_PANEL_APP_NAME=Company Admin
SERVER_DB_PASSWORD=use-a-long-random-password
SERVER_HTTPS_ADDR=127.0.0.1:9200
SERVER_HTTP_ADDR=
SERVER_DB=/var/lib/vault/vault.db
SERVER_SECRETS_DB=/var/lib/vault/vault-secrets.db
SERVER_AUDIT_DB=/var/lib/vault/audit/audit.db
# Optional: enables Operator accounts in a separate encrypted database.
# This path can also be named team.db if it will hold future team data.
# SERVER_OPERATOR_DB=/var/lib/vault/operator.db
SERVER_DATA_DIR=/var/lib/vault
SERVER_BACKUP_DIR=/backup
SERVER_TLS_CERT=/etc/vault/tls/server.crt
SERVER_TLS_KEY=/etc/vault/tls/server.key
SERVER_TRUSTED_PROXIES=10.0.0.0/8
```

`ADMIN_PANEL_APP_NAME` changes the page titles, brand headings, maintenance
message, and authenticator issuer. `--app-name` overrides the environment.
`SERVER_APP_NAME` remains supported as a compatibility alias. The name
must contain 1-80 visible characters and no control characters.
An Admin can change the display name at any time from **Security → Application**.
The saved database setting takes precedence on later starts while command-line
and environment values remain the fallback for installations that have not yet
saved a name. Renaming applies immediately to the administration pages, Blog,
backup and Operator pages, RSS metadata, and newly-created TOTP provisioning
labels; it does not rename binaries, database files, log files, or backup
archive names.

Start it with:

```bash
./bin/admin-panel
```

Use another file with `--env-file` or `SERVER_ENV_FILE`:

```bash
./bin/admin-panel --env-file /etc/vault/server.env
```

Restrict `.env` permissions to `0600` because it contains the database password.
The application and secrets databases each have a separate protected key file:
`vault.db.key` and `vault-secrets.db.key`. When the optional operator database
is configured, it also has a separate `operator.db.key`. Each key is wrapped
using the configured database password. Operator database files and key files
should be stored inside the data directory to include them in scheduled
backups.

Security events are stored in encrypted annual SQLite databases under
`<data-dir>/audit/` by default. Each year's database has its own random key,
wrapped with the configured database password and stored beside it with mode
`0600`. The `--audit-db` or `SERVER_AUDIT_DB` value overrides the base
path; for `audit.db`, yearly files are named `audit-YYYY.db`. The current UTC
year's database accepts writes. Previous years are checkpointed and made
read-only, and the audit page searches one selected year at a time. On first
startup after upgrading, legacy audit files are moved into the audit directory,
plaintext records are migrated to encrypted yearly files, and the plaintext
copies are removed only after successful migration. Audit databases store
event metadata only, never secret values or raw tokens.

HTTP access logs and server error logs are written to standard output by default.
Admins can enable **Also write access and error logs to files** on the Security
page; file logging is disabled by default and duplicates the stdout logs. Files
are written to `logs/admin-panel-YYYY-MM-DD.log` under the server's working
directory, rotated daily, restricted to mode `0600`, and cleaned up after seven
days. The `logs` directory is created with mode `0700` when needed. Access logs
record the request path but omit query strings. Administrators can disable
HTTP access lines on the Security page; the option is off by default, so access
logging remains enabled unless changed. Server error logs and security audit
events are unaffected. `request_duration` is the
request's elapsed handling time. Detailed database metrics are disabled by
default to keep access logs concise and avoid collecting per-request DB
metrics. Enable them with `--log-api-db-metrics` or
`SERVER_LOG_API_DB_METRICS=true`.
File log copies are queued and batched in the background (up to 64 KiB or
10 ms per batch); stdout logging remains immediate. The bounded queue applies
backpressure rather than dropping log entries, and disabling file logging or
shutting down waits for queued entries to be written.
When enabled, `db_duration` is the sum of instrumented database operation
durations for the request, including connection waits, statement execution,
row processing, and audit-store lock waits. `db_query_count` counts SQL
statements for the request. Metrics are request-scoped and cover `/api/`
handlers and middleware, including token authentication, scope checks, and
audit writes. Since `db_duration` sums operation durations, concurrent
database operations can make it exceed `request_duration`.
`db_operation_durations` reports cumulative time by operation label; KV read
labels include `host_domain_settings`,
`mtls_settings`, `mount_resolution`, `api_token_validation`,
`token_scope_lookup`, `token_owner_lookup`, `mount_access_check`,
`metadata_listing`, `audit_queue_wait`, and `audit_batch_write` (including
transaction setup, SQL pool wait, inserts, and commit). Audit database
rotation is reported as `audit_store_rotation`. Instrumented operations
without a specific label are grouped under `other`.

Audit writes use synchronous group commit: requests are acknowledged only
after their audit transaction commits. The writer batches up to 64 events or
waits up to 2 ms to collect a batch. Its bounded queue applies backpressure
rather than dropping audit events.

Web and LDAP-compatible username/password endpoints apply a cryptographically
random 3-5 second delay before credential verification for attempts admitted
by their shared limit of five per ten minutes, applied to both the client IP
and account. By default,
forwarding headers are ignored. If the server is behind a reverse proxy,
configure `--trusted-proxies` or `SERVER_TRUSTED_PROXIES` with the exact
proxy IPs or CIDRs; only those peers may supply `X-Forwarded-For` or
`X-Forwarded-Proto`. The proxy should preserve the external `Host`.

The Security page also offers **Auto block login bruteforce IP**, disabled by
default. When enabled, five failed logins from the same client IP within ten
minutes create a permanent block shared by web and LDAP-compatible login.
Successful logins clear that IP's pending failure sequence. The **View blocked
IPs** dialog lists permanent blocks; disabling the option stops enforcing them
but does not remove stored blocks. Admins can unblock addresses from the dialog;
automatic blocks, blocked login attempts, and manual unblocks are written to the
audit log. Configure trusted proxies carefully so the server can identify the
actual client IP.

After setup, requests are served only when the `Host` and, when present, `Origin` use the configured main or alias domain. Health probes and the setup flow are exempt so probes and initial setup continue to work. These checks are not authentication: non-browser clients can forge these headers, so protected operations still require their normal credentials.

On `SIGINT` or `SIGTERM`, the server stops accepting new connections, drains active requests for up to 15 seconds, closes all listeners, and then closes the encrypted database connection.

## Back up server state

Administrators can enable scheduled backups from the Security page. The
five-field cron expression uses UTC and defaults to `0 2 * * *` (daily at
02:00). The Security page describes the entered schedule as it changes; the
server validates it when settings are saved. Each run serves a maintenance page,
waits for active requests to drain,
closes the application, secrets, optional operator, and audit database handles, archives the
configured data directory, then reopens the databases. Archives are gzip tar
files with SHA-256 manifests, mode `0600`, and are stored in the configured
backup directory. Files older than 30 days are removed after a successful
backup. Data and backup directories can be set with `--data-dir` /
`SERVER_DATA_DIR` and `--backup-dir` / `SERVER_BACKUP_DIR`. If the
backup directory is omitted, it defaults to a sibling of the data directory
(for example, `/backup` when the data directory is `/data`).
Files stored outside the data directory must be backed up separately.

The restore refuses to overwrite a non-empty destination unless `--replace` is specified. It verifies SHA-256 checksums before installing files with restricted permissions.

## Application API tokens

The admin core does not expose a global token page or data API. Each application
extension owns its token page, routes, and data namespace. The Blog extension
provides `/blog/tokens.html` and stores token ownership in the `application`
column of `api_tokens`. Blog tokens are fixed to the encrypted `blog` secret
mount and cannot be broadened to other applications or engines. New
applications should create their own mount, token page, and token routes rather
than reuse Blog credentials. Blog token management is administrator-only.
Tokens:

- Must have a unique name
- Default to a 30-day lifetime; choose between 1 and 365 days when creating one
- Never outlive the one-year maximum
- Are shown only in the creation response
- Are stored as SHA-256 hashes in the encrypted database

Client certificates are issued only while mutual TLS enforcement is enabled.
When enabled, token creation also returns a token-bound certificate and private
key with the same expiry as the token. When disabled, creation returns the API
token only. Each private key is downloadable only in its issuance response.
The server stores certificate authorization metadata, not the private key. Use
**Issue certificate** or **Replace certificate** on an active token while
enforcement is enabled; replacement immediately revokes the previous
certificate and does not extend the token's expiry. Protect downloaded files as
secrets.

Blog token management endpoints use an administrator web session:

```bash
POST   /v1/blog/tokens
GET    /v1/blog/tokens
POST   /v1/blog/tokens/{id}/certificate
DELETE /v1/blog/tokens/{id}
GET    /v1/settings
PUT    /v1/settings
GET    /v1/settings/blocked-login-ips
DELETE /v1/settings/blocked-login-ips/{ip}
GET    /v1/backup/settings            (backup extension required)
PUT    /v1/backup/settings            (backup extension required)
GET    /v1/backup                     (backup extension required)
POST   /v1/backup                     (backup extension required)
POST   /v1/backup/restore             (backup extension required)
POST   /v1/backup/s3/test             (backup extension required)
GET    /v1/operators                 (operator database required)
GET    /v1/operators/details         (operator database required)
POST   /v1/operators                 (operator database required)
PUT    /v1/operators/mounts          (operator database required)
DELETE /v1/operators                 (operator database required)
POST   /v1/operators/password        (operator database required)
PATCH  /v1/operators/lock            (operator database required)
DELETE /v1/operators/totp            (operator database required)
GET    /v1/account/totp
POST   /v1/account/totp/setup
POST   /v1/account/totp/enable
POST   /v1/account/totp/recovery-codes
DELETE /v1/account/totp
POST   /v1/account/password
```

Server backup archives include a `admin-panel/metadata.json` entry with their
creation time and operator, secret, and API token counts. The admin-only
`GET /v1/backup` endpoint lists these summaries; archives
created before metadata was added are listed with counts shown as unavailable.
When the Backup extension is enabled, `/backup.html` can configure optional
S3 copies. S3 settings include endpoint, region, bucket, key prefix, access
key ID, secret access key, optional session token, and path-style addressing.
S3 copy is disabled by default. After a local archive is created successfully,
the server uploads it to the configured bucket and object key prefix.
`POST /v1/backup/s3/test` verifies the saved or submitted S3 configuration.

Create a token:

```bash
curl --cookie cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{"name":"backup-agent","expires_in_days":365,"readonly":false}' \
  https://vault.example:9200/v1/blog/tokens
```

`expires_in_days` is optional (defaults to 30) and must be from 1 to 365. The
`readonly` field is optional and defaults to `false`; existing tokens remain
read/write after migration. The
response includes client credentials only when mTLS enforcement is enabled;
the certificate expires at the same time as its token.
Token names are trimmed and must be unique; creating a duplicate name returns
HTTP 409.

Use managed API tokens through `X-Vault-Token` or the `Authorization: Bearer` header. Username/password login tokens and browser cookies do not authorize `/api/...` endpoints.

## Mutual TLS

The admin UI at `/security.html` provides a persistent switch:

- **Enforce mutual TLS for Vault API clients** requires a valid managed
  certificate on `/api/...` requests. The certificate must be associated with
  the presented managed API token. Admin pages and `/health` remain accessible
  without a client certificate. Enforced API requests must use HTTPS; a
  TLS-terminating proxy must use TLS passthrough or HTTPS to the server. Older
  `admin-panel` binaries are rejected until upgraded.

The token's client certificate expires at the same time as the token, with a
maximum lifetime of one year. Replacing a certificate does not extend token
life; create a replacement token and certificate before expiry. Newer clients
send a required protocol marker when enforcement is enabled.
This rejects older CLI versions, but a custom client can imitate that marker;
it is a compatibility gate, not proof of executable integrity.

Enabling enforcement immediately rejects API calls that lack a valid
certificate and matching token. Once enabled, create a managed API token from
`/blog/tokens.html` and download its certificate and private key from the creation
dialog, or use **Issue certificate** for an existing token. The private key is
delivered over HTTPS and is not available for later download. Then run:

```bash
curl --fail \
  -H "X-Vault-Token: $API_TOKEN" \
  --cacert /path/to/admin-panel-ca.pem \
  --cert ./admin-client-cert.pem \
  --key ./admin-client-key.pem \
  https://vault.example:9200/api/blog/v1/posts
```

After downloading the key files, restrict their permissions:

```bash
chmod 600 ./admin-client-cert.pem ./admin-client-key.pem
```

`--cacert` verifies the admin server certificate. The downloaded client
certificate authenticates the Blog application to the Blog API; do not use
`--insecure`.
The managed client CA and its encrypted signing key are stored in the encrypted
Vault database and are preserved by the normal server database backup.

The separate `SERVER_MTLS_CA_CERT` startup option retains its existing
behavior: it requires certificates for every HTTPS connection, including web
pages and health checks.

For static listener-wide mTLS, configure a PEM-encoded CA bundle containing
the certificates that may authenticate Vault clients:

```bash
./bin/admin-panel \
  --mtls-ca-cert /etc/vault/tls/client-ca.crt \
  --db /var/lib/vault/vault.db \
  --tls-cert /etc/vault/tls/server.crt \
  --tls-key /etc/vault/tls/server.key
```

The environment variable is `SERVER_MTLS_CA_CERT`. When configured, the HTTPS listener requires every client to present a certificate signed by this CA. TLS 1.2 or newer is enforced.

## Database key password

The server requires a password to decrypt the database key file:

```bash
./bin/admin-panel \
  --db-password "$DB_PASSWORD" \
  --db /secure/location/vault.db \
  --tls-cert /secure/location/server.crt \
  --tls-key /secure/location/server.key
```

The equivalent environment variable is `SERVER_DB_PASSWORD`. The environment variable is preferred for automation and avoids exposing the password in process listings:

```bash
export SERVER_DB_PASSWORD='use-a-long-random-password'
./bin/admin-panel --db /secure/location/vault.db --tls-cert server.crt --tls-key server.key
```

New database keys are 128 random bytes and are stored in `<db>.key` using Argon2id plus AES-GCM. The key file is also restricted to mode `0600`. A wrong password is fatal at startup and the server exits. Legacy raw key files, including 32-byte keys, are not supported or migrated; back up the database, key file, and database password using separate secure channels.

## HTTP and HTTPS startup options

The server starts only HTTPS by default. TLS certificate and key flags are optional, but must be provided together when used. If omitted, the server creates a self-signed bootstrap certificate in `<data-dir>/cert/server.crt` and `<data-dir>/cert/server.key`; the directory and files are restricted to modes `0700` and `0600`. On upgrade, the default pair is moved from beside the database. The optional domain-configuration phase of first-run setup collects the main and alias domains and replaces this certificate with one covering those names. An existing supplied certificate pair is never overwritten.

The setup page offers self-signed certificates or ACME/Let's Encrypt. ACME is available when the HTTP listener is enabled and requires public DNS for each name plus public HTTP access on port 80. ACME issues a certificate for the main domain during setup and for each alias on its first HTTPS connection; certificates and private-key cache files are stored under `<data-dir>/cert/acme-cache` with directory mode `0700` and file mode `0600`. Existing cache files are migrated from beside the database on upgrade. The server persists the domain list and selected certificate mode in the encrypted database.

HTTP is opt-in: set `--http-addr` or `SERVER_HTTP_ADDR` explicitly; starting HTTP prints an insecure-awareness warning:

```bash
./bin/admin-panel \
  --https-addr 127.0.0.1:9200 \
  --http-addr 127.0.0.1:9201 \
  --db /secure/location/vault.db \
  --tls-cert /secure/location/localhost.pem \
  --tls-key /secure/location/localhost-key.pem
```

Environment variables are also supported:

```bash
export SERVER_HTTPS_ADDR=127.0.0.1:9200
export SERVER_HTTP_ADDR=127.0.0.1:9201
export SERVER_DB=/secure/location/vault.db
export SERVER_TLS_CERT=/secure/location/server.crt
export SERVER_TLS_KEY=/secure/location/server.key
export SERVER_ALLOW_PLAINTEXT_DB=false
./bin/admin-panel
```

Existing plaintext SQLite databases are refused by default. To open one anyway, explicitly acknowledge the insecure mode:

```bash
./bin/admin-panel --allow-plaintext-db --db /secure/location/vault.db ...
```

The plaintext opt-in can also be set with `SERVER_ALLOW_PLAINTEXT_DB=true`. It does not encrypt or migrate the database.

## Production deployment

For production, choose ACME during first-run setup or provide a certificate pair issued by a trusted certificate authority. Configure the ingress to connect to the HTTP listener, and have in-namespace pods connect to the HTTPS listener using a certificate trusted by those pods.

```bash
./bin/admin-panel \
  --https-addr 0.0.0.0:9200 \
  --http-addr 0.0.0.0:9201 \
  --db /var/lib/vault/vault.db \
  --tls-cert /etc/vault/tls/server.crt \
  --tls-key /etc/vault/tls/server.key
```

For Kubernetes, expose port `9201` to the ingress for management and backup traffic, and port `9200` for pod-to-pod HTTPS traffic. Both listeners serve the same endpoints and share the same application state. Keep the HTTP listener on a private network and do not expose it directly to untrusted clients.

Recommended deployment controls:

- Run behind a firewall or private network
- Restrict database and key files to mode `0600`
- Use an encrypted persistent volume
- Back up `vault.db` and `vault.db.key`
- Keep `vault.db.key` available and protected; it is required to open newly created encrypted databases
- Use a TLS reverse proxy or load balancer if needed
- Rotate API tokens and certificates periodically

## API authentication

Each application defines its own API roots and credentials. Projects exposes
full CRUD at `/api/projects/v1/projects`; see the
[Projects contract](../../internal/projects/README.md#http-contract). Admins
issue its tokens from `/projects.html`. They default to read-only, are scoped
to Projects, and cannot authenticate Blog requests. Blog credentials cannot
authenticate Projects requests. Web session cookies and login tokens are not
valid API credentials.

The optional Blog application exposes published posts:

```bash
# List published posts
curl --cacert /path/to/ca.pem \
  -H 'X-Vault-Token: MANAGED_API_TOKEN' \
  'https://localhost:9200/api/blog/v1/posts?q=release&tag=golang&type=posts'

# Read one published post
curl --cacert /path/to/ca.pem \
  -H 'X-Vault-Token: MANAGED_API_TOKEN' \
  https://localhost:9200/api/blog/v1/posts/welcome

# RSS and sitemap
curl --cacert /path/to/ca.pem -H 'X-Vault-Token: MANAGED_API_TOKEN' \
  https://localhost:9200/api/blog/v1/feed.xml
curl --cacert /path/to/ca.pem -H 'X-Vault-Token: MANAGED_API_TOKEN' \
  https://localhost:9200/api/blog/v1/sitemap.xml
```

Blog tokens cannot access generic Records, and credentials for a
future extension must be issued from that extension's own token page. Web routes
such as `/`, `/v1/setup`, `/v1/auth/login`, and `/v1/secrets/...` use an
HttpOnly session cookie.

Admins manage application namespaces through `/applications.html` or the `/v1/mounts` management
endpoints. `GET /v1/mounts` returns engines available to the current web user;
the managed list and create, soft-delete, and restore operations are
administrator-only.

Open `/records.html` to browse versioned records grouped by their first two path segments within the selected application namespace. Each group is paginated independently, and selecting a record opens it in the editor at `/record.html`. The editor shows the current version and a version selector; older versions are read-only, while selecting the current version enables editing. The editor breadcrumb links back to each ancestor path; nested paths open a filtered record list.
Secret path segments and mount-name segments are 1–127 characters and may contain only ASCII letters, digits, and hyphens. Underscores and dots are rejected. Secret paths are unique within each mount.

Blog edits create monotonically increasing encrypted secret versions. Prior
versions remain in the application database, and compare-and-set prevents a
stale administrator edit from overwriting a newer post. The public Blog API
returns only the current published version.

## Audit log

Authenticated administrators can open `/audits.html` to search and filter successful and failed login events, secret list/read/create/update/delete activity from both the web panel and managed-token `/api/...` endpoints, and managed API token creation/revocation. Operators can use the same page only when **Allow Operator to audit** is enabled, and results are limited to their assigned engines. Token audit events contain token record IDs, never raw token values. API token identities are recorded as truncated SHA-256 fingerprints. Filters cover text, actor, source, action, outcome, and date range. The backing `/v1/audit` endpoint uses the web session cookie and is limited to 500 events per response.

Project CRUD events are recorded as `project_list`, `project_read`,
`project_create`, `project_update`, and `project_delete`, including failures.
They contain record IDs and outcomes, never record names, descriptions, or
request bodies. The existing engine-scoped Operator audit view is unchanged;
Admins can inspect all project audit metadata.

## Test

From the repository root:

```bash
python3 ./tests/test_admin_panel.py
```

The integration test creates a temporary HTTPS certificate, starts isolated HTTP and HTTPS listeners, and cleans up its data automatically.

To populate a running server with dummy secrets, create a managed API token in the web panel and run:

```bash
python3 ./generate_dummy_secrets.py \
  --count 1000 \
  --prefix apps/production \
  --prefix databases/postgres \
  --prefix teams/platform

scripts\build.cmd
URL=https://vault.example:9200/api \
TOKEN="$API_TOKEN" \
python3 ./restore_dummy_secrets.py
```

The generator writes JSON files into `test_data/`; their paths become Vault
secret paths. The restore helper uses `bin/admin-panel` to restore them. Use
`--insecure-tls` only for trusted development certificates, or specify
`--ca-cert` for the server CA.
