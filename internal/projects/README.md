# Creating a CRUD extension

Projects is a runnable starter extension, not pseudocode. Open `/projects.html`
after setup. It is included by default; Operators is optional.

## Files and boundaries

| File | Purpose |
| --- | --- |
| `schema.sql` | Idempotent table and index initialization, database constraints. |
| `store.go` | Typed records, validation, parameterized SQL, owner filtering, version checks. |
| `handler.go` | HTTP CRUD, bounded JSON decoding, audit metadata, embedded page rendering. |
| `index.html` | One responsive HTML page with embedded CSS and vanilla JavaScript. No build step or external dependencies. |
| `../../cmd/admin-panel/projects.go` | Application adapter: current encrypted database, session/API authentication, audit, and navigation context. |
| `../../cmd/admin-panel/routes.go` | Method-specific web and API registration. |
| `../../tests/test_admin_panel_projects.py` | End-to-end tests against the actual Go executable. |

This package never imports `cmd/admin-panel`. Dependencies are injected through
`Dependencies`. The database callback resolves the current handle on each request
so maintenance, backup, and restore do not leave the extension using a closed
connection.

## Persistence

The `projects` table is inside the existing SQLCipher-encrypted application
database, not a new plaintext database or a generic secret JSON record. Its
contents receive the same at-rest protection as other application data and are
included in whole-server backups. The existing versioned-record store is
unchanged and is another option for extensions that need full content history,
as demonstrated by Blog.

`Initialize` creates the table and owner-listing index. The command invokes it
during application database initialization and after maintenance reopens a
database, including restoring a backup made before Projects existed. New
schema changes should use explicit, transactional migrations; `CREATE TABLE IF
NOT EXISTS` alone does not upgrade existing columns.

Records have:

- Server-generated integer `id`, immutable `owner`, and UTC Unix-second timestamps.
- `name`: trimmed, 1-120 UTF-8 bytes, without control characters.
- `description`: at most 4000 UTF-8 bytes.
- `status`: exactly `planned`, `active`, or `completed`.
- `version`: starts at 1 and increases on every update.

## RBAC and ownership

| Credential | Read/list | Create | Update/delete |
| --- | --- | --- | --- |
| Admin web session | All records | Owned by that Admin | All records |
| Operator web session | Own records only | Owned by that Operator | Own records only |
| Read-only Projects API token | All records | Denied | Denied |
| Read/write Projects API token | All records | Owned by issuing Admin | All records |
| Blog token, login token, anonymous request | Denied | Denied | Denied |

API tokens can only be issued by Admins. Their issuer must still be an unlocked
Admin account. They are application-scoped, expire, can be revoked, and default
to **read-only** for Projects. A token never inherits permission from a supplied
cookie. Optional managed mTLS checks remain enforced.

Enable Operators during setup to use owner-scoped accounts. An Operator can
have no generic application grants (`mounts: []`) and still manage their own
Projects. Granting access to a generic application does not grant access to
other users' projects. Existing password-change and enforced-MFA guards apply.

Ownership is always derived from authentication, never from request JSON.
Unknown roles fail closed. Owner filtering happens in every SQL read and
mutation, not just in the UI or list handler. Other users' IDs return 404 rather
than disclosing whether a record exists. Project ownership is keyed by account
username; do not recycle account names for different people while retaining
their projects.

## HTTP contract

Web collection: `/v1/projects` (same-origin HttpOnly session cookie).

API collection: `/api/projects/v1/projects` (managed Projects token using
`Authorization: Bearer ...` or the retained `X-Vault-Token` compatibility header).
Cookies and username/password login tokens are never API credentials.

| Method | URL suffix | Request | Response |
| --- | --- | --- | --- |
| GET | `?limit=20&offset=0` | None | 200: `{"items": [], "limit": 20, "offset": 0}` |
| GET | `/{id}` | None | 200: record |
| POST | collection | Name, description, status | 201: new record |
| PUT | `/{id}` | Name, description, status, current version | 200: updated record |
| DELETE | `/{id}?version=2` | None | 204: no body |

List limits are 1-100; offsets are 0-1000000. Request JSON is limited to 16 KiB,
must be one object, and rejects unknown fields, including `owner` and `id`.
Update/delete require a positive current version. Stale writes return 409;
missing/inaccessible records return 404. Invalid inputs return 400 with a
useful field-level message; storage errors return generic errors without data.
Deletion is permanent. Projects has concurrency versions, not content history.

Example create/update bodies:

```json
{"name":"Website refresh","description":"Example business record","status":"planned"}
```

```json
{"name":"Website refresh","description":"Example business record","status":"active","version":1}
```

Admins create/list credentials at `/v1/projects/tokens`, revoke them at
`DELETE /v1/projects/tokens/{id}`, and issue replacement managed certificates at
`POST /v1/projects/tokens/{id}/certificate`. These are web-session routes, not API
routes. Token/key values are shown only on issuance, never stored in browser
storage or returned by the token list. The Projects page supplies the UI.

When managed mTLS is enforced, send the matching certificate and private key
and the retained protocol header `X-Vault-Backup-Protocol: client-cert-v1`.
Use HTTPS and verify the server's certificate; do not put raw credentials into
URLs, source control, or shared command histories.

The UI renders record values with `textContent` and form `.value`, never
`innerHTML`. Web CRUD mutations reject cross-origin requests even before
domains are configured. Successful and failed operations audit action,
outcome, actor/fingerprint, and record ID only, never names, descriptions,
request JSON, or raw credentials.

## Adapting this example

1. Copy this package to `internal/<feature>`; rename package, types, schema table,
   indexes, and embedded template references together.
2. Replace fields and validation in `Input`, `Project`, schema constraints, SQL,
   and the page. Keep owner predicates and optimistic version checks in all
   operations unless intentionally replacing them with another explicit policy.
3. Add a command-level adapter like `cmd/admin-panel/projects.go`. Inject the
   current database, verified principal, and metadata-only audit callbacks.
   Never let an internal package depend on command-private types.
4. Initialize the schema at startup and after database reopen. For a separate
   database, explicitly integrate encryption, permissions, health, backup,
   restore, and shutdown; a new database is not automatically covered.
5. Register method-specific web and API routes. Add the application to
   `applications` and explicitly extend token application resolution,
   issuer/role checks, and token management routes in the command. Do not
   allow a token for one extension to authenticate another.
6. Link the page in navigation and choose whether it is always included (like
   Projects) or explicitly enabled (like Blog). Do not build a plugin runtime
   or introduce a frontend build system just to add a feature.
7. Adapt the Python integration test. Cover owner isolation for every action,
   invalid input, stale writes, wrong/revoked credentials, read-only tokens,
   mTLS, persistence, and absence of content in audit metadata.

Run from the repository root:

```bash
python3 tests/test_admin_panel_projects.py
go test ./...
```
