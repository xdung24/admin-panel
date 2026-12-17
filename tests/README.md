# Tests

## Servertests

Run the complete Serverintegration suite from the repository root:

```bash
python3 tests/test_admin_panel.py
```

The runner builds the server, starts isolated HTTP and HTTPS listeners with
temporary certificates and databases, executes the server test modules, and
cleans up afterward.

The suite covers health checks, authentication, secrets, API behavior, and
storage, including a database backup/restore round trip:

- `test_admin_panel_health.py`
- `test_admin_panel_projects.py`
- `test_admin_panel_auth.py`
- `test_admin_panel_secrets.py`
- `test_admin_panel_api.py`
- `test_admin_panel_storage.py`

The Records suite exercises versioned records through `/v1/secrets` with a
web session. Managed-token API tests use the Blog and Projects routes; the
legacy global KV and LDAP login endpoints are not exposed.

Run the CRUD extension tests independently:

```bash
python3 tests/test_admin_panel_projects.py
```

They exercise the Go binary over HTTP/HTTPS, covering Projects CRUD,
owner-scoped RBAC, Projects-only Operator accounts, validation, stale versions,
application-scoped/read-only/revoked API tokens, managed mTLS, persistence
across restart and backup database reopen, and metadata-only audit records.
