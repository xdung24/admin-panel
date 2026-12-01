# Tests

## Vault server tests

Run the complete Vault server integration suite from the repository root:

```bash
python3 ./test_admin_panel.py
```

The runner builds the server, starts isolated HTTP and HTTPS listeners with
temporary certificates and databases, executes the server test modules, and
cleans up afterward.

The suite covers health checks, authentication, secrets, API behavior, and
storage, including a database backup/restore round trip:

- `test_admin_panel_health.py`
- `test_admin_panel_auth.py`
- `test_admin_panel_secrets.py`
- `test_admin_panel_api.py`
- `test_admin_panel_storage.py`
