# Admin panel template

A full-stack Go CRUD starter with embedded HTML/CSS/vanilla JavaScript,
encrypted application storage, session authentication, optional MFA, RBAC,
audit metadata, and backups. No Node tooling or frontend build is required.

The included **Projects** extension demonstrates a database schema, validated
CRUD, owner-scoped Operator access, Admin access, and application-scoped API
tokens. Projects is the default workspace after login.

- [Run and configure the application](cmd/admin-panel/README.md)
- [Build your own CRUD extension](internal/projects/README.md)

The generic encrypted store remains available as **Applications** and
**Records**. Existing database names, stored data, and legacy URLs are retained;
the presentation no longer assumes you are building a Vault server.

## Requirements

- Go 1.26 or later
- A C compiler to build the SQLCipher-backed server

Build both applications on Windows:

```powershell
scripts\build.cmd
```

On Linux:

```bash
bash scripts/build.sh
```

See the [scripts guide](scripts/README.md) for installation and startup commands.

See each application's guide for configuration, deployment, and tests:

- [`admin-panel` guide](cmd/admin-panel/README.md)

## Testing

- Python 3.10 or later

Automation tests:

 - For tests using actual server (non-prod) [`test_data`](test_data/README.md)
 - For tests using a test server [`tests`](tests/README.md)
 