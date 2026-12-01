# Admin panel template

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
 