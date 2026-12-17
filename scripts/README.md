# Scripts

Windows scripts target Command Prompt and PowerShell. Linux scripts require
Bash, Go, and a C compiler. Run the following examples from the repository root;
the scripts also work when invoked from another directory.

| Tool | Purpose | Example |
| --- | --- | --- |
| `build.cmd` | Builds `mkcert.exe` and `admin-panel.exe` into `bin\` with SQLite FTS5, JSON1, and secure-delete support. | `scripts\build.cmd` |
| `install.cmd` | Installs `mkcert` and `admin-panel` into the Go binary directory. | `scripts\install.cmd` |
| `start.cmd` | Starts a local HTTPS server using certificates and database files under `scripts\data\`. | `scripts\start.cmd` |
| `build.sh` | Builds `mkcert` and `admin-panel` into `bin/` with SQLite FTS5, JSON1, and secure-delete support. | `bash scripts/build.sh` |
| `install.sh` | Installs `mkcert` and `admin-panel` into the Go binary directory. | `bash scripts/install.sh` |
| `start.sh` | Starts the local server using certificates and database files under `scripts/data/`. | `bash scripts/start.sh` |

Both startup scripts enable only HTTPS at `https://localhost:9200`, with backups
under `scripts/backup/`. HTTP is off by default; explicitly set
`SERVER_HTTP_ADDR=127.0.0.1:9201` to enable it for local development.
They use `SERVER_DB_PASSWORD` when set, otherwise the development-only
password `local-development-password`. Do not use this default in production.
Linux startup restricts the certificate directory to `0700` and the certificate
and private key to `0600`; permission failures stop startup.
