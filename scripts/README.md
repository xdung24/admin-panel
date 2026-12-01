# Scripts

These scripts target Windows Command Prompt and PowerShell. Run them from the
repository root using `scripts\build.cmd`.

| Tool | Purpose | Example |
| --- | --- | --- |
| `build.cmd` | Builds `mkcert.exe` and `admin-panel.exe` into `bin\` with SQLite FTS5, JSON1, and secure-delete support. | `scripts\build.cmd` |
| `install.cmd` | Installs `mkcert` and `admin-panel` into the Go binary directory. | `scripts\install.cmd` |
| `start.cmd` | Starts a local HTTPS server using certificates and database files under `scripts\data\`. | `scripts\start.cmd` |
