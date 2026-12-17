CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL CHECK (length(CAST(trim(name) AS BLOB)) BETWEEN 1 AND 120),
    description TEXT NOT NULL DEFAULT '' CHECK (length(CAST(description AS BLOB)) <= 4000),
    status TEXT NOT NULL CHECK (status IN ('planned', 'active', 'completed')),
    owner TEXT NOT NULL CHECK (length(owner) BETWEEN 1 AND 128),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_projects_owner_updated ON projects(owner, updated_at DESC, id DESC);
