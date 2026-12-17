package main

import (
	"database/sql"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadServerConfigAppliesEnvFileEnvironmentAndFlagPrecedence(t *testing.T) {
	unsetServerConfigEnvironment(t)
	dir := t.TempDir()
	envPath := filepath.Join(dir, "server.env")
	envFile := strings.Join([]string{
		"SERVER_DB_PASSWORD=from-file",
		"SERVER_HTTPS_ADDR=127.0.0.1:8100",
		"SERVER_HTTP_ADDR=127.0.0.1:8101",
		"SERVER_DB=" + filepath.Join(dir, "file.db"),
		"SERVER_DATA_DIR=" + filepath.Join(dir, "file-data"),
		"SERVER_BACKUP_DIR=" + filepath.Join(dir, "file-backups"),
		"SERVER_AUDIT_DB=" + filepath.Join(dir, "audit.db"),
		"SERVER_OPERATOR_DB=" + filepath.Join(dir, "operators.db"),
		"SERVER_ALLOW_PLAINTEXT_DB=true",
		"SERVER_LOG_API_DB_METRICS=true",
		"SERVER_TRUSTED_PROXIES=10.10.0.0/16",
		"SERVER_SETUP_KEY=from-file",
	}, "\n")
	if err := os.WriteFile(envPath, []byte(envFile), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SERVER_DB_PASSWORD", "from-process")
	t.Setenv("SERVER_SETUP_KEY", "process-setup-key")

	config, err := loadServerConfig([]string{
		"--env-file", envPath,
		"--https-addr", "127.0.0.1:8200",
		"--db", filepath.Join(dir, "cli.db"),
		"--operator-db", filepath.Join(dir, "cli-operators.db"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if config.Addr != "127.0.0.1:8200" || config.HTTPAddr != "127.0.0.1:8101" {
		t.Fatalf("addresses = %q / %q", config.Addr, config.HTTPAddr)
	}
	if config.DBPath != filepath.Join(dir, "cli.db") ||
		config.DataDir != filepath.Join(dir, "file-data") ||
		config.BackupDir != filepath.Join(dir, "file-backups") ||
		config.SecretsDBPath != filepath.Join(dir, "cli-secrets.db") ||
		config.OperatorDBPath != filepath.Join(dir, "cli-operators.db") ||
		config.AuditDBPath != filepath.Join(dir, "audit.db") {
		t.Fatalf("database paths = app:%q secrets:%q operators:%q audit:%q", config.DBPath, config.SecretsDBPath, config.OperatorDBPath, config.AuditDBPath)
	}
	if config.TLSCertPath != filepath.Join(dir, "file-data", "cert", "server.crt") ||
		config.TLSKeyPath != filepath.Join(dir, "file-data", "cert", "server.key") {
		t.Fatalf("default TLS paths = %q / %q", config.TLSCertPath, config.TLSKeyPath)
	}
	if config.LegacyTLSCertPath != filepath.Join(dir, "server.crt") ||
		config.LegacyTLSKeyPath != filepath.Join(dir, "server.key") {
		t.Fatalf("legacy TLS paths = %q / %q", config.LegacyTLSCertPath, config.LegacyTLSKeyPath)
	}
	if config.DBPassword != "from-process" || config.SetupKey != "process-setup-key" {
		t.Fatalf("process environment precedence failed: password %q, setup key %q", config.DBPassword, config.SetupKey)
	}
	if !config.AllowPlaintextDB || !config.LogAPIDBMetrics || config.EnvFilePath != envPath {
		t.Fatalf("boolean or env-file config was not loaded: %#v", config)
	}
	if len(config.TrustedProxyRanges) != 1 || !config.TrustedProxyRanges[0].Contains(net.ParseIP("10.10.2.3")) {
		t.Fatalf("trusted proxy ranges = %#v", config.TrustedProxyRanges)
	}
}

func TestLoadServerConfigValidatesRequiredAndRelatedOptions(t *testing.T) {
	unsetServerConfigEnvironment(t)
	t.Setenv("SERVER_DB_PASSWORD", "valid-password")
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{
			name: "half TLS pair",
			args: []string{"--env-file=", "--tls-cert", "server.crt"},
			want: "must either both be set",
		},
		{
			name: "same database paths",
			args: []string{"--env-file=", "--db", "same.db", "--audit-db", "same.db"},
			want: "must differ",
		},
		{
			name: "secrets database reuses app path",
			args: []string{"--env-file=", "--db", "same.db", "--secrets-db", "same.db"},
			want: "secrets database path must differ",
		},
		{
			name: "operator database reuses app path",
			args: []string{"--env-file=", "--db", "same.db", "--operator-db", "same.db"},
			want: "operator database path must differ",
		},
		{
			name: "backup directory reuses data path",
			args: []string{"--env-file=", "--data-dir", "same", "--backup-dir", "same"},
			want: "backup directory must differ",
		},
		{
			name: "invalid trusted proxy",
			args: []string{"--env-file=", "--trusted-proxies", "not-an-address"},
			want: "invalid trusted proxy",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := loadServerConfig(test.args)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("loadServerConfig error = %v, want text %q", err, test.want)
			}
		})
	}
}

func TestLoadServerConfigReportsHelpRequest(t *testing.T) {
	unsetServerConfigEnvironment(t)
	_, err := loadServerConfig([]string{"--help"})
	if !errors.Is(err, errHelpRequested) {
		t.Fatalf("help error = %v", err)
	}
}

func TestLoadServerConfigHTTPRequiresExplicitOptIn(t *testing.T) {
	unsetServerConfigEnvironment(t)
	t.Setenv("SERVER_DB_PASSWORD", "valid-password")
	config, err := loadServerConfig([]string{"--env-file="})
	if err != nil {
		t.Fatal(err)
	}
	if config.HTTPAddr != "" {
		t.Fatalf("HTTP unexpectedly enabled by default on %q", config.HTTPAddr)
	}
	t.Setenv("SERVER_HTTP_ADDR", "127.0.0.1:9201")
	config, err = loadServerConfig([]string{"--env-file="})
	if err != nil {
		t.Fatal(err)
	}
	if config.HTTPAddr != "127.0.0.1:9201" {
		t.Fatalf("explicit HTTP listener = %q", config.HTTPAddr)
	}
}

func TestLoadServerConfigAppliesAndValidatesAppName(t *testing.T) {
	unsetServerConfigEnvironment(t)
	t.Setenv("SERVER_DB_PASSWORD", "valid-password")
	t.Setenv("ADMIN_PANEL_APP_NAME", "Studio Control")

	config, err := loadServerConfig([]string{"--env-file="})
	if err != nil {
		t.Fatal(err)
	}
	if config.AppName != "Studio Control" {
		t.Fatalf("application name = %q", config.AppName)
	}

	_, err = loadServerConfig([]string{"--env-file=", "--app-name", "line\nbreak"})
	if err == nil || !strings.Contains(err.Error(), "control characters") {
		t.Fatalf("invalid application name error = %v", err)
	}
}

func TestReadConfiguredAppNamePrefersPersistedValue(t *testing.T) {
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := initializeDatabase(db); err != nil {
		t.Fatal(err)
	}
	name, err := readConfiguredAppName(db, "Configured by flag")
	if err != nil || name != "Configured by flag" {
		t.Fatalf("fallback name = %q, error %v", name, err)
	}
	if _, err := db.Exec(
		"INSERT INTO server_settings(key, value) VALUES (?, ?)",
		appNameSetting,
		"Saved in Security",
	); err != nil {
		t.Fatal(err)
	}
	name, err = readConfiguredAppName(db, "Configured by flag")
	if err != nil || name != "Saved in Security" {
		t.Fatalf("saved name = %q, error %v", name, err)
	}
}

func TestLoadServerConfigDefaultsBackupBesideData(t *testing.T) {
	unsetServerConfigEnvironment(t)
	t.Setenv("SERVER_DB_PASSWORD", "valid-password")
	config, err := loadServerConfig([]string{"--env-file=", "--data-dir", "/data"})
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.VolumeName(config.DataDir) + string(filepath.Separator)
	if config.BackupDir != filepath.Join(root, "backup") {
		t.Fatalf("default backup directory = %q, want /backup", config.BackupDir)
	}
	if config.AuditDBPath != filepath.Join(root, "data", "audit", "audit.db") {
		t.Fatalf("default audit database path = %q, want /data/audit/audit.db", config.AuditDBPath)
	}
	if config.LegacyAuditDBPath != filepath.Join(filepath.Dir(config.DBPath), "audit.db") {
		t.Fatalf("legacy audit database path = %q, want beside the main database", config.LegacyAuditDBPath)
	}
	if config.TLSCertPath != filepath.Join(root, "data", "cert", "server.crt") ||
		config.TLSKeyPath != filepath.Join(root, "data", "cert", "server.key") {
		t.Fatalf("default TLS paths = %q / %q, want under /data/cert", config.TLSCertPath, config.TLSKeyPath)
	}
	if config.LegacyTLSCertPath != filepath.Join(filepath.Dir(config.DBPath), "server.crt") ||
		config.LegacyTLSKeyPath != filepath.Join(filepath.Dir(config.DBPath), "server.key") {
		t.Fatalf("legacy TLS paths = %q / %q, want beside the main database", config.LegacyTLSCertPath, config.LegacyTLSKeyPath)
	}
}

func unsetServerConfigEnvironment(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"SERVER_HTTPS_ADDR",
		"SERVER_HTTP_ADDR",
		"SERVER_DB",
		"SERVER_DATA_DIR",
		"SERVER_BACKUP_DIR",
		"SERVER_SECRETS_DB",
		"SERVER_OPERATOR_DB",
		"SERVER_AUDIT_DB",
		"SERVER_TLS_CERT",
		"SERVER_TLS_KEY",
		"SERVER_DB_PASSWORD",
		"SERVER_ALLOW_PLAINTEXT_DB",
		"SERVER_LOG_API_DB_METRICS",
		"SERVER_ENV_FILE",
		"SERVER_MTLS_CA_CERT",
		"SERVER_TRUSTED_PROXIES",
		"SERVER_SETUP_KEY",
		"SERVER_APP_NAME",
		"ADMIN_PANEL_APP_NAME",
		"SERVER_BLOG_SMTP_HOST",
		"SERVER_BLOG_SMTP_PORT",
		"SERVER_BLOG_SMTP_USER",
		"SERVER_BLOG_SMTP_PASSWORD",
		"SERVER_BLOG_SMTP_FROM",
	} {
		value, exists := os.LookupEnv(key)
		key := key
		t.Cleanup(func() {
			if exists {
				_ = os.Setenv(key, value)
			} else {
				_ = os.Unsetenv(key)
			}
		})
		_ = os.Unsetenv(key)
	}
}

func TestLoadServerConfigRejectsIncompleteBlogSMTP(t *testing.T) {
	unsetServerConfigEnvironment(t)
	t.Setenv("SERVER_DB_PASSWORD", "valid-password")
	t.Setenv("SERVER_BLOG_SMTP_HOST", "127.0.0.1")
	_, err := loadServerConfig([]string{"--env-file="})
	if err == nil || !strings.Contains(err.Error(), "host and sender") {
		t.Fatalf("loadServerConfig error = %v", err)
	}
}

func TestLoadServerConfigLoadsBlogSMTP(t *testing.T) {
	unsetServerConfigEnvironment(t)
	t.Setenv("SERVER_DB_PASSWORD", "valid-password")
	t.Setenv("SERVER_BLOG_SMTP_HOST", "127.0.0.1")
	t.Setenv("SERVER_BLOG_SMTP_PORT", "1025")
	t.Setenv("SERVER_BLOG_SMTP_USER", "test")
	t.Setenv("SERVER_BLOG_SMTP_PASSWORD", "secret")
	t.Setenv("SERVER_BLOG_SMTP_FROM", "blog@example.test")
	config, err := loadServerConfig([]string{"--env-file="})
	if err != nil {
		t.Fatal(err)
	}
	if config.BlogSMTPHost != "127.0.0.1" || config.BlogSMTPPort != "1025" ||
		config.BlogSMTPUser != "test" || config.BlogSMTPPassword != "secret" ||
		config.BlogSMTPFrom != "blog@example.test" {
		t.Fatalf("blog SMTP config = %#v", config)
	}
}
