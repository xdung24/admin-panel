package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"admin-panel/internal/acme"
	"admin-panel/internal/backup"
	"admin-panel/internal/blog"
	"admin-panel/internal/operator"
)

type httpErrorLogWriter struct {
	output io.Writer
}

func (w httpErrorLogWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("http: TLS handshake error")) &&
		bytes.Contains(p, []byte("tls: unknown certificate")) {
		return len(p), nil
	}
	return w.output.Write(p)
}

func shutdownServers(ctx context.Context, servers []*http.Server) error {
	results := make(chan error, len(servers))
	for _, server := range servers {
		go func(server *http.Server) {
			if err := server.Shutdown(ctx); err != nil {
				if closeErr := server.Close(); closeErr != nil && !errors.Is(closeErr, http.ErrServerClosed) {
					results <- errors.Join(err, closeErr)
					return
				}
				results <- err
				return
			}
			results <- nil
		}(server)
	}
	var failures []error
	for range servers {
		if err := <-results; err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func runServer(config serverConfig) {
	configuredAppName.Store(config.AppName)
	if err := os.MkdirAll("logs", 0700); err != nil {
		log.Fatal(err)
	}
	logWriter := newServerLogWriter(os.Stdout, filepath.Join("logs", "admin-panel"))
	log.SetOutput(logWriter)
	defer func() {
		if err := logWriter.Close(); err != nil {
			log.Printf("ERROR: could not close file logging cleanly: %v", err)
		}
	}()
	if config.HTTPAddr != "" {
		log.Printf("WARNING: insecure HTTP listener enabled on %s; traffic is not encrypted", config.HTTPAddr)
	}

	databaseDirs := []string{
		config.DataDir,
		filepath.Dir(config.DBPath),
		filepath.Dir(config.SecretsDBPath),
		filepath.Dir(config.AuditDBPath),
		filepath.Join(config.DataDir, "cert"),
	}
	if config.OperatorDBPath != "" {
		databaseDirs = append(databaseDirs, filepath.Dir(config.OperatorDBPath))
	}
	for _, dir := range databaseDirs {
		if err := os.MkdirAll(dir, 0700); err != nil {
			log.Printf("Could not create directory cleanly: %v", err)
		}
		if err := os.Chmod(dir, 0700); err != nil {
			log.Printf("Could not set directory permissions cleanly: %v", err)
		}
	}

	masterKey, err := loadOrCreateKey(config.DBPath+".key", config.DBPassword)
	if err != nil {
		log.Fatal(err)
	}
	secretsMasterKey, err := loadOrCreateKey(config.SecretsDBPath+".key", config.DBPassword)
	if err != nil {
		log.Fatal(err)
	}
	var activeServer *server
	db, _, err := openDatabaseWithOptions(config.DBPath, masterKey, config.AllowPlaintextDB)
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if activeServer != nil {
			if activeServer.db != nil {
				if err := activeServer.db.Close(); err != nil {
					log.Printf("Could not close database cleanly: %v", err)
				}
			}
			return
		}
		if err := db.Close(); err != nil {
			log.Printf("Could not close database cleanly: %v", err)
		}
	}()
	secretsDB, _, err := openDatabaseWithOptions(config.SecretsDBPath, secretsMasterKey, false)
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if activeServer != nil {
			if activeServer.secretsDB != nil {
				if err := activeServer.secretsDB.Close(); err != nil {
					log.Printf("Could not close secrets database cleanly: %v", err)
				}
			}
			return
		}
		if err := secretsDB.Close(); err != nil {
			log.Printf("Could not close secrets database cleanly: %v", err)
		}
	}()
	var operatorDB *sql.DB
	var operatorMasterKey []byte
	if config.LegacyAuditDBPath != "" {
		if err := migrateLegacyAuditDirectory(config.LegacyAuditDBPath, config.AuditDBPath); err != nil {
			log.Fatal(err)
		}
	}
	auditStore, err := openAnnualAuditStore(config.AuditDBPath, config.DBPassword)
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if activeServer != nil {
			if activeServer.auditStore != nil {
				if err := activeServer.auditStore.Close(); err != nil {
					log.Printf("Could not close audit store cleanly: %v", err)
				}
			}
			return
		}
		if err := auditStore.Close(); err != nil {
			log.Printf("Could not close audit store cleanly: %v", err)
		}
	}()

	if err := os.Chmod(config.DBPath, 0600); err != nil && !os.IsNotExist(err) {
		log.Printf("Could not set database file permissions cleanly: %v", err)
	}

	if err := initializeDatabase(db); err != nil {
		log.Fatal(err)
	}
	config.AppName, err = readConfiguredAppName(db, config.AppName)
	if err != nil {
		log.Fatal(err)
	}
	configuredAppName.Store(config.AppName)
	var migrateOperatorSetting bool
	config.OperatorDBPath, migrateOperatorSetting, err = resolveOperatorDatabasePath(db, config)
	if err != nil {
		log.Fatal(err)
	}
	if config.OperatorDBPath != "" {
		operatorMasterKey, err = loadOrCreateKey(config.OperatorDBPath+".key", config.DBPassword)
		if err != nil {
			log.Fatal(err)
		}
		operatorDB, _, err = openDatabaseWithOptions(config.OperatorDBPath, operatorMasterKey, false)
		if err != nil {
			log.Fatal(err)
		}
		defer func() {
			if activeServer != nil {
				if activeServer.operatorDB != nil {
					if err := activeServer.operatorDB.Close(); err != nil {
						log.Printf("Could not close operator database cleanly: %v", err)
					}
				}
				return
			}
			if err := operatorDB.Close(); err != nil {
				log.Printf("Could not close operator database cleanly: %v", err)
			}
		}()
	}
	if operatorDB != nil {
		if err := operator.Initialize(operatorDB); err != nil {
			log.Fatal(err)
		}
		if err := operator.MigrateLegacyAccounts(db, operatorDB); err != nil {
			log.Fatal(err)
		}
		if migrateOperatorSetting {
			if _, err := db.Exec("INSERT INTO server_settings(key, value) VALUES (?, ?)", operatorExtensionEnabledSetting, "true"); err != nil {
				log.Fatalf("save operator extension setting: %v", err)
			}
		}
	}
	fileLogging, err := readFileLoggingSetting(db)
	if err != nil {
		log.Fatal(err)
	}
	accessLogDisabled, err := readAccessLogDisabledSetting(db)
	if err != nil {
		log.Fatal(err)
	}
	logWriter.setAccessLoggingEnabled(!accessLogDisabled)
	if fileLogging {
		if err := logWriter.EnableFileLogging(); err != nil {
			log.Fatal(err)
		}
	}
	if err := initializeSecretsDatabase(secretsDB); err != nil {
		log.Fatal(err)
	}
	if err := os.Chmod(config.DBPath, 0600); err != nil {
		log.Printf("Could not set database file permissions cleanly: %v", err)
	}
	if err := os.Chmod(config.SecretsDBPath, 0600); err != nil {
		log.Printf("Could not set secrets database file permissions cleanly: %v", err)
	}
	if config.OperatorDBPath != "" {
		if err := os.Chmod(config.OperatorDBPath, 0600); err != nil {
			log.Printf("Could not set operator database file permissions cleanly: %v", err)
		}
	}
	if config.LegacyTLSCertPath != "" {
		if err := migrateLegacyServerCertificatePair(
			db,
			config.LegacyTLSCertPath,
			config.LegacyTLSKeyPath,
			config.TLSCertPath,
			config.TLSKeyPath,
		); err != nil {
			log.Fatal(err)
		}
	}
	certCachePath := filepath.Join(config.DataDir, "cert", "acme-cache")
	legacyCertCachePath := filepath.Join(filepath.Dir(config.DBPath), "acme-cache")
	if err := acme.MigrateCache(legacyCertCachePath, certCachePath); err != nil {
		log.Fatal(err)
	}
	serverCerts, err := newServerCertificateManager(
		db,
		config.TLSCertPath,
		config.TLSKeyPath,
		certCachePath,
		config.Addr,
		config.HTTPAddr != "",
	)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.Chmod(config.DBPath, 0600); err != nil {
		log.Printf("Could not set database file permissions cleanly: %v", err)
	}

	var adminName string
	if err := db.QueryRow("SELECT username FROM accounts WHERE role = 'admin' ORDER BY rowid LIMIT 1").Scan(&adminName); err != nil && err != sql.ErrNoRows {
		log.Fatal(err)
	}

	setupKeyPath := config.DBPath + ".setup-key"
	setupKey := ""
	if adminName == "" {
		setupKey = config.SetupKey
		if setupKey == "" {
			var err error
			setupKey, err = loadOrCreateSetupKey(setupKeyPath)
			if err != nil {
				log.Fatal(err)
			}
		}
	} else if err := os.Remove(setupKeyPath); err != nil && !os.IsNotExist(err) {
		log.Fatal(err)
	}
	var setupDeadline time.Time
	if adminName == "" {
		setupDeadline, err = loadOrCreateSetupDeadline(db)
		if err != nil {
			log.Fatal(err)
		}
	}
	backupEnabled, err := backup.ReadExtensionEnabled(db)
	if err != nil {
		log.Fatal(err)
	}
	blogEnabled, err := blog.ReadExtensionEnabled(db)
	if err != nil {
		log.Fatal(err)
	}
	if blogEnabled {
		blogExtensionServer := &server{secretsDB: secretsDB}
		if err := blogExtensionServer.enableBlogExtension(); err != nil {
			log.Fatal(err)
		}
	}
	operatorDBPath := config.OperatorDBPath
	if operatorDBPath == "" {
		operatorDBPath = defaultOperatorDatabasePath(config.DBPath)
	}

	aead, err := newDatabaseAEAD(masterKey)
	if err != nil {
		log.Fatal(err)
	}
	secretsAEAD, err := newDatabaseAEAD(secretsMasterKey)
	if err != nil {
		log.Fatal(err)
	}
	blogMailer, mailConfigured, err := blog.NewSMTPSender(blog.SMTPConfig{
		Host: config.BlogSMTPHost, Port: config.BlogSMTPPort,
		User: config.BlogSMTPUser, Password: config.BlogSMTPPassword,
		From: config.BlogSMTPFrom,
	})
	if err != nil {
		log.Fatal(err)
	}
	blogMailSender := blog.Mailer(nil)
	if mailConfigured {
		blogMailSender = blogMailer
	}

	// Web server initialization.
	s := &server{
		appName:        config.AppName,
		db:             db,
		secretsDB:      secretsDB,
		operatorDB:     operatorDB,
		auditStore:     auditStore,
		dbPassword:     config.DBPassword,
		operatorDBPath: operatorDBPath,
		setupKey:       setupKey,
		setupKeyPath:   setupKeyPath,
		setupDeadline:  setupDeadline,
		adminName:      adminName,
		aead:           aead,
		secretsAEAD:    secretsAEAD,
		serverCerts:    serverCerts,
		acmeAvailable:  config.HTTPAddr != "",
		logWriter:      logWriter,
		backupEnabled:  backupEnabled,
		blogEnabled:    blogEnabled,
		blogMailer:     blogMailSender,
		backupConfig: serverBackupConfig{
			dataDir:        config.DataDir,
			backupDir:      config.BackupDir,
			dbPath:         config.DBPath,
			secretsDBPath:  config.SecretsDBPath,
			operatorDBPath: config.OperatorDBPath,
			auditDBPath:    config.AuditDBPath,
			dbPassword:     config.DBPassword,
			masterKey:      masterKey,
			secretsKey:     secretsMasterKey,
			operatorKey:    operatorMasterKey,
			allowPlaintext: config.AllowPlaintextDB,
		},
		requestsIdle:   closedSignal(),
		sessions:       map[string]sessionInfo{},
		attempts:       map[string][]time.Time{},
		trustedProxies: config.TrustedProxyRanges,
	}
	if s.operatorDB != nil {
		s.operatorHandler = s.newOperatorHandler()
		s.operatorMasterKey = operatorMasterKey
	}
	s.backupHandler = s.newServerBackupHandler()
	s.blogHandler = s.newBlogHandler()
	activeServer = s
	// Load or create the managed client CA for mTLS.
	if err := s.loadOrCreateManagedClientCA(); err != nil {
		log.Fatal(err)
	}
	mux := s.routes()

	handler := withAccessLogging(s.middleware(mux), logWriter, config.LogAPIDBMetrics, logWriter.accessLoggingEnabled)
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.VerifyClientCertIfGiven,
	}
	serverCerts.configureTLS(tlsConfig)
	clientCAs := x509.NewCertPool()
	if strings.TrimSpace(config.MTLSCACertPath) != "" {
		clientCAs = config.MTLSCAPool
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		log.Printf("%s HTTPS mutual TLS enabled using client CA %s", config.AppName, config.MTLSCACertPath)
	}
	clientCAs.AddCert(s.clientCA.certificate)
	tlsConfig.ClientCAs = clientCAs
	httpErrorLog := log.New(httpErrorLogWriter{output: logWriter}, "", log.LstdFlags)
	httpsServer := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       60 * time.Second,
		TLSConfig:         tlsConfig,
		ErrorLog:          httpErrorLog,
	}
	httpServer := &http.Server{
		Handler:           serverCerts.HTTPHandler(handler),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          httpErrorLog,
	}
	httpsListener, err := net.Listen("tcp", config.Addr)
	if err != nil {
		log.Fatal(err)
	}
	var httpListener net.Listener
	if config.HTTPAddr != "" {
		httpListener, err = net.Listen("tcp", config.HTTPAddr)
		if err != nil {
			_ = httpsListener.Close()
			log.Fatal(err)
		}
	}
	if err := s.startBackupScheduler(); err != nil {
		_ = httpsListener.Close()
		if httpListener != nil {
			_ = httpListener.Close()
		}
		log.Fatal(err)
	}
	defer func() {
		if err := s.stopBackupScheduler(); err != nil {
			log.Printf("ERROR: could not stop backup scheduler cleanly: %v", err)
		}
	}()

	if setupKey != "" {
		fmt.Printf("Admin setup key: %s\n", setupKey)
	}
	log.Printf("Server is listening on %s (app DB: %s; secrets DB: %s; audit: %s)", config.Addr, config.DBPath, config.SecretsDBPath, config.AuditDBPath)
	log.Printf("Server is serving HTTPS on %s", config.Addr)
	if httpListener != nil {
		log.Printf("Server is serving HTTP on %s", config.HTTPAddr)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)

	errs := make(chan error, 2)
	go func() { errs <- httpsServer.ServeTLS(httpsListener, "", "") }()
	if httpListener != nil {
		go func() { errs <- httpServer.Serve(httpListener) }()
	}

	select {
	case sig := <-signals:
		log.Printf("Shutdown signal %s received", sig)
		servers := []*http.Server{httpsServer}
		if httpListener != nil {
			servers = append(servers, httpServer)
		}
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := shutdownServers(ctx, servers); err != nil {
			log.Printf("Graceful shutdown incomplete: %v", err)
		}
		<-errs
		if httpListener != nil {
			<-errs
		}
		log.Printf("Server is shutting down")
	case err := <-errs:
		servers := []*http.Server{httpsServer}
		if httpListener != nil {
			servers = append(servers, httpServer)
		}
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		shutdownErr := shutdownServers(ctx, servers)
		cancel()
		if shutdownErr != nil {
			log.Printf("Server cleanup failed: %v", shutdownErr)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("Server stopped unexpectedly: %v", err)
		}
	}
}
