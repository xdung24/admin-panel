package main

import (
	"context"
	"crypto/cipher"
	"database/sql"
	"net"
	"sync"
	"time"

	"admin-panel/internal/backup"
	"admin-panel/internal/blog"
	"admin-panel/internal/cron"
	"admin-panel/internal/operator"
)

const (
	apiTokenLifetime    = 30 * 24 * time.Hour
	maxAPITokenLifetime = 365 * 24 * time.Hour
	setupLifetime       = 20 * time.Minute
	defaultSessionTTL   = 30 * time.Minute
	totpSessionTTL      = 8 * time.Hour
	loginAttemptLimit   = 5
	loginAttemptWindow  = 10 * time.Minute
	shutdownTimeout     = 15 * time.Second
)

type server struct {
	appName           string
	db                *sql.DB
	secretsDB         *sql.DB
	operatorDB        *sql.DB
	operatorHandler   *operator.Handler
	auditStore        *auditStore
	dbPassword        string
	operatorDBPath    string
	operatorMasterKey []byte
	setupKey          string
	setupKeyPath      string
	setupDeadline     time.Time
	adminName         string
	aead              cipher.AEAD
	secretsAEAD       cipher.AEAD
	clientCA          *managedClientCA
	serverCerts       *serverCertificateManager
	acmeAvailable     bool
	logWriter         *serverLogWriter
	backupConfig      serverBackupConfig
	backupCron        *cron.Scheduler
	backupHandler     *backup.Handler
	lastBackup        string
	backupEnabled     bool
	blogEnabled       bool
	blogHandler       *blog.Handler
	blogMailer        blog.Mailer

	mu                sync.Mutex
	backupMu          sync.Mutex
	backupRunMu       sync.Mutex
	maintenanceMu     sync.Mutex
	maintenance       bool
	maintenanceFailed bool
	activeRequests    int
	requestsIdle      chan struct{}
	sessions          map[string]sessionInfo
	attempts          map[string][]time.Time
	trustedProxies    []*net.IPNet
	loginDelay        func(context.Context) error
}

func (s *server) displayName() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appName
}

type sessionInfo struct {
	username           string
	role               string
	expiresAt          time.Time
	createdAt          time.Time
	ttl                time.Duration
	mustChangePassword bool
	timezone           string
}
