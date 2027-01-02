package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ory/fosite"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/mrchypark/goauthy/internal/account"
	"github.com/mrchypark/goauthy/internal/admin"
	"github.com/mrchypark/goauthy/internal/apidocs"
	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/goauthy/internal/authcollection"
	"github.com/mrchypark/goauthy/internal/backchannel"
	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/captcha"
	"github.com/mrchypark/goauthy/internal/cimd"
	"github.com/mrchypark/goauthy/internal/claims"
	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/credential"
	"github.com/mrchypark/goauthy/internal/dcr"
	"github.com/mrchypark/goauthy/internal/device"
	"github.com/mrchypark/goauthy/internal/eventlog"
	"github.com/mrchypark/goauthy/internal/fedcm"
	"github.com/mrchypark/goauthy/internal/geoblock"
	"github.com/mrchypark/goauthy/internal/housekeeping"
	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/ipblacklist"
	"github.com/mrchypark/goauthy/internal/kv"
	"github.com/mrchypark/goauthy/internal/logging"
	"github.com/mrchypark/goauthy/internal/login"
	"github.com/mrchypark/goauthy/internal/logincollection"
	"github.com/mrchypark/goauthy/internal/loginpolicy"
	"github.com/mrchypark/goauthy/internal/logout"
	"github.com/mrchypark/goauthy/internal/masterkeyretirement"
	"github.com/mrchypark/goauthy/internal/metrics"
	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/pamhttp"
	"github.com/mrchypark/goauthy/internal/passkey"
	"github.com/mrchypark/goauthy/internal/rbac"
	"github.com/mrchypark/goauthy/internal/recovery"
	"github.com/mrchypark/goauthy/internal/saas"
	"github.com/mrchypark/goauthy/internal/securefile"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/goauthy/internal/tlsconfig"
	"github.com/mrchypark/goauthy/internal/totp"
	"github.com/mrchypark/goauthy/internal/tracing"
	"github.com/mrchypark/goauthy/internal/ui"
	"github.com/mrchypark/goauthy/internal/upstreamprovider"
	"github.com/mrchypark/goauthy/internal/webid"
	"github.com/mrchypark/rhiza"
	"golang.org/x/net/http/httpguts"
)

const (
	serverWriteTimeout              = time.Minute
	openRegistrationCleanupInterval = time.Hour
	scimWorkerInterval              = 5 * time.Minute
)

func main() {
	var err error
	if len(os.Args) > 1 && os.Args[1] == "config" {
		err = runConfigCommand(os.Args[2:], os.Getenv, os.Stdout)
	} else {
		err = run()
	}
	if err != nil {
		slog.Error("goauthy stopped", "error_class", startupErrorClass(err), "error", err)
		os.Exit(1)
	}
}

func startupErrorClass(err error) string {
	switch {
	case errors.Is(err, rhiza.ErrCommitUnknown):
		return "write_outcome_unknown"
	case errors.Is(err, rhiza.ErrNotReady):
		return "node_not_ready"
	case errors.Is(err, rhiza.ErrQuorumUnavailable):
		return "quorum_unavailable"
	case errors.Is(err, rhiza.ErrDurabilityUnavailable):
		return "ack_durability_unavailable"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		if err == nil {
			return "unknown"
		}
		const openPrefix = "open rhiza: "
		message := err.Error()
		if !strings.HasPrefix(message, openPrefix) {
			return "unknown"
		}
		if errors.Is(err, rhiza.ErrVoterStateLost) || errors.Is(err, rhiza.ErrVoterEnrollmentRequired) {
			return "voter_state"
		}
		message = strings.TrimPrefix(message, openPrefix)
		switch {
		case strings.HasPrefix(message, "open WAL: "):
			return "wal_open"
		case strings.HasPrefix(message, "open object store: "):
			return "object_store_open"
		case strings.HasPrefix(message, "load checkpoint manifest: "):
			return "checkpoint_manifest_load"
		case strings.HasPrefix(message, "load shared decision archive: "):
			return "shared_archive_load"
		case strings.HasPrefix(message, "pin startup recovery evidence: "),
			strings.HasPrefix(message, "pin certified checkpoint recovery root: "),
			strings.HasPrefix(message, "pin generation recovery root: "):
			return "startup_recovery_pin"
		case strings.HasPrefix(message, "listen peer QUIC: "):
			return "peer_listener"
		}
		return "unknown"
	}
}

func run() (err error) {
	logPath, logKeep, logErr := logging.FromEnv(os.Getenv)
	if logErr != nil {
		return logErr
	}
	if logPath != "" {
		logCloser, err := logging.Configure(logPath, logKeep, os.Stderr, time.Now)
		if err != nil {
			return fmt.Errorf("configure log file: %w", err)
		}
		defer func() { _ = logCloser.Close() }()
	}
	registry := metrics.NewRegistry()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	tracingShutdown, tracingErr := tracing.Init(ctx)
	if tracingErr != nil {
		slog.Warn("tracing initialization failed", "error", tracingErr)
	}
	if tracingShutdown != nil {
		defer func() { _ = tracingShutdown(context.Background()) }()
	}
	appConfig, err := loadApplicationConfig(os.Getenv)
	if err != nil {
		return err
	}
	issuer := appConfig.Issuer
	swaggerConfig := appConfig.Swagger
	tlsConfig := appConfig.TLS
	tlsReloader := appConfig.TLSReloader
	favicon := appConfig.Favicon
	cimdConfigured := appConfig.CIMDEnabled
	cimdIgnoreUnknownAuthFlows := appConfig.CIMDIgnoreUnknownAuthFlows
	cimdDangerAllowUnvalidatedResource := appConfig.CIMDDangerUnvalidated
	recoveryEnabled := appConfig.RecoveryEnabled
	openRegistration := appConfig.OpenRegistration
	passwordNewExpiry := appConfig.PasswordNewExpiry
	userValuesPolicy := appConfig.UserValuesPolicy
	passkeyConfig := appConfig.Passkey
	forwardAuthHeaders := appConfig.ForwardAuthHeaders
	selfDeleteEnabled := appConfig.SelfDeleteEnabled
	webIDEnabled := appConfig.WebIDEnabled
	notificationConfig := appConfig.Notifications
	masterKeyDir := env("GOAUTHY_MASTER_KEY_DIR", "./secrets/master-keys")
	keyring, err := oidc.LoadKeyring(
		masterKeyDir,
		env("GOAUTHY_ACTIVE_MASTER_KEY_ID", "dev-1"),
	)
	if err != nil {
		return err
	}
	bootID, err := newMasterKeyBootID()
	if err != nil {
		return err
	}

	managedHA := appConfig.ManagedHA
	rhizaConfig := appConfig.Rhiza
	slog.Info("storage durability configured", "local", rhizaConfig.Local, "provider", rhizaConfig.ObjStoreProvider, "durability", rhizaConfig.ObjStoreDurability, "sync_interval", rhizaConfig.ObjStoreSyncInterval)
	if rhizaConfig.Local && rhizaConfig.ObjStoreDurability == rhiza.ObjectStoreDurabilityAsync {
		slog.Warn("async storage acknowledges before remote backup; local data loss can lose acknowledged authentication changes", "required_termination_grace", asyncTerminationGracePeriod)
	}
	if err := configureGCSMutationGate(os.Getenv, rhizaConfig); err != nil {
		return err
	}
	backupConfig, err := scheduledBackupFromEnv(os.Getenv, rhizaConfig)
	if err != nil {
		return err
	}
	backend, err := openAppStorage(ctx, rhizaConfig, managedHA)
	if err != nil {
		return fmt.Errorf("open rhiza: %w", err)
	}
	db := backend.db
	dbCloseAllowed := true
	defer func() { err = closeAppStorage(backend, dbCloseAllowed, err) }()
	// Probes must reach liveness while schema and application state initialize.
	// Opening storage retains the existing startup-probe bound. Until activation,
	// readiness and every application route stay closed.
	gate := &startupGate{}
	server := &http.Server{
		Addr:              env("GOAUTHY_LISTEN_ADDR", ":8080"),
		Handler:           backend.withRecoveryProbe(gate),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		TLSConfig:         tlsConfig,
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", server.Addr, err)
	}
	defer func() { _ = server.Close() }()
	drain := newRequestDrain(ctx, server)
	defer drain.cancel()
	if tlsReloader != nil {
		go reloadTLS(ctx, tlsReloader)
	}
	errCh := make(chan error, 1)
	go func() {
		if tlsReloader != nil {
			errCh <- server.ServeTLS(listener, "", "")
			return
		}
		errCh <- server.Serve(listener)
	}()
	if err := backend.waitReady(ctx, appConfig.RhizaStartupTimeout); err != nil {
		return err
	}
	if managedHA {
		if err := migrateManagedStartup(ctx, db, backend.nodeID); err != nil {
			return err
		}
	} else if err := storage.Migrate(ctx, db); err != nil {
		return err
	}
	if err := admitMasterKeyRuntime(ctx, db, keyring); err != nil {
		return err
	}
	blacklistEnabled, err := envBool(os.Getenv, "GOAUTHY_IP_BLACKLIST_ENABLED")
	if err != nil {
		return err
	}
	apiKeyStore, err := apikey.NewStore(db)
	if err != nil {
		return fmt.Errorf("configure API-key store: %w", err)
	}
	generatedBootstrap, err := generatedBootstrapConfigFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	if err := bootstrapAPIKeys(ctx, apiKeyStore, keyring, os.Getenv("GOAUTHY_API_KEY_BOOTSTRAP_FILE"), masterKeyDir, generatedBootstrap, time.Now()); err != nil {
		return fmt.Errorf("bootstrap API keys: %w", err)
	}
	loopbackRedirects, err := rfc8252LoopbackRedirects(os.Getenv)
	if err != nil {
		return err
	}
	cimdResolver, err := configureCIMD(db, cimdConfigured, cimd.Policy{
		IgnoreUnknownAuthFlows:         cimdIgnoreUnknownAuthFlows,
		DangerAllowUnvalidatedResource: cimdDangerAllowUnvalidatedResource,
		AllowLoopbackRedirects:         loopbackRedirects,
	})
	if err != nil {
		return err
	}
	registrationToken, err := dcrRegistrationToken(os.Getenv)
	if err != nil {
		return err
	}
	dcrAnonymous, dcrRateLimitWindow, err := dcrAnonymousConfig(os.Getenv)
	if err != nil {
		return err
	}
	var dcrCleanupConfig dcr.AnonymousCleanupConfig
	if dcrAnonymous {
		dcrCleanupConfig, err = dcrAnonymousCleanupConfigFromEnv(os.Getenv)
		if err != nil {
			return err
		}
	}
	if registrationToken != "" && dcrAnonymous {
		return errors.New("GOAUTHY_DCR_REGISTRATION_TOKEN_FILE and GOAUTHY_DCR_ANONYMOUS cannot both be configured")
	}
	dynamicClientScopePolicy, err := dcrScopePolicy(os.Getenv)
	if err != nil {
		return err
	}
	softwareStatementConfig, err := dcrSoftwareStatementConfig(os.Getenv)
	if err != nil {
		return err
	}
	allowedResources, err := bootstrapAllowedResources(os.Getenv)
	if err != nil {
		return err
	}
	softwareStatementDigest, err := softwareStatementConfig.CanonicalDigest()
	if err != nil {
		return fmt.Errorf("canonicalize DCR software-statement trust: %w", err)
	}
	var retirementMembers []string
	if managedHA {
		if err := storage.EnsureDCRSoftwareStatementTrustForMembership(ctx, db, softwareStatementDigest, backend.membership); err != nil {
			return fmt.Errorf("fence DCR software-statement trust: %w", err)
		}
		trustCtx, cancelTrust := context.WithCancel(ctx)
		var trustWG sync.WaitGroup
		defer func() {
			if !cancelAndWait(cancelTrust, &trustWG, workerShutdownTimeout) {
				slog.Error("managed trust worker exceeded shutdown budget")
			}
		}()
		trustWG.Go(func() {
			err := backend.managed.RunTrustLoop(trustCtx, func(stepCtx context.Context) error {
				return storage.EnsureDCRSoftwareStatementTrustForMembership(stepCtx, db, softwareStatementDigest, backend.membership)
			}, func(err error) { slog.Error("managed trust reconciliation failed", "error", err) })
			if err != nil {
				slog.Error("managed trust worker stopped", "error", err)
			}
		})
	} else {
		retirementMembers = rhizaMemberIDs(rhizaConfig)
		if err := storage.EnsureDCRSoftwareStatementTrust(ctx, db, softwareStatementDigest, retirementMembers); err != nil {
			return fmt.Errorf("fence DCR software-statement trust: %w", err)
		}
	}
	clientID := env("GOAUTHY_BOOTSTRAP_CLIENT_ID", "goauthy-dev")
	dynamicCatalog, err := oauth.ParseDynamicClientResources(os.Getenv("GOAUTHY_DYNAMIC_CLIENT_RESOURCES"), allowedResources)
	if err != nil {
		return err
	}
	dcrResources, err := oauth.ParseDCRAllowedResources(os.Getenv("GOAUTHY_DCR_ALLOWED_RESOURCES"), dynamicCatalog)
	if err != nil {
		return err
	}
	// Without an explicit DCR list, table mappings supply legacy audience defaults.
	tableResources := allowedResources
	if dcrResources != nil {
		tableResources = dynamicCatalog
	}
	dcrTables, err := oauth.ParseDCRTablePolicy(os.Getenv("GOAUTHY_DCR_USER_TABLE_ID"), os.Getenv("GOAUTHY_DCR_RESOURCE_USER_TABLES"), tableResources)
	if err != nil {
		return err
	}
	cimdPolicy, err := oauth.ParseCIMDPolicy(os.Getenv("GOAUTHY_CIMD_ALLOWED_RESOURCES"), os.Getenv("GOAUTHY_CIMD_ALLOWED_SCOPES"), dynamicCatalog)
	if err != nil {
		return err
	}
	var registrationHandler http.Handler
	var dynamicClientStore *dcr.Store
	if registrationToken != "" || dcrAnonymous {
		dynamicClientStore = dcr.NewStore(db, dcr.Config{AllowRFC8252LoopbackRedirects: loopbackRedirects, ScopePolicy: dynamicClientScopePolicy, ReservedClientIDs: []string{clientID, branding.GlobalBrandID}, Keyring: keyring})
		dcrConfig := dcr.HandlerConfig{Anonymous: dcrAnonymous, AnonymousRateLimitWindow: dcrRateLimitWindow, SoftwareStatements: softwareStatementConfig, AllowedResources: allowedResources}
		if dcrResources != nil {
			dcrConfig.AllowedResources = dcrResources
		}
		if managedHA {
			dcrConfig.Membership = backend.membership
		}
		registrationHandler, err = dcr.NewHandler(dynamicClientStore, issuer, registrationToken, dcrConfig)
		if err != nil {
			return fmt.Errorf("configure DCR handler: %w", err)
		}
	}
	argonPolicy, err := argonPolicyFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	passwordHasher, err := credential.NewHasher(argonPolicy)
	if err != nil {
		return fmt.Errorf("configure Argon2 password policy: %w", err)
	}
	passwordRules, err := passwordRulesFromEnvWithRecovery(os.Getenv, recoveryEnabled)
	if err != nil {
		return err
	}
	var resetKey []byte
	if recoveryEnabled {
		resetKey, err = loadPasswordResetKey(os.Getenv)
		if err != nil {
			return err
		}
	}
	identityStore, err := newIdentityStore(db, passwordHasher, passwordRules, resetKey)
	if err != nil {
		return err
	}
	if raw := os.Getenv("GOAUTHY_FEDERATED_DETERMINISTIC_SUBJECT"); raw != "" {
		enabled, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("GOAUTHY_FEDERATED_DETERMINISTIC_SUBJECT: %w", err)
		}
		identityStore.SetDeterministicFederatedSubject(enabled)
	}
	webIDHandler, err := webid.NewHandler(issuer, identityStore)
	if err != nil {
		return fmt.Errorf("configure WebID handler: %w", err)
	}
	scimRuntime, err := scimRuntimeFromEnv(os.Getenv, db, identityStore, keyring)
	if err != nil {
		return fmt.Errorf("configure SCIM runtime: %w", err)
	}
	userExpiryConfig, err := userExpirySettingsFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	if err := bootstrapUser(ctx, identityStore, os.Getenv); err != nil {
		return err
	}
	bootstrapRoles, bootstrapGroups, err := bootstrapPrincipalFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	bootstrapSubject := envValue(os.Getenv, "GOAUTHY_BOOTSTRAP_USER_SUBJECT", "bootstrap-admin")
	bootstrapConfigured := os.Getenv("GOAUTHY_BOOTSTRAP_USER_PASSWORD_PHC_FILE") != ""
	if !bootstrapConfigured && (len(bootstrapRoles) != 0 || len(bootstrapGroups) != 0) {
		return errors.New("GOAUTHY_BOOTSTRAP_USER_ROLES and GOAUTHY_BOOTSTRAP_USER_GROUPS require GOAUTHY_BOOTSTRAP_USER_PASSWORD_PHC_FILE")
	}
	rbacStore := rbac.NewStore(db)
	managedClients := clients.NewStore(db, keyring, clientID, branding.GlobalBrandID)
	if err := managedClients.EnsureBootstrap(ctx, clientID); err != nil {
		return fmt.Errorf("reserve bootstrap client: %w", err)
	}
	claimsStore := claims.NewStore(db)
	rbacStore.BindAPIKeys(apiKeyStore)
	claimsStore.BindAPIKeys(apiKeyStore)
	if bootstrapConfigured {
		if err := identityStore.ValidateSubject(ctx, bootstrapSubject); err != nil {
			return fmt.Errorf("validate bootstrap RBAC principal: %w", err)
		}
		if _, err := rbacStore.EnsureBootstrapPrincipal(ctx, bootstrapSubject, bootstrapRoles, bootstrapGroups); err != nil {
			return fmt.Errorf("bootstrap RBAC principal: %w", err)
		}
	}
	blacklistStore := ipblacklist.NewStore(db, 0)
	var automaticBlacklist *ipblacklist.Store
	if blacklistEnabled {
		automaticBlacklist = blacklistStore
	}
	loginPolicyStore := loginpolicy.NewStoreWithBlacklist(db, automaticBlacklist)
	lockdownStore := loginpolicy.NewLockdownStore(db)
	var recoveryService *recovery.Service
	var loginLocationSender *recovery.SMTPSender
	var emailOutbox *recovery.EmailOutbox
	var emailOutboxWake chan struct{}
	captchaVerifier := captcha.NewVerifier(os.Getenv)
	if recoveryEnabled {
		sender, senderErr := smtpSenderFromEnv(os.Getenv)
		if senderErr != nil {
			return senderErr
		}
		var outboxErr error
		emailOutboxWake = make(chan struct{}, 1)
		emailOutbox, outboxErr = recovery.NewEmailOutbox(db, recovery.SMTPSendFunc(sender), recovery.WithEnvelopeKeyring(keyring), recovery.WithWake(emailOutboxWake))
		if outboxErr != nil {
			return fmt.Errorf("configure email outbox: %w", outboxErr)
		}
		sender.OnDeliveryFailure = newEmailDeliveryFailureHandler(ctx, db, emailOutbox)
		loginLocationSender = sender
		powDifficulty, powTTL, powErr := passwordProofConfig(os.Getenv)
		if powErr != nil {
			return powErr
		}
		pow, powErr := recovery.NewProofOfWork(db, resetKey)
		if powErr != nil {
			return fmt.Errorf("configure password proof of work: %w", powErr)
		}
		var options []recovery.ServiceOption
		options = append(options, recovery.WithEmailOutbox(emailOutbox))
		if openRegistration.Enabled {
			bootstrapRedirect := env("GOAUTHY_BOOTSTRAP_REDIRECT_URI", "http://localhost:5555/callback")
			options = append(options, recovery.WithOpenRegistration(openRegistration, passwordNewExpiry, func(ctx context.Context, uri string) (bool, error) {
				if uri == bootstrapRedirect {
					return true, nil
				}
				if dynamicClientStore == nil {
					return false, nil
				}
				return dynamicClientStore.HasExactRedirectURI(ctx, uri)
			}))
		}
		recoveryService, err = recovery.NewService(db, identityStore, sender, issuer, passwordRules, loginPolicyStore, pow, powDifficulty, powTTL, options...)
		if err != nil {
			return fmt.Errorf("configure password recovery: %w", err)
		}
		recoveryService.OnError = func(err error) {
			slog.Error("account email delivery failed", "error", err)
		}
		recoveryService.SetCaptchaVerifier(captchaVerifier)
		if scimRuntime != nil {
			recoveryService.OnUserCreated = scimRuntime.Wake
		}
		if email := os.Getenv("GOAUTHY_BOOTSTRAP_USER_EMAIL"); email != "" {
			if err := recoveryService.BindEmail(ctx, envValue(os.Getenv, "GOAUTHY_BOOTSTRAP_USER_SUBJECT", "bootstrap-admin"), email); err != nil {
				return fmt.Errorf("bind bootstrap recovery email: %w", err)
			}
		} else if os.Getenv("GOAUTHY_BOOTSTRAP_USER_PASSWORD_PHC_FILE") != "" {
			return errors.New("GOAUTHY_BOOTSTRAP_USER_EMAIL is required for an enabled bootstrap user when password recovery is enabled")
		}
	}
	if _, err := oidc.EnsureSigningKey(ctx, db, keyring, issuer, time.Now()); err != nil {
		return err
	}
	rotationPeriod, err := signingKeyRotationPeriod(os.Getenv)
	if err != nil {
		return err
	}
	rotationWorker := oidc.SigningKeyRotationWorker{
		DB: db, Keyring: keyring, Issuer: issuer, TickInterval: oidc.JWKSCacheMaxAge, RotationPeriod: rotationPeriod,
		OnError: func(err error) { slog.Error("signing key rotation failed", "error", err) },
	}
	rewrapWorker, err := newMasterKeyRewrapWorker(db, keyring, issuer)
	if err != nil {
		return fmt.Errorf("configure master-key rewrap worker: %w", err)
	}
	rewrapWorker.onError = func(err error) { slog.Error("master-key rewrap failed", "error", err) }
	eventStore, err := eventlog.NewStore(db)
	if err != nil {
		return err
	}
	apiKeyStore.OnAuthFailure = newAPIKeyAuthFailureHandler(ctx, db, time.Now, slog.Default(), registry)
	eventRetention, err := eventRetentionFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	notifications, err := newNotificationRuntime(ctx, db, notificationConfig)
	if err != nil {
		return fmt.Errorf("configure event notification worker: %w", err)
	}
	backups, err := newScheduledBackupRuntime(ctx, backupConfig)
	if err != nil {
		return err
	}
	defer func() {
		if err := closeWithin(backups.Close, backupShutdownTimeout); err != nil {
			slog.Error("backup object-store client shutdown failed", "error", err)
		}
	}()
	workerCtx, cancelWorker := context.WithCancel(ctx)
	var workers sync.WaitGroup
	if backups != nil {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if err := backups.Run(workerCtx, db); err != nil && workerCtx.Err() == nil {
				slog.Error("scheduled backup worker stopped", "error", err)
			}
		}()
	}

	if generatedBootstrap.artifact != "" {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runGeneratedBootstrapPurge(workerCtx, apiKeyStore, keyring, generatedBootstrap, masterKeyDir, func(err error) { slog.Error("generated bootstrap purge failed", "error", err) })
		}()
	}
	if notifications != nil {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runNotifications(workerCtx, notifications, time.Now, func(err error) { logWorkerFailure("notifications", "step", err) })
		}()
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		if err := runEventCleanup(workerCtx, eventStore, eventCleanupInterval, eventRetention, time.Now, func(err error) {
			logWorkerFailure("event_cleanup", "cleanup", err)
		}); err != nil {
			slog.Error("lifecycle event cleanup stopped", "error", err)
		}
	}()
	workers.Add(1)
	go func() {
		defer workers.Done()
		if err := runUserExpiry(workerCtx, identityStore, userExpiryConfig, time.Now, func(err error) {
			logWorkerFailure("account_expiry", "expiry", err)
		}); err != nil {
			slog.Error("account expiry worker stopped", "error", err)
		}
	}()
	workers.Add(1)
	go func() {
		defer workers.Done()
		if err := rotationWorker.Run(workerCtx); err != nil {
			slog.Error("signing key rotation stopped", "error", err)
		}
	}()
	if scimRuntime != nil {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if err := scimRuntime.Run(workerCtx, scimWorkerInterval, time.Now, func(err error) {
				logWorkerFailure("scim", "synchronization", err)
			}); err != nil {
				slog.Error("SCIM worker stopped", "error", err)
			}
		}()
	}
	if recoveryService != nil {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if err := runOpenRegistrationCleanup(workerCtx, identityStore, openRegistrationCleanupInterval, time.Now, func(err error) {
				slog.Error("open registration cleanup failed", "error", err)
			}); err != nil {
				slog.Error("open registration cleanup stopped", "error", err)
			}
		}()
	}
	if dcrAnonymous {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if err := runDCRAnonymousCleanup(workerCtx, db, dcrCleanupConfig, dcrAnonymousCleanupInterval, time.Now, func(err error) {
				slog.Error("anonymous dynamic client cleanup failed", "error", err)
			}); err != nil {
				slog.Error("anonymous dynamic client cleanup stopped", "error", err)
			}
		}()
	}
	housekeepingJobs := buildHousekeepingJobs(db, recoveryService, loginPolicyStore, keyring, emailOutbox, emailOutboxWake, passkeyConfig)
	if scheduler := housekeeping.New(housekeepingJobs, housekeepingErrorHandler); len(housekeepingJobs) > 0 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			scheduler.Run(workerCtx)
		}()
	}
	defer func() {
		if !cancelAndWait(cancelWorker, &workers, workerShutdownTimeout) {
			slog.Error("background workers exceeded shutdown budget")
		}
	}()
	// GA-CONFIG-001: the preflight already loaded and validated both deployment
	// secrets, so startup serves those values instead of re-reading the files
	// after the storage side effects above.
	hmacSecret, clientSecret := appConfig.HMACSecret, appConfig.ClientSecret
	defaultAudience, err := bootstrapDefaultAudience(os.Getenv)
	if err != nil {
		return err
	}
	var defaultAudiences map[string]string
	if defaultAudience != "" {
		defaultAudiences = map[string]string{clientID: defaultAudience}
	}
	postLogoutRedirectURIs, err := bootstrapPostLogoutRedirectURIs(os.Getenv)
	if err != nil {
		return err
	}
	bootstrapForceMFA, err := envBool(os.Getenv, "GOAUTHY_BOOTSTRAP_FORCE_MFA")
	if err != nil {
		return err
	}
	if err := validateBootstrapPasskeyConfig(bootstrapForceMFA, passkeyConfig); err != nil {
		return err
	}
	idleTimeout, err := browserSessionIdleTimeout(os.Getenv)
	if err != nil {
		return err
	}
	clientCredentialsTokenLifetime, err := clientCredentialsTokenLifetime(os.Getenv)
	if err != nil {
		return err
	}
	clientCredentialsMapSub, err := envBool(os.Getenv, "GOAUTHY_CLIENT_CREDENTIALS_MAP_SUB")
	if err != nil {
		return err
	}
	backchannelURI, allowPrivateBackchannel, allowHTTPBackchannel, _, err := backchannelSettings(os.Getenv)
	if err != nil {
		return err
	}
	backchannelCAFile := os.Getenv("GOAUTHY_BOOTSTRAP_BACKCHANNEL_CA_FILE")
	if backchannelURI == "" && backchannelCAFile != "" {
		return errors.New("GOAUTHY_BOOTSTRAP_BACKCHANNEL_CA_FILE requires a back-channel logout URI")
	}
	var backchannelRootCAReloader *backchannel.RootCAReloader
	if backchannelCAFile != "" {
		backchannelRootCAReloader, err = backchannel.NewRootCAReloader(backchannelCAFile)
		if err != nil {
			return err
		}
	}
	trustedProxies, err := trustedProxiesFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	geoConfig, err := geoblockConfigFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	if err := validateGeoblockRuntime(geoConfig, trustedProxies); err != nil {
		return err
	}
	var geoReader *geoblock.MaxMindReader
	if geoConfig.MaxMindPath != "" {
		geoReader, err = geoblock.OpenMaxMind(geoConfig.MaxMindPath)
		if err != nil {
			return fmt.Errorf("open geoblock MaxMind database: %w", err)
		}
		defer func() { err = errors.Join(err, geoReader.Close()) }()
	}
	var locationLookup func(netip.Addr) (*string, error)
	if geoReader != nil {
		locationLookup = geoReader.Location
	}
	var passkeyService *passkey.Service
	if passkeyConfig != nil {
		passkeyConfig.SessionIdleTimeout = idleTimeout
		passkeyConfig.Keyring = keyring
		passkeyService, err = passkey.New(db, *passkeyConfig)
		if err != nil {
			return fmt.Errorf("configure passkeys: %w", err)
		}
	}
	connectionsResource, err := resourceFromEnv(os.Getenv, "GOAUTHY_CONNECTIONS_RESOURCE", allowedResources)
	if err != nil {
		return err
	}
	var expiredRecovery func(context.Context, string) error
	if recoveryService != nil {
		expiredRecovery = recoveryService.IssueForSubject
	}
	rfc9068ATJWT, err := rfc9068ATJWTFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	loginCollections := logincollection.NewStore(db)
	oauthServer, err := oauth.NewServerWithOIDC(ctx, db, hmacSecret,
		clientID, clientSecret,
		env("GOAUTHY_BOOTSTRAP_REDIRECT_URI", "http://localhost:5555/callback"),
		allowedResources,
		oauth.OIDCConfig{Issuer: issuer, RFC9068ATJWT: rfc9068ATJWT, UserTablePasswordAuthenticate: func(ctx context.Context, tableID, username, password string) (oauth.UserTablePasswordAuthentication, error) {
			definition, err := loginCollections.PublicDefinition(ctx, tableID)
			if err != nil || !definition.OIDCEnabled || definition.ForceMFA {
				return oauth.UserTablePasswordAuthentication{}, fosite.ErrNotFound
			}
			authenticated, err := loginCollections.Authenticate(ctx, tableID, username, password)
			if err != nil {
				return oauth.UserTablePasswordAuthentication{}, err
			}
			session, err := loginCollections.OIDCTableSession(ctx, tableID, authenticated.Token)
			if err != nil {
				return oauth.UserTablePasswordAuthentication{}, err
			}
			return oauth.UserTablePasswordAuthentication{UserID: session.UserID, SessionDigest: session.ID, AuthenticatedAt: session.CreatedAt}, nil
		}, PasswordUsers: identityStore, PasswordPolicy: loginPolicyStore, PasswordExpired: expiredRecovery, ManagedClients: managedClients, DefaultAudiences: defaultAudiences, CIMDDangerAllowUnvalidatedResource: cimdDangerAllowUnvalidatedResource, LoadSigningKey: func(ctx context.Context) (oidc.SigningKey, error) {
			return oidc.LoadActiveSigningKey(ctx, db, keyring, issuer)
		}, LoadVerificationKeys: func(ctx context.Context) ([]jose.JSONWebKey, error) {
			return oidc.LoadJWKSKeys(ctx, db, time.Now().UTC())
		}, ValidateSubject: identityStore.ValidateSubject, ResolveProfile: func(ctx context.Context, subject string) (oidc.ProfileClaims, error) {
			profile, err := identityStore.ProfileClaimsBySubject(ctx, subject)
			if err != nil {
				return oidc.ProfileClaims{}, err
			}
			return oidcProfileClaims(profile, userValuesPolicy.PreferredUsername.EmailFallback()), nil
		}, ResolvePrincipal: func(ctx context.Context, subject string) (oauth.PrincipalClaims, error) {
			principal, err := rbacStore.ResolvePrincipal(ctx, subject)
			if err != nil {
				if errors.Is(err, rbac.ErrInactiveSubject) {
					return oauth.PrincipalClaims{}, identity.ErrInactiveSubject
				}
				return oauth.PrincipalClaims{}, err
			}
			claims := oauth.PrincipalClaims{Roles: make([]string, len(principal.Roles)), Groups: make([]string, len(principal.Groups)), Revision: principal.Revision}
			for i, role := range principal.Roles {
				claims.Roles[i] = role.Name
			}
			for i, group := range principal.Groups {
				claims.Groups[i] = group.Name
			}
			return claims, nil
		}, ForwardAuthEnabled: forwardAuthHeaders, ResolveForwardAuthProfile: func(ctx context.Context, subject string) (oauth.ForwardAuthProfile, error) {
			profile, err := identityStore.AccountProfileBySubject(ctx, subject)
			if err != nil {
				return oauth.ForwardAuthProfile{}, err
			}
			return oauth.ForwardAuthProfile{Email: profile.Email, EmailVerified: profile.EmailVerified, PreferredUsername: profile.PreferredUsername, GivenName: profile.GivenName, FamilyName: profile.FamilyName}, nil
		}, ResolveForwardAuthPasskeyEnrollment: forwardAuthPasskeyEnrollment(passkeyService), ResolveCustomClaims: claimsStore.Resolve, BootstrapClientScopes: claimsStore.BootstrapClientScopes, ResolveClientCredentialsClaims: claimsStore.BootstrapClientCredentialsClaims, DCRTables: dcrTables, DCRAllowedResources: dcrResources, DynamicClientScopePolicy: dynamicClientScopePolicy, CustomScopeExists: claimsStore.ScopeExists, ClientGroupPolicy: func(ctx context.Context, requestedClientID string) (oauth.ClientGroupPolicy, error) {
			if requestedClientID != clientID {
				return oauth.ClientGroupPolicy{}, nil
			}
			policy, err := rbacStore.GetBootstrapClientLoginRestriction(ctx, requestedClientID)
			if err != nil {
				return oauth.ClientGroupPolicy{}, err
			}
			prefix := ""
			if policy.RestrictGroupPrefix != nil {
				prefix = *policy.RestrictGroupPrefix
			}
			return oauth.ClientGroupPolicy{Managed: true, Prefix: prefix, Revision: policy.Revision}, nil
		}, BrowserSessionIdleTimeout: idleTimeout, ClientCredentialsTokenLifespan: clientCredentialsTokenLifetime, ClientCredentialsMapSub: clientCredentialsMapSub, BootstrapForceMFA: bootstrapForceMFA, ConnectionUseResource: connectionsResource, RFC8252LoopbackRedirects: loopbackRedirects, CIMD: cimdResolver, CIMDPolicy: cimdPolicy,
			BackChannelLogoutURI: backchannelURI, BackChannelLogoutAllowPrivate: allowPrivateBackchannel, BackChannelLogoutAllowHTTP: allowHTTPBackchannel},
	)
	if err != nil {
		return err
	}
	consentClients, err := consentClientsFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	if err := oauthServer.SetConsentClients(consentClients); err != nil {
		return fmt.Errorf("configure consent clients: %w", err)
	}
	ldapCfg, err := ldapConfigFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	if ldapCfg != nil {
		ldapCloser, err := startLDAP(ctx, ldapCfg, identityStore, rbacStore, oauthServer, db)
		if err != nil {
			return fmt.Errorf("start LDAP directory: %w", err)
		}
		defer func() { _ = ldapCloser.Close() }()
	}
	var pamHandler *pamhttp.Handler
	if pamTokenPath := os.Getenv("GOAUTHY_PAM_TOKEN_FILE"); pamTokenPath != "" {
		pamToken, err := securefile.Read(pamTokenPath, 4096)
		if err != nil {
			return fmt.Errorf("read PAM token: %w", err)
		}
		var nssToken string
		if nssTokenPath := os.Getenv("GOAUTHY_NSS_TOKEN_FILE"); nssTokenPath != "" {
			data, readErr := os.ReadFile(nssTokenPath)
			if readErr != nil {
				return fmt.Errorf("read NSS token: %w", readErr)
			}
			nssToken = strings.TrimSpace(string(data))
		}
		pamHandler, err = pamhttp.New(strings.TrimSpace(string(pamToken)), nssToken, identityStore, rbacStore, db)
		if err != nil {
			return fmt.Errorf("configure PAM endpoint: %w", err)
		}
	}
	tokenEvents, tokenEventLevel, err := tokenIssuedConfigFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	if tokenEvents {
		oauthServer.SetTokenIssuedStatement(func(ctx context.Context, flow, clientID, subject, email string) (rhiza.SQLStatement, bool, error) {
			return recordTokenIssuedStatement(ctx, identityStore, tokenEventLevel, flow, clientID, subject, email)
		})
	}
	// GA-FED-005: delivery is started for every configuration. Deliveries are
	// enqueued for any client with a registered logout URI, so an unset bootstrap
	// logout URI does not mean an empty queue, and an empty queue is a no-op.
	// backchannelURI above only seeds the bootstrap client.
	if err := startBackchannelDelivery(workerCtx, &workers, os.Getenv, db, issuer, backend.nodeID, backchannelRootCAReloader, func(ctx context.Context) (oidc.SigningKey, error) {
		return oidc.LoadActiveSigningKey(ctx, db, keyring, issuer)
	}); err != nil {
		return err
	}
	browserStore, err := browser.NewStore(db, idleTimeout)
	if err != nil {
		return err
	}
	browserAdmin := browserAdministrator(rbacStore, browserStore, identityStore, issuer, bootstrapForceMFA)
	kvStore, err := kv.NewStore(db, keyring)
	if err != nil {
		return fmt.Errorf("configure KV store: %w", err)
	}
	kvHandler := kv.NewHandler(kvStore, browserAdmin)
	apiKeyHandler := apikey.NewHandler(apiKeyStore, apiKeyBrowserAdmin(browserAdmin))
	var retirementHandler *masterkeyretirement.Handler
	if managedHA {
		retirementHandler = masterkeyretirement.NewDynamicHandler(db, apiKeyStore, backend.membership)
	} else {
		retirementHandler = masterkeyretirement.NewHandler(db, apiKeyStore, retirementMembers)
	}
	clientLogoStore, err := branding.NewClientLogoStore(db)
	if err != nil {
		return fmt.Errorf("configure client logo store: %w", err)
	}
	clientLogoHandler, err := branding.NewClientLogoHandler(clientLogoStore, apiKeyStore, browserAdmin)
	if err != nil {
		return fmt.Errorf("configure client logo handler: %w", err)
	}
	providerLogoStore, err := branding.NewProviderLogoStore(db)
	if err != nil {
		return fmt.Errorf("configure provider logo store: %w", err)
	}
	providerLogoHandler, err := branding.NewProviderLogoHandler(providerLogoStore, apiKeyStore, browserAdmin)
	if err != nil {
		return fmt.Errorf("configure provider logo handler: %w", err)
	}
	providerRegistryStore, err := upstreamprovider.NewRegistryStore(db, keyring)
	if err != nil {
		return fmt.Errorf("configure provider registry store: %w", err)
	}
	providerRegistryHandler, err := upstreamprovider.NewRegistryHandler(providerRegistryStore, apiKeyStore, browserAdmin)
	if err != nil {
		return fmt.Errorf("configure provider registry handler: %w", err)
	}

	themeStore, err := branding.NewThemeStore(db)
	if err != nil {
		return fmt.Errorf("configure theme store: %w", err)
	}
	themeHandler, err := branding.NewThemeHandler(themeStore, apiKeyStore, browserAdmin, func(ctx context.Context, id string) error {
		if id == clientID {
			return nil
		}
		_, err := managedClients.GetWithGuard(ctx, id, func() (string, []any) { return "1", nil })
		if !errors.Is(err, clients.ErrNotFound) || dynamicClientStore == nil {
			return err
		}
		_, err = dynamicClientStore.GetClient(ctx, id)
		if errors.Is(err, fosite.ErrNotFound) {
			return clients.ErrNotFound
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("configure theme handler: %w", err)
	}
	blacklistHandler := ipblacklist.NewAdminHandler(blacklistStore, apiKeyStore, browserAdmin)
	lockdownHandler := loginpolicy.NewLockdownHandler(lockdownStore, browserAdmin)
	adminRoutes := []admin.Route{
		{Label: "Manage users", Path: "/auth/v1/admin/users"},
		{Label: "Manage roles", Path: "/auth/v1/admin/roles"},
		{Label: "Manage groups", Path: "/auth/v1/admin/groups"},
		{Label: "Manage authentication collections", Path: "/auth/v1/admin/collections"},
		{Label: "Manage login providers", Path: "/auth/v1/admin/login-providers"},
		{Label: "Manage OAuth clients", Path: "/auth/v1/admin/clients"},
		{Label: "Roles", Path: "/auth/v1/roles"},
		{Label: "Groups", Path: "/auth/v1/groups"},
		{Label: "Scopes", Path: "/auth/v1/scopes"},
		{Label: "User attributes", Path: "/auth/v1/users/attr"},
		{Label: "Users", Path: "/auth/v1/users"},
		{Label: "API keys", Path: "/auth/v1/api_keys"},
		{Label: "Lockdown", Path: "/auth/v1/lockdown"},
	}
	if blacklistEnabled {
		adminRoutes = append(adminRoutes, admin.Route{Label: "IP blacklist", Path: "/auth/v1/blacklist"})
	}
	adminHandler, err := admin.NewIndexHandler(browserAdmin, adminRoutes...)
	if err != nil {
		return fmt.Errorf("configure admin index: %w", err)
	}
	adminHandler.SetIssuer(issuer)
	adminUI, err := admin.NewUI(browserAdmin)
	if err != nil {
		return fmt.Errorf("configure admin UI: %w", err)
	}
	adminUI.SetIssuer(issuer)
	commonBrand := func(ctx context.Context) (branding.Brand, error) {
		return themeStore.Brand(ctx, clientLogoStore, "")
	}
	clientBrand := func(ctx context.Context, clientID string) (branding.Brand, error) {
		return themeStore.Brand(ctx, clientLogoStore, clientID)
	}
	adminHandler.SetBrandResolver(commonBrand)
	adminUI.SetBrandResolver(commonBrand)
	if loginLocationSender != nil {
		loginLocationSender.SetThemeResolver(themeStore.GetGlobal)
	}
	adminUI.SetCSRFTokenProvider(adminCSRFTokenProvider(issuer))
	adminUI.SetThemeEditor(themeStore, clientLogoStore, apiKeyStore, adminCSRFTokenValue(issuer))
	emailTemplatesFile := os.Getenv("GOAUTHY_EMAIL_TEMPLATES_FILE")
	emailTemplates, tplErr := recovery.LoadEmailTemplates(emailTemplatesFile)
	if tplErr != nil && emailTemplatesFile != "" {
		return fmt.Errorf("load email templates: %w", tplErr)
	}
	if tplErr == nil {
		adminUI.SetTemplateProvider(&emailTemplateAdapter{templates: emailTemplates})
	}
	rbacHandler, err := rbac.NewHandler(rbacStore, browserStore, identityStore, issuer, clientID)
	if err != nil {
		return fmt.Errorf("configure RBAC handler: %w", err)
	}
	rbacHandler.SetBrandResolver(commonBrand)
	if err := rbacHandler.SetUserValuesPolicy(userValuesPolicy); err != nil {
		return fmt.Errorf("configure user values policy: %w", err)
	}
	rbacHandler.ConfigureAdminForceMFA(bootstrapForceMFA)
	if err := rbacHandler.BindClients(managedClients); err != nil {
		return fmt.Errorf("configure managed clients: %w", err)
	}
	rbacHandler.SetPasskeyService(passkeyService)
	rbacHandler.SetConsentGrants(oauthServer)
	if err := rbacHandler.BindAuthCollections(authcollection.NewStore(db)); err != nil {
		return fmt.Errorf("configure authentication collections: %w", err)
	}
	if err := rbacHandler.BindLoginCollections(loginCollections); err != nil {
		return fmt.Errorf("configure user tables: %w", err)
	}
	loginCollectionHandler, err := logincollection.NewHandler(loginCollections, issuer, func(r *http.Request) branding.Brand {
		return branding.ResolveOptional(r.Context(), commonBrand)
	})
	if err != nil {
		return fmt.Errorf("configure user table pages: %w", err)
	}
	loginCollectionHandler.SetPolicy(loginPolicyStore)
	if passkeyConfig != nil {
		if err := loginCollections.ConfigureWebAuthn(*passkeyConfig); err != nil {
			return fmt.Errorf("configure user table passkeys: %w", err)
		}
	}
	saasProviders, err := loadSaaSProviders(os.Getenv("GOAUTHY_SAAS_PROVIDERS_FILE"))
	if err != nil {
		return fmt.Errorf("configure SaaS providers: %w", err)
	}
	closeSaaSProviders := func() {
		for _, p := range saasProviders {
			if p.OAuth2 != nil {
				p.OAuth2.CloseConnections()
			}
			if p.GitHub != nil {
				p.GitHub.CloseConnections()
			}
		}
	}
	defer closeSaaSProviders()
	saasCatalog := make([]rbac.SaaSProviderInfo, 0, len(saasProviders))
	for id, provider := range saasProviders {
		saasCatalog = append(saasCatalog, rbac.SaaSProviderInfo{ID: id, Kind: provider.Kind, CallbackURI: provider.CallbackURI, Scopes: provider.Scopes})
	}
	if err := rbacHandler.BindSaaSProviders(saasCatalog); err != nil {
		return fmt.Errorf("configure SaaS provider catalog: %w", err)
	}
	providerStore, err := saas.NewProviderStore(db, keyring)
	if err != nil {
		return fmt.Errorf("configure SaaS provider store: %w", err)
	}
	defer providerStore.CloseConnections()
	registeredProviders, err := providerStore.List(ctx, func() (string, []any) { return "1", nil })
	if err != nil {
		return fmt.Errorf("inspect registered SaaS providers: %w", err)
	}
	for _, provider := range registeredProviders {
		if _, exists := saasProviders[provider.ID]; exists {
			return errors.New("SaaS provider ID is configured both in file and database")
		}
	}
	if err := rbacHandler.BindSaaSProviderStore(providerStore); err != nil {
		return fmt.Errorf("configure SaaS provider HTTP: %w", err)
	}
	saasCredentials, err := saas.NewCredentialStore(db, keyring)
	if err != nil {
		return fmt.Errorf("configure SaaS credential store: %w", err)
	}
	defer saasCredentials.CloseConnections()
	providerStore.OnPolicyChange = saasCredentials.InvalidateProviderConnections
	if err := rbacHandler.BindSaaSCredentials(saasCredentials); err != nil {
		return fmt.Errorf("configure SaaS credential HTTP: %w", err)
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		saas.RunProactiveRefreshWorker(workerCtx, saasCredentials, providerStore, 0)
	}()
	if err := oauthServer.PinBootstrapConnections(ctx, connectionsResource); err != nil {
		return fmt.Errorf("pin bootstrap connections policy: %w", err)
	}
	if connectionsResource != "" {
		if err := rbacHandler.BindConnectionUseResource(connectionsResource); err != nil {
			return fmt.Errorf("configure connection use resource: %w", err)
		}
	}
	if err := rbacHandler.BindConnectionUseAuthorizer(func(w http.ResponseWriter, r *http.Request) (string, string, func() (string, []any), bool) {
		return oauthServer.AuthorizeConnectionUseHTTP(w, r, connectionsResource)
	}); err != nil {
		return fmt.Errorf("configure connection use authorization: %w", err)
	}
	if err := rbacHandler.BindConnectionHandoffAuthorizer(func(r *http.Request) (string, string, func() (string, []any), error) {
		return oauthServer.AuthorizeConnectionHandoff(r, connectionsResource)
	}); err != nil {
		return fmt.Errorf("configure connection handoff authorization: %w", err)
	}
	if clientID := os.Getenv("GOAUTHY_CONNECTION_MANAGEMENT_CLIENT_ID"); clientID != "" {
		if err := rbacHandler.BindConnectionManagementAuthorizer(func(r *http.Request, scope string) (string, func() (string, []any), error) {
			return oauthServer.AuthorizeConnectionManagement(r, scope, connectionsResource, clientID)
		}); err != nil {
			return err
		}
		if target := os.Getenv("GOAUTHY_CONNECTION_MANAGEMENT_RETURN_URI"); target != "" {
			if err := rbacHandler.BindConnectionManagementReturnURI(target); err != nil {
				return err
			}
		}
	}
	if err := rbacHandler.BindConnectionResourceAuthorizer(func(r *http.Request, scope string) (string, func() (string, []any), error) {
		return oauthServer.AuthorizeUserResource(r, scope, connectionsResource)
	}); err != nil {
		return fmt.Errorf("configure connection resource authorization: %w", err)
	}
	if err := rbacHandler.BindConnectionSecretAuthorizer(func(r *http.Request, scope string) (string, string, func() (string, []any), error) {
		return oauthServer.AuthorizeUserResourceClient(r, scope, connectionsResource)
	}); err != nil {
		return fmt.Errorf("configure connection secret authorization: %w", err)
	}
	providersResource, err := resourceFromEnv(os.Getenv, "GOAUTHY_PROVIDERS_RESOURCE", allowedResources)
	if err != nil {
		return err
	}
	if err := rbacHandler.BindProviderResourceAuthorizer(func(r *http.Request, scope string) (string, func() (string, []any), error) {
		return oauthServer.AuthorizeUserResource(r, scope, providersResource)
	}); err != nil {
		return fmt.Errorf("configure provider resource authorization: %w", err)
	}
	userListThreshold, err := userListThresholdFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	if err := rbacHandler.SetUserListThreshold(userListThreshold); err != nil {
		return fmt.Errorf("configure user list: %w", err)
	}
	if recoveryService != nil {
		if err := rbacHandler.BindUserCreation(recoveryService, passwordNewExpiry); err != nil {
			return fmt.Errorf("configure user creation: %w", err)
		}
	}
	rbacHandler.OnUserUpdated = func(ctx context.Context, result identity.UserUpdateResult) {
		if scimRuntime != nil {
			scimRuntime.Wake()
		}
		if recoveryService != nil {
			recoveryService.NotifyUserUpdate(ctx, result)
		}
	}
	claimsHandler, err := claims.NewHandler(claimsStore, browserStore, identityStore, issuer, clientID)
	if err != nil {
		return fmt.Errorf("configure claims handler: %w", err)
	}
	claimsHandler.ConfigureAdminForceMFA(bootstrapForceMFA)
	rewrapWorker.attachPasskey(passkeyService)
	var retirementWorker *masterKeyRetirementWorker
	if managedHA {
		retirementWorker, err = newDynamicMasterKeyRetirementWorker(db, keyring, issuer, backend.membership, bootID, passkeyService)
	} else {
		retirementWorker, err = newMasterKeyRetirementWorker(db, keyring, issuer, rhizaConfig.NodeID, bootID, passkeyService)
	}
	if err != nil {
		return fmt.Errorf("configure master-key retirement worker: %w", err)
	}
	retirementWorker.onError = func(err error) { slog.Error("master-key retirement attestation failed", "error", err) }
	statusCtx, cancelStatus := context.WithTimeout(workerCtx, 10*time.Second)
	logMasterKeyStatus(statusCtx, db, keyring, issuer, passkeyService, time.Now().UTC())
	cancelStatus()
	workers.Add(1)
	go func() {
		defer workers.Done()
		if err := rewrapWorker.Run(workerCtx); err != nil {
			slog.Error("master-key rewrap worker stopped", "error", err)
		}
	}()
	workers.Add(1)
	go func() {
		defer workers.Done()
		if err := retirementWorker.Run(workerCtx); err != nil {
			slog.Error("master-key retirement worker stopped", "error", err)
		}
	}()
	var accountHandler *account.Handler
	if passkeyService != nil {
		accountHandler, err = account.NewWithPasskeys(issuer, browserStore, identityStore, passwordRules, passkeyService)
	} else {
		accountHandler, err = account.New(issuer, browserStore, identityStore, passwordRules)
	}
	if err != nil {
		return fmt.Errorf("configure account handler: %w", err)
	}
	accountHandler.ConfigurePasskeyAdministrators(apiKeyStore, rbacStore.IsAdmin)
	accountHandler.ConfigureAdminForceMFA(bootstrapForceMFA)
	accountHandler.ConfigureSelfDelete(selfDeleteEnabled)
	accountHandler.SetBrandResolver(commonBrand)
	deviceStore := device.NewStore(db)
	if err := rbacHandler.BindDeviceSessions(deviceStore); err != nil {
		return fmt.Errorf("configure account devices: %w", err)
	}
	deviceHandler, err := device.NewHandler(deviceStore, issuer, oauthServer.AuthenticateDeviceClient, deviceSessionSubject(browserStore, issuer, bootstrapForceMFA))
	if err != nil {
		return fmt.Errorf("configure device handler: %w", err)
	}
	deviceHandler.SetBrandResolver(commonBrand)
	deviceHandler.SetClientBrandResolver(clientBrand)
	loginHandler, err := login.New(issuer, browserStore, identityStore, oauthServer)
	if err != nil {
		return err
	}
	if err := loginCollectionHandler.ConfigureOIDCAuthorization(oauthServer, loginCollections); err != nil {
		return fmt.Errorf("configure user table authorization: %w", err)
	}
	loginHandler.SetUserTableAuthorization(loginCollectionHandler.StartOIDCAuthorization)
	loginHandler.SetPolicy(loginPolicyStore)
	loginHandler.SetClientNameResolver(func(ctx context.Context, id string) (string, error) {
		managed, err := managedClients.GetWithGuard(ctx, id, func() (string, []any) { return "1", nil })
		if err == nil {
			if managed.Name != nil {
				return strings.TrimSpace(*managed.Name), nil
			}
			return "", nil
		}
		if !errors.Is(err, clients.ErrNotFound) {
			return "", err
		}
		if dynamicClientStore != nil {
			name, err := dynamicClientStore.GetClientName(ctx, id)
			if err == nil {
				return name, nil
			}
			if !errors.Is(err, fosite.ErrNotFound) {
				return "", err
			}
		}
		if cimdResolver != nil {
			meta, cimdErr := cimdResolver.Lookup(ctx, id)
			if cimdErr == nil {
				return strings.TrimSpace(meta.Name), nil
			}
			if !errors.Is(cimdErr, cimd.ErrNotFound) {
				return "", cimdErr
			}
		}
		return "", nil
	})
	loginHandler.SetOnPasswordExpired(expiredRecovery)
	if passkeyService != nil {
		loginHandler.SetPasskeyService(passkeyService)
	}
	if len(trustedProxies) > 0 {
		loginHandler.SetTrustedProxies(trustedProxies)
	}
	loginHandler.SetLockdownStore(lockdownStore)
	loginHandler.SetApprovalForceMFA(bootstrapForceMFA)
	loginHandler.SetRecoveryPages(recoveryService != nil, recoveryService != nil && openRegistration.Enabled)
	deviceHandler.SetReauthentication(loginHandler.DeviceReviewReauthentication)
	if err := loginHandler.SetUserValuesPolicy(userValuesPolicy); err != nil {
		return fmt.Errorf("configure login user values policy: %w", err)
	}
	if err := oauthServer.SetUserValuesPolicy(userValuesPolicy, identityStore.NeedsProfileUpdate); err != nil {
		return fmt.Errorf("configure oauth user values policy: %w", err)
	}
	if loginLocationSender == nil && os.Getenv("GOAUTHY_SMTP_HOST") != "" {
		loginLocationSender, err = smtpSenderFromEnv(os.Getenv)
		if err != nil {
			return err
		}
		loginLocationSender.SetThemeResolver(themeStore.GetGlobal)
		if emailOutbox == nil {
			var outboxErr error
			emailOutboxWake = make(chan struct{}, 1)
			emailOutbox, outboxErr = recovery.NewEmailOutbox(db, recovery.SMTPSendFunc(loginLocationSender), recovery.WithEnvelopeKeyring(keyring), recovery.WithWake(emailOutboxWake))
			if outboxErr != nil {
				return fmt.Errorf("configure email outbox: %w", outboxErr)
			}
		}
		loginLocationSender.OnDeliveryFailure = newEmailDeliveryFailureHandler(ctx, db, emailOutbox)
	}
	emailSubjectPrefix, prefixConfigured := os.LookupEnv("GOAUTHY_EMAIL_SUB_PREFIX")
	if !prefixConfigured {
		emailSubjectPrefix = "GoAuthy IAM"
	}
	if strings.ContainsAny(emailSubjectPrefix, "\r\n") {
		return errors.New("GOAUTHY_EMAIL_SUB_PREFIX must not contain line breaks")
	}
	notifyLoginLocation := func(r *http.Request, subject, browserID, ip, userAgent string) error {
		lookup := func(address netip.Addr) (*string, error) {
			return geoblock.RequestLocation(r, geoConfig.Header, trustedProxies, address, locationLookup)
		}
		return loginLocationObserver(db, identityStore, keyring, loginLocationSender, issuer, emailSubjectPrefix, lookup)(r.Context(), subject, browserID, ip, userAgent)
	}
	browserIDPolicy, err := browserIDPolicyFromEnv(os.Getenv, issuer)
	if err != nil {
		return err
	}
	issuerURL, _ := url.Parse(issuer)
	issuerBasePath := strings.TrimRight(issuerURL.Path, "/")
	loginHandler.SetThemeURLResolver(func(ctx context.Context, id string) (string, error) {
		stylesheet, err := themeStore.StylesheetURL(ctx, id)
		if err != nil || stylesheet == "" || issuerBasePath == "" {
			return stylesheet, err
		}
		return issuerBasePath + stylesheet, nil
	})
	loginHandler.SetLoginBrandingResolver(func(ctx context.Context, id string) (login.LoginBranding, error) {
		var theme branding.Theme
		var err error
		if id == "" {
			theme, err = themeStore.GetGlobal(ctx)
		} else {
			theme, err = themeStore.GetFallback(ctx, id)
		}
		if err != nil {
			return login.LoginBranding{}, err
		}
		brand, err := themeStore.Brand(ctx, clientLogoStore, id)
		if err != nil {
			return login.LoginBranding{}, err
		}
		result := login.LoginBranding{Name: brand.Name}
		if theme.Login != nil {
			result.English, result.Korean = theme.Login.CopyFor("en"), theme.Login.CopyFor("ko")
			result.Screens = theme.Login.Screens
		}
		if brand.LogoURL != "" {
			result.LogoURL = issuerBasePath + brand.LogoURL
		}
		if brand.LogoDarkURL != "" {
			result.LogoDarkURL = issuerBasePath + brand.LogoDarkURL
		}
		if brand.FaviconURL != "" {
			result.FaviconURL = issuerBasePath + brand.FaviconURL
		}
		return result, nil
	})
	loginHandler.SetBrowserIDPolicy(browserIDPolicy)
	loginHandler.SetLoginLocationObserver(notifyLoginLocation)
	var otpHandler *recovery.OTPHandler
	otpEnabled, err := envBool(os.Getenv, "GOAUTHY_EMAIL_OTP_ENABLED")
	if err != nil {
		return err
	}
	if otpEnabled {
		if recoveryService == nil || loginLocationSender == nil {
			return errors.New("GOAUTHY_EMAIL_OTP_ENABLED=true requires GOAUTHY_PASSWORD_RECOVERY_ENABLED=true and GOAUTHY_SMTP_HOST")
		}
		otpService, otpErr := recovery.NewOTPService(db)
		if otpErr != nil {
			return fmt.Errorf("configure email OTP: %w", otpErr)
		}
		interactStore := recovery.NewOTPInteractionStore(db)
		otpHandler = recovery.NewOTPHandler(otpService, loginLocationSender, true, interactStore)
		loginHandler.SetOTPHandler(otpHandler)
		loginCollections.ConfigureEmailOTP(otpHandler)
	}
	oauthServer.SetPasswordLoginObserver(passwordLoginLocationObserver(issuer, browserIDPolicy, notifyLoginLocation))
	upstreamRuntime, err := upstreamHandlerFromEnv(os.Getenv, db, keyring, issuer, loginHandler, accountHandler, identityStore)
	if err != nil {
		return err
	}
	loginHandler.SetUpstreamProviderCatalog(func(ctx context.Context) ([]login.UpstreamProvider, error) {
		return loginProviderCatalog(ctx, providerRegistryStore, providerLogoStore, upstreamRuntime, issuer)
	})
	// Build static provider ID set for the dynamic dispatcher.
	var staticIDs []string
	var staticLinkStart http.Handler
	var localHooks upstreamprovider.LocalLoginHooks
	var linkHooks upstreamprovider.LinkHooks
	if upstreamRuntime != nil {
		staticIDs = upstreamRuntime.providerIDs()
		staticLinkStart = upstreamRuntime.handler.LinkStartHandler()
		localHooks = upstreamRuntime.localHooks
		linkHooks = upstreamRuntime.linkHooks
	} else {
		localHooks = upstreamprovider.LocalLoginHooks{
			AccountLoginURL:      strings.TrimRight(issuer, "/") + "/account/login",
			Prepare:              loginHandler.PrepareExternalAuthentication,
			AuthenticationPrompt: loginHandler.ExternalAuthenticationPrompt,
			Current:              loginHandler.CurrentExternalInitSession,
			Resolve: func(ctx context.Context, external upstreamprovider.SubjectResult) (string, error) {
				subject, found, err := identityStore.FindExternalLink(ctx, external)
				if err != nil || !found {
					return "", errors.New("upstream identity unavailable")
				}
				return subject, nil
			},
			ResolveVerified: (&FederatedIdentityResolver{IdentityStore: identityStore}).resolveVerified,
			Complete: func(w http.ResponseWriter, r *http.Request, token, interaction, subject string, upstream *upstreamprovider.OIDCSession) {
				var binding *browser.UpstreamSessionBinding
				if upstream != nil {
					binding = &browser.UpstreamSessionBinding{Issuer: upstream.Issuer, ClientID: upstream.ClientID, Subject: upstream.Subject, SessionID: upstream.SessionID, MFAPassed: upstream.MFAPassed, AuthenticationTime: upstream.AuthenticationTime}
				}
				loginHandler.CompleteUpstreamAuthentication(w, r, token, interaction, subject, binding)
			},
		}
		linkHooks = upstreamprovider.LinkHooks{
			Current: accountHandler.CurrentExternalLinkSession,
			Link: func(ctx context.Context, session upstreamprovider.LinkSession, external upstreamprovider.SubjectResult, now time.Time) (upstreamprovider.LinkDecision, error) {
				return accountHandler.LinkExternalWithSession(ctx, session, external, now)
			},
		}
	}
	dynamicRhizaStore, err := upstreamprovider.NewRhizaStore(db, keyring)
	if err != nil {
		return fmt.Errorf("configure upstream transaction store: %w", err)
	}
	dynamicDispatcher := newDynamicUpstreamDispatcher(issuer,
		providerRegistryStore, dynamicRhizaStore, staticIDs, staticLinkStart,
		localHooks, linkHooks,
		oauthServer.RevokeUpstreamSessions,
	)
	userTableOIDCProviders := &userTableOIDCProviderSource{registry: providerRegistryStore, logos: providerLogoStore, runtime: upstreamRuntime, issuer: issuer}
	if err := loginCollectionHandler.ConfigureOIDC(userTableOIDCProviders, dynamicRhizaStore, nil); err != nil {
		return fmt.Errorf("configure user table OIDC: %w", err)
	}
	rbacHandler.SetLoginCollectionProviderCatalog(userTableOIDCProviders.ListProviders)
	if upstreamRuntime != nil {
		if err := accountHandler.ConfigureExternalLinks(upstreamRuntime.handler.LinkStartHandler(), upstreamRuntime.providerIDs()); err != nil {
			return fmt.Errorf("configure upstream account links: %w", err)
		}
	}
	if err := accountHandler.ConfigureDynamicExternalLinks(dynamicDispatcher.linkStartHandler(), dynamicDispatcher.exists); err != nil {
		return fmt.Errorf("configure dynamic upstream account links: %w", err)
	}
	resolveLogoutClient := func(ctx context.Context, id string) (logout.Client, bool, error) {
		if id == clientID {
			return logout.Client{}, false, nil
		}
		registered, resolveErr := managedClients.GetClient(ctx, id)
		if resolveErr == nil {
			return logout.Client{ID: registered.GetID()}, true, nil
		}
		if !errors.Is(resolveErr, fosite.ErrNotFound) {
			return logout.Client{}, false, resolveErr
		}
		if dynamicClientStore == nil {
			return logout.Client{}, false, nil
		}
		registered, resolveErr = dynamicClientStore.GetClient(ctx, id)
		if errors.Is(resolveErr, fosite.ErrNotFound) {
			return logout.Client{}, false, nil
		}
		if resolveErr != nil {
			return logout.Client{}, false, resolveErr
		}
		return logout.Client{ID: registered.GetID()}, true, nil
	}
	logoutHandler, err := logout.NewHandler(issuer, db, browserStore, oauthServer, []logout.Client{{ID: clientID, PostLogoutRedirectURIs: postLogoutRedirectURIs}}, resolveLogoutClient)
	if err != nil {
		return err
	}
	logoutHandler.SetBrandResolver(commonBrand)
	logoutHandler.SetClientBrandResolver(clientBrand)
	fedcmRuntime, err := fedcmRuntimeFromEnv(os.Getenv, db, keyring, issuer, browserStore, identityStore, func(ctx context.Context, id string) (bool, error) {
		managed, err := managedClients.GetWithGuard(ctx, id, func() (string, []any) { return "1", nil })
		if errors.Is(err, clients.ErrNotFound) {
			return true, nil
		}
		return err == nil && managed.UserTableID == oauth.AdminUserTableID, err
	})
	if err != nil {
		return err
	}
	var fedcmLanding http.Handler
	if fedcmRuntime != nil {
		if err := validateFedCMLandingPath(fedcmRuntime.loginURL); err != nil {
			return err
		}
		if bootstrapForceMFA {
			return errors.New("FedCM cannot be enabled while bootstrap forced-MFA is active without a passkey landing")
		}
		fedcmLanding = http.HandlerFunc(loginHandler.FedCMLanding)
		if err := fedcmRuntime.enableBrowserCookies(loginHandler, logoutHandler); err != nil {
			return fmt.Errorf("enable FedCM browser cookies: %w", err)
		}
	}
	handler := newHandlerWithReadinessCheck(backend.ready, func(ok bool) {
		if registry != nil {
			registry.DBReadiness(ok)
		}
	}, func(ctx context.Context) error {
		if managedHA {
			return storage.CheckDCRSoftwareStatementTrustForMembership(ctx, db, softwareStatementDigest, storage.MembershipProviderFunc(backend.managed.ReadinessMembership))
		}
		return storage.CheckDCRSoftwareStatementTrust(ctx, db, softwareStatementDigest, retirementMembers)
	})
	handler.Handle("GET /{$}", http.HandlerFunc(accountHandler.Home))
	if favicon == nil {
		handler.Handle("GET /favicon.ico", branding.FaviconHandler(clientLogoStore))
	} else {
		handler.Handle("GET /favicon.ico", branding.Handler(favicon))
	}
	mountWebIDRoutes(handler, webIDEnabled, webIDHandler)
	discoveryOptions := oidc.DiscoveryOptions{PasswordGrantEnabled: identityStore != nil, RegistrationEnabled: registrationHandler != nil, ClientIDMetadataDocumentSupported: cimdResolver != nil}
	handler.Handle("GET /.well-known/oauth-authorization-server", oidc.DiscoveryHandlerWithOptions(issuer, discoveryOptions))
	if issuerURL, parseErr := url.Parse(issuer); parseErr == nil && issuerURL.Path != "" {
		handler.Handle("GET /.well-known/oauth-authorization-server"+issuerURL.Path, oidc.DiscoveryHandlerWithOptions(issuer, discoveryOptions))
	}
	handler.Handle("GET /.well-known/openid-configuration", oidc.OpenIDDiscoveryHandlerWithOptions(issuer, discoveryOptions))
	handler.Handle("GET /oidc/jwks.json", oidc.JWKSHandler(db, keyring, issuer))
	handler.Handle("POST /oidc/token", oauthServer.TokenHandler())
	handler.Handle("POST /oidc/introspect", oauthServer.IntrospectionHandler())
	handler.Handle("GET /oidc/client-configuration", oauthServer.ClientConfigurationHandler())
	handler.Handle("POST /oidc/revoke", oauthServer.RevocationHandler())
	handler.Handle("GET /oidc/userinfo", oauthServer.UserInfoHandler())
	handler.Handle("POST /oidc/userinfo", oauthServer.UserInfoHandler())
	handler.Handle("GET /oidc/forward_auth", oauthServer.ForwardAuthHandler())
	handler.Handle("GET /oidc/logout", logoutHandler)
	handler.Handle("POST /oidc/logout", logoutHandler)
	if registrationHandler != nil {
		mountDCRRoutes(handler, registrationHandler)
	}
	mountDeviceRoutes(handler, deviceHandler)
	accountLogin := loginHandler.AccountLoginHandler(bootstrapForceMFA)
	handler.Handle("GET /account/login", accountLogin)
	handler.Handle("POST /account/login", accountLogin)
	deviceLogin := loginHandler.DeviceLoginHandler(bootstrapForceMFA)
	handler.Handle("GET /oidc/device/login", deviceLogin)
	handler.Handle("POST /oidc/device/login", deviceLogin)
	connectionLogin := loginHandler.ConnectionHandoffLoginHandler(bootstrapForceMFA)
	handler.Handle("GET /account/connection-login", connectionLogin)
	handler.Handle("POST /account/connection-login", connectionLogin)
	handler.HandleFunc("GET /oidc/authorize", loginHandler.Authorize)
	if fedcmRuntime != nil && fedcmRuntime.loginURL == "/auth/login" {
		handler.HandleFunc("POST /auth/login", fedCMAwareLogin(fedcmLanding, loginHandler.Login))
	} else {
		handler.HandleFunc("POST /auth/login", loginHandler.Login)
	}
	handler.HandleFunc("GET /auth/profile", loginHandler.Profile)
	handler.HandleFunc("POST /auth/profile", loginHandler.Profile)
	handler.HandleFunc("GET /auth/consent", loginHandler.Consent)
	handler.HandleFunc("POST /auth/consent", loginHandler.Consent)
	if pamHandler != nil {
		handler.Handle("GET /pam/preflight", pamHandler)
		handler.Handle("POST /pam/login", pamHandler)
		handler.Handle("POST /pam/getent", pamHandler)
	}
	if fedcmRuntime != nil {
		handler.Handle(fedcm.ManifestPath, fedcmRuntime.handler)
		handler.Handle(fedcm.ConfigPath, fedcmRuntime.handler)
		handler.Handle(fedcm.AccountsPath, fedcmRuntime.handler)
		handler.Handle(fedcm.ClientMetadataPath, fedcmRuntime.handler)
		handler.Handle(fedcm.AssertionPath, fedcmRuntime.handler)
		handler.Handle(fedcm.StatusPath, fedcmRuntime.handler)
		handler.Handle("GET "+fedcmRuntime.loginURL, fedcmLanding)
		if fedcmRuntime.loginURL != "/auth/login" {
			handler.Handle("POST "+fedcmRuntime.loginURL, fedcmLanding)
		}
	}
	mountUpstreamRoutes(handler, upstreamRuntime, accountHandler, oauthServer.RevokeUpstreamSessions, loginCollectionHandler.OIDCCallbackOr)
	// When static upstream is present the static mount already registers the
	// POST/DELETE link routes; pass nil to avoid a ServeMux duplicate-pattern
	// panic.  The accountHandler is already wired via ConfigureDynamicExternalLinks
	// so dynamic provider IDs still resolve through StartExternalLink/UnlinkExternal.
	dynamicLinkAccount := accountHandler
	if upstreamRuntime != nil {
		dynamicLinkAccount = nil
	}
	mountDynamicUpstreamRoutes(handler, dynamicDispatcher, dynamicLinkAccount, loginCollectionHandler.OIDCCallbackOr)
	if passkeyService != nil {
		handler.HandleFunc("POST /auth/v1/users/webauthn_start", loginHandler.WebAuthnStart)
		handler.HandleFunc("POST /auth/v1/users/webauthn_finish", loginHandler.WebAuthnFinish)
		handler.HandleFunc("GET /auth/v1/users/{subject}/webauthn", accountHandler.ListPasskeys)
		handler.HandleFunc("POST /auth/v1/users/{subject}/webauthn/register/start", accountHandler.BeginPasskeyRegistration)
		handler.HandleFunc("POST /auth/v1/users/{subject}/webauthn/register/finish", accountHandler.FinishPasskeyRegistration)
		handler.HandleFunc("DELETE /auth/v1/users/{subject}/webauthn/delete/{name}", accountHandler.DeletePasskey)
	}
	mountPasskeyAccountRoutes(handler, passkeyService != nil,
		accountHandler.IssueModificationToken, accountHandler.BeginMFAWebAuthn, accountHandler.FinishMFAWebAuthn, accountHandler.ConvertSelfPasskey)
	if otpHandler != nil {
		handler.HandleFunc("POST /auth/v1/users/otp/verify", loginHandler.OTPVerify)
	}
	handler.Handle("GET /auth/v1/users/{subject}/revoke/{code}", recovery.NewLoginRevokeHandlerWithBrand(identityStore, keyring, commonBrand, locationLookup))
	if recoveryService != nil {
		recoveryService.SetBrandResolver(commonBrand)
		handler.HandleFunc("GET /auth/v1/users/password_reset", recoveryService.Page)
		handler.HandleFunc("GET /auth/v1/users/recovery.js", recoveryService.PageScript)
		handler.HandleFunc("POST /auth/v1/users/request_reset", recoveryService.RequestReset)
		handler.HandleFunc("GET /auth/v1/users/{subject}/reset/{token}", recoveryService.GetReset)
		handler.HandleFunc("PUT /auth/v1/users/{subject}/reset", recoveryService.PutReset)
		handler.HandleFunc("POST /auth/v1/pow", recoveryService.ProofOfWork)
		if openRegistration.Enabled {
			handler.HandleFunc("GET /auth/v1/users/register", recoveryService.Page)
			handler.HandleFunc("POST /auth/v1/users/register", recoveryService.RegisterOpen)
			handler.HandleFunc("OPTIONS /auth/v1/users/register", recoveryService.RegisterOpen)
		}
		if openRegistration.Enabled && openRegistration.PasskeyEnabled && passkeyService != nil {
			recoveryService.SetPasskeyService(passkeyService)
			handler.HandleFunc("POST /auth/v1/register/passkey/start", recoveryService.RegisterPasskeyStart)
			handler.HandleFunc("OPTIONS /auth/v1/register/passkey/start", recoveryService.RegisterPasskeyStart)
			handler.HandleFunc("POST /auth/v1/register/passkey/finish", recoveryService.RegisterPasskeyFinish)
			handler.HandleFunc("OPTIONS /auth/v1/register/passkey/finish", recoveryService.RegisterPasskeyFinish)
		}
	}
	mountAccountRoutes(handler, accountHandler.DeleteUser, accountHandler.SelfDelete)
	handler.HandleFunc("GET /auth/v1/admin", adminHandler.Index)
	handler.Handle("/auth/v1/admin/", adminUI)
	handler.HandleFunc("GET /auth/v1/roles", rbacHandler.Roles)
	handler.HandleFunc("POST /auth/v1/roles", rbacHandler.Roles)
	handler.HandleFunc("PUT /auth/v1/roles/{id}", rbacHandler.Role)
	handler.HandleFunc("DELETE /auth/v1/roles/{id}", rbacHandler.Role)
	handler.HandleFunc("GET /auth/v1/groups", rbacHandler.Groups)
	handler.HandleFunc("POST /auth/v1/groups", rbacHandler.Groups)
	handler.HandleFunc("PUT /auth/v1/groups/{id}", rbacHandler.Group)
	handler.HandleFunc("DELETE /auth/v1/groups/{id}", rbacHandler.Group)
	handler.HandleFunc("GET /auth/v1/scopes", claimsHandler.Scopes)
	handler.HandleFunc("POST /auth/v1/scopes", claimsHandler.Scopes)
	handler.HandleFunc("PUT /auth/v1/scopes/{id}", claimsHandler.Scope)
	handler.HandleFunc("DELETE /auth/v1/scopes/{id}", claimsHandler.Scope)
	handler.HandleFunc("GET /auth/v1/users/attr", claimsHandler.Attributes)
	handler.HandleFunc("POST /auth/v1/users/attr", claimsHandler.Attributes)
	handler.HandleFunc("PUT /auth/v1/users/{first}/{second}", claimsHandler.UserAttributePut)
	handler.HandleFunc("DELETE /auth/v1/users/attr/{name}", claimsHandler.Attribute)
	handler.HandleFunc("GET /auth/v1/users/{subject}/attr/editable", claimsHandler.EditableUserAttributes)
	handler.HandleFunc("GET /auth/v1/users/{subject}/attr", claimsHandler.UserAttributes)
	handler.HandleFunc("GET /auth/v1/api_keys", apiKeyHandler.Keys)
	handler.HandleFunc("POST /auth/v1/api_keys", apiKeyHandler.Keys)
	handler.HandleFunc("PUT /auth/v1/api_keys", apiKeyHandler.Key)
	handler.HandleFunc("DELETE /auth/v1/api_keys", apiKeyHandler.Key)
	handler.HandleFunc("PUT /auth/v1/api_keys/secret", apiKeyHandler.Secret)
	handler.HandleFunc("GET /auth/v1/api_keys/test", apiKeyHandler.Test)
	handler.HandleFunc("PUT /auth/v1/api_keys/{name}", apiKeyHandler.Key)
	handler.HandleFunc("DELETE /auth/v1/api_keys/{name}", apiKeyHandler.Key)
	handler.HandleFunc("PUT /auth/v1/api_keys/{name}/secret", apiKeyHandler.Secret)
	handler.HandleFunc("GET /auth/v1/api_keys/{name}/test", apiKeyHandler.Test)
	handler.HandleFunc("GET /auth/v1/events", apiKeyHandler.Events)
	handler.HandleFunc("POST /auth/v1/events", rbacHandler.EventsQuery)
	handler.HandleFunc("GET /auth/v1/events/stream", rbacHandler.EventsStream)
	handler.HandleFunc("POST /auth/v1/events/test", rbacHandler.EventsTest)
	handler.HandleFunc("DELETE /auth/v1/sessions/{subject}", rbacHandler.ForceLogoutUser)
	handler.HandleFunc("GET /auth/v1/sessions", rbacHandler.Sessions)
	handler.HandleFunc("DELETE /auth/v1/sessions", rbacHandler.LogoutAllSessions)
	handler.HandleFunc("DELETE /auth/v1/sessions/id/{session_id}", rbacHandler.DeleteSessionByID)
	mountMasterKeyRetirementRoutes(handler, retirementHandler)
	kvHandler.Routes(handler)
	mountBlacklistRoutes(handler, blacklistEnabled, blacklistHandler)
	handler.Handle("/auth/v1/lockdown", lockdownHandler)
	handler.HandleFunc("GET /auth/v1/clients", rbacHandler.Clients)
	handler.HandleFunc("POST /auth/v1/clients", rbacHandler.Clients)
	handler.HandleFunc("GET /auth/v1/clients/{id}", rbacHandler.Client)
	handler.HandleFunc("PUT /auth/v1/clients/{id}", rbacHandler.Client)
	handler.HandleFunc("DELETE /auth/v1/clients/{id}", rbacHandler.Client)
	handler.HandleFunc("POST /auth/v1/clients/{id}/secret", rbacHandler.ClientSecret)
	handler.HandleFunc("PUT /auth/v1/clients/{id}/secret", rbacHandler.RotateClientSecret)
	handler.HandleFunc("GET /auth/v1/auth-collections", rbacHandler.AuthCollections)
	handler.HandleFunc("GET /auth/v1/saas/providers", rbacHandler.SaaSProviders)
	handler.HandleFunc("POST /auth/v1/saas/providers", rbacHandler.SaaSProviders)
	handler.HandleFunc("GET /auth/v1/saas/providers/{provider_id}", rbacHandler.SaaSProvider)
	handler.HandleFunc("PUT /auth/v1/saas/providers/{provider_id}", rbacHandler.SaaSProvider)
	handler.HandleFunc("DELETE /auth/v1/saas/providers/{provider_id}", rbacHandler.SaaSProvider)
	handler.HandleFunc("POST /auth/v1/auth-collections", rbacHandler.AuthCollections)
	handler.HandleFunc("GET /auth/v1/auth-collections/{collection_id}", rbacHandler.AuthCollection)
	handler.HandleFunc("PUT /auth/v1/auth-collections/{collection_id}", rbacHandler.AuthCollection)
	handler.HandleFunc("DELETE /auth/v1/auth-collections/{collection_id}", rbacHandler.AuthCollection)
	handler.HandleFunc("GET /auth/v1/user-tables", rbacHandler.LoginCollections)
	handler.HandleFunc("GET /auth/v1/user-table-providers", rbacHandler.LoginCollectionProviders)
	handler.HandleFunc("POST /auth/v1/user-tables", rbacHandler.LoginCollections)
	handler.HandleFunc("GET /auth/v1/user-tables/{collection_id}", rbacHandler.LoginCollection)
	handler.HandleFunc("GET /auth/v1/user-tables/{collection_id}/users", rbacHandler.LoginCollectionUsers)
	handler.HandleFunc("GET /auth/v1/user-tables/{collection_id}/roles", rbacHandler.UserTableRoles)
	handler.HandleFunc("POST /auth/v1/user-tables/{collection_id}/roles", rbacHandler.UserTableRoles)
	handler.HandleFunc("GET /auth/v1/user-tables/{collection_id}/roles/{id}", rbacHandler.UserTableRole)
	handler.HandleFunc("PUT /auth/v1/user-tables/{collection_id}/roles/{id}", rbacHandler.UserTableRole)
	handler.HandleFunc("DELETE /auth/v1/user-tables/{collection_id}/roles/{id}", rbacHandler.UserTableRole)
	handler.HandleFunc("GET /auth/v1/user-tables/{collection_id}/groups", rbacHandler.UserTableGroups)
	handler.HandleFunc("POST /auth/v1/user-tables/{collection_id}/groups", rbacHandler.UserTableGroups)
	handler.HandleFunc("GET /auth/v1/user-tables/{collection_id}/groups/{id}", rbacHandler.UserTableGroup)
	handler.HandleFunc("PUT /auth/v1/user-tables/{collection_id}/groups/{id}", rbacHandler.UserTableGroup)
	handler.HandleFunc("DELETE /auth/v1/user-tables/{collection_id}/groups/{id}", rbacHandler.UserTableGroup)
	handler.HandleFunc("GET /auth/v1/user-tables/{collection_id}/users/{user_id}/memberships", rbacHandler.UserTableMembership)
	handler.HandleFunc("PATCH /auth/v1/user-tables/{collection_id}/users/{user_id}/memberships", rbacHandler.UserTableMembership)
	handler.HandleFunc("POST /auth/v1/user-tables/{collection_id}/users", rbacHandler.LoginCollectionUserCreate)
	handler.HandleFunc("GET /auth/v1/user-tables/{collection_id}/users/{user_id}", rbacHandler.LoginCollectionUser)
	handler.HandleFunc("PUT /auth/v1/user-tables/{collection_id}/users/{user_id}", rbacHandler.LoginCollectionUser)
	handler.HandleFunc("DELETE /auth/v1/user-tables/{collection_id}/users/{user_id}", rbacHandler.LoginCollectionUser)
	handler.HandleFunc("POST /auth/v1/user-tables/{collection_id}/users/{user_id}/password", rbacHandler.LoginCollectionUserPassword)
	handler.HandleFunc("GET /auth/v1/user-tables/{collection_id}/users/{user_id}/mfa", rbacHandler.UserTableUserMFA)
	handler.HandleFunc("POST /auth/v1/user-tables/{collection_id}/users/{user_id}/mfa/reset", rbacHandler.UserTableUserMFAReset)
	handler.HandleFunc("GET /auth/v1/user-tables/{collection_id}/users/{user_id}/sessions", rbacHandler.LoginCollectionUserSessions)
	handler.HandleFunc("DELETE /auth/v1/user-tables/{collection_id}/users/{user_id}/sessions", rbacHandler.LoginCollectionUserSessions)
	handler.HandleFunc("DELETE /auth/v1/user-tables/{collection_id}/users/{user_id}/sessions/{session_id}", rbacHandler.LoginCollectionUserSession)
	handler.HandleFunc("PUT /auth/v1/user-tables/{collection_id}", rbacHandler.LoginCollection)
	handler.HandleFunc("DELETE /auth/v1/user-tables/{collection_id}", rbacHandler.LoginCollection)
	handler.HandleFunc("GET /auth/v1/user-tables/{collection}/config", loginCollectionHandler.Config)
	handler.HandleFunc("POST /auth/v1/user-tables/{collection}/register", loginCollectionHandler.RegisterAPI)
	handler.HandleFunc("POST /auth/v1/user-tables/{collection}/login", loginCollectionHandler.LoginAPI)
	handler.HandleFunc("POST /auth/v1/user-tables/{collection}/email-otp/request", loginCollectionHandler.RequestEmailOTPAPI)
	handler.HandleFunc("POST /auth/v1/user-tables/{collection}/reauth", loginCollectionHandler.Reauthenticate)
	handler.HandleFunc("POST /auth/v1/user-tables/{collection}/password", loginCollectionHandler.ChangePasswordAPI)
	handler.HandleFunc("GET /auth/v1/user-tables/{collection}/sessions", loginCollectionHandler.SessionsAPI)
	handler.HandleFunc("DELETE /auth/v1/user-tables/{collection}/sessions", loginCollectionHandler.SessionsAPI)
	handler.HandleFunc("DELETE /auth/v1/user-tables/{collection}/sessions/{session_id}", loginCollectionHandler.SessionAPI)
	handler.HandleFunc("POST /auth/user-tables/{collection}/reauth", loginCollectionHandler.Reauthenticate)
	handler.HandleFunc("POST /auth/v1/user-tables/{collection}/register/email-otp/request", loginCollectionHandler.SignupEmailOTPAPI)
	for _, prefix := range []string{"/auth/v1/user-tables/{collection}", "/auth/user-tables/{collection}"} {
		handler.HandleFunc("POST "+prefix+"/email/verify/request", loginCollectionHandler.RequestEmailVerificationAPI)
		handler.HandleFunc("POST "+prefix+"/email/verify", loginCollectionHandler.VerifyEmailAPI)
	}
	loginCollectionHandler.MountWebAuthnRoutes(handler)
	totpStore := totp.NewStore(db, keyring)
	loginCollectionHandler.MountTOTPRoutes(handler, totpStore, issuer)
	adminTOTP := &totp.HTTPHandler{
		Store:      totpStore,
		IssuerPath: issuerBasePath,
		BasePath:   func(totp.Scope) string { return issuerBasePath + "/account/totp" },
		ReturnURL:  func(totp.Scope) string { return issuerBasePath + "/account" },
		Resolve: func(r *http.Request) (totp.SessionIdentity, error) {
			cookieName, err := browser.CookieName(issuer)
			if err != nil {
				return totp.SessionIdentity{}, err
			}
			cookie, err := r.Cookie(cookieName)
			if err != nil || cookie.Value == "" {
				return totp.SessionIdentity{}, errors.New("missing session")
			}
			session, err := browserStore.LoadSessionForPeer(r.Context(), cookie.Value, browser.PeerIPFromContext(r.Context()))
			if err != nil || !session.Authenticated() || identityStore.ValidateSubject(r.Context(), session.Subject) != nil {
				return totp.SessionIdentity{}, errors.New("invalid session")
			}
			csrf, err := browser.DeriveCSRFToken(cookie.Value)
			if err != nil {
				return totp.SessionIdentity{}, err
			}
			return totp.SessionIdentity{
				Scope:            totp.AdminScope,
				UserID:           session.Subject,
				AccountLabel:     session.Subject,
				Issuer:           issuer,
				SessionDigest:    session.ID,
				CSRF:             csrf,
				MFAAuthenticated: session.AuthenticationMethod == "mfa",
			}, nil
		},
		VerifyCSRF: func(r *http.Request, _ totp.SessionIdentity) bool {
			if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
				return false
			}
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				expected := ""
				if issuerURL != nil && issuerURL.Scheme != "" && issuerURL.Host != "" {
					expected = issuerURL.Scheme + "://" + issuerURL.Host
				}
				if expected == "" || !strings.EqualFold(strings.TrimRight(origin, "/"), expected) {
					return false
				}
			}
			cookieName, err := browser.CookieName(issuer)
			if err != nil {
				return false
			}
			cookie, err := r.Cookie(cookieName)
			if err != nil || cookie.Value == "" {
				return false
			}
			token := r.Header.Get("X-CSRF-Token")
			if token == "" {
				_ = r.ParseForm()
				token = r.PostFormValue("csrf_token")
			}
			return browser.ValidateCSRFToken(cookie.Value, token) == nil
		},
		AllowAttempt: func(r *http.Request, _ totp.SessionIdentity) bool {
			peer := browser.PeerIPFromContext(r.Context())
			if peer == "" {
				var ok bool
				peer, ok = loginpolicy.PeerIP(r.RemoteAddr)
				if !ok {
					return false
				}
			}
			allowed, err := loginPolicyStore.Allow(r.Context(), peer, time.Now().UTC())
			return err == nil && allowed
		},
		RequireStepUpForEnroll: func(r *http.Request, id totp.SessionIdentity) bool {
			if id.MFAAuthenticated {
				return true
			}
			if passkeyService != nil {
				creds, err := passkeyService.List(r.Context(), id.UserID)
				if err != nil || len(creds) > 0 {
					return false
				}
			}
			return true
		},
		OnVerified: func(ctx context.Context, id totp.SessionIdentity, _ int64) error {
			return browserStore.PromoteSessionToMFA(ctx, id.SessionDigest, id.UserID)
		},
		OnDisabled: func(ctx context.Context, id totp.SessionIdentity) error {
			return browserStore.RevokeMFASessionsForSubject(ctx, id.UserID)
		},
	}
	for _, prefix := range []string{"/account/totp", "/auth/v1/account/totp"} {
		handler.HandleFunc("GET "+prefix, adminTOTP.ServeStatus)
		handler.HandleFunc("DELETE "+prefix, adminTOTP.ServeDisable)
		handler.HandleFunc("POST "+prefix+"/enroll", adminTOTP.ServeEnroll)
		handler.HandleFunc("POST "+prefix+"/confirm", adminTOTP.ServeConfirm)
		handler.HandleFunc("POST "+prefix+"/verify", adminTOTP.ServeVerify)
		handler.HandleFunc("POST "+prefix+"/disable", adminTOTP.ServeDisable)
	}
	handler.HandleFunc("GET /auth/v1/user-tables/{collection}/me", loginCollectionHandler.MeAPI)
	handler.HandleFunc("POST /auth/v1/user-tables/{collection}/logout", loginCollectionHandler.LogoutAPI)
	handler.HandleFunc("GET /auth/user-tables/{collection}/signup", loginCollectionHandler.SignupPage)
	handler.HandleFunc("GET /auth/user-tables/{collection}/login", loginCollectionHandler.LoginPage)
	handler.HandleFunc("GET /auth/user-tables/{collection}/authorize", loginCollectionHandler.AuthorizeOIDC)
	handler.HandleFunc("POST /auth/user-tables/{collection}/authorize", loginCollectionHandler.AuthorizeOIDC)
	handler.HandleFunc("GET /auth/user-tables/{collection}/authorize/mfa", loginCollectionHandler.OIDCMFAPage)
	handler.HandleFunc("POST /auth/user-tables/{collection}/authorize/mfa", loginCollectionHandler.OIDCMFAAction)
	handler.HandleFunc("GET /auth/user-tables/{collection}/oidc/{provider}/start", loginCollectionHandler.OIDCStart)
	handler.HandleFunc("GET /auth/user-tables/{collection}/account", loginCollectionHandler.DeviceAccountPage(deviceStore))
	handler.HandleFunc("GET /auth/user-tables/{collection}/device/verify", loginCollectionHandler.DeviceVerificationHandler(deviceStore, deviceHandler))
	handler.HandleFunc("POST /auth/user-tables/{collection}/device/verify", loginCollectionHandler.DeviceVerificationHandler(deviceStore, deviceHandler))
	handler.HandleFunc("POST /auth/user-tables/{collection}/device/mfa/start", loginCollectionHandler.DeviceMFAAction(deviceStore, "start"))
	handler.HandleFunc("POST /auth/user-tables/{collection}/device/mfa/finish", loginCollectionHandler.DeviceMFAAction(deviceStore, "finish"))
	handler.HandleFunc("POST /auth/user-tables/{collection}/device/mfa/totp", loginCollectionHandler.DeviceMFAAction(deviceStore, "totp"))
	handler.HandleFunc("GET /auth/user-tables/{collection}/device/provider/{provider}/start", loginCollectionHandler.DeviceProviderStart(deviceStore))
	handler.HandleFunc("POST /auth/user-tables/{collection}/{mode}", loginCollectionHandler.SubmitForm)
	handler.HandleFunc("POST /auth/user-tables/{collection}/sessions/{session_id}", loginCollectionHandler.RevokeSessionPage)
	handler.HandleFunc("GET /auth/v1/account/auth-collections", rbacHandler.AccountAuthCollections)
	handler.HandleFunc("GET /auth/v1/connection-management/overview", rbacHandler.ConnectionManagementOverview)
	handler.HandleFunc("POST /auth/v1/connection-management/connections/{collection_id}/{connection_id}/oauth2/start", rbacHandler.ConnectionManagementOAuth2Start)
	handler.HandleFunc("GET /auth/v1/connection-management/oauth2/authorize/{ticket}", rbacHandler.ConnectionManagementOAuth2Authorize)
	handler.HandleFunc("POST /auth/v1/connection-management/connections/{collection_id}", rbacHandler.ConnectionManagementConnections)
	handler.HandleFunc("PUT /auth/v1/connection-management/connections/{collection_id}/{connection_id}", rbacHandler.ConnectionManagementConnection)
	handler.HandleFunc("PUT /auth/v1/connection-management/connections/{collection_id}/{connection_id}/api-key", rbacHandler.ConnectionManagementAPIKey)
	handler.HandleFunc("DELETE /auth/v1/connection-management/connections/{collection_id}/{connection_id}/api-key", rbacHandler.ConnectionManagementAPIKey)
	handler.HandleFunc("POST /auth/v1/connection-management/connections/{collection_id}/{connection_id}/grants", rbacHandler.ConnectionManagementGrants)
	handler.HandleFunc("PUT /auth/v1/connection-management/connections/{collection_id}/{connection_id}/grants/{grant_id}", rbacHandler.ConnectionManagementGrants)
	handler.HandleFunc("DELETE /auth/v1/connection-management/connections/{collection_id}/{connection_id}/grants/{grant_id}", rbacHandler.ConnectionManagementGrants)
	handler.HandleFunc("GET /auth/v1/connection-collections", rbacHandler.UserResourceAuthCollections)
	handler.HandleFunc("GET /auth/v1/connections/{collection_id}", rbacHandler.UserResourceConnections)
	handler.HandleFunc("POST /auth/v1/connections/{collection_id}", rbacHandler.UserResourceConnections)
	handler.HandleFunc("GET /auth/v1/connections/{collection_id}/{connection_id}", rbacHandler.UserResourceConnection)
	handler.HandleFunc("GET /auth/v1/connections/{collection_id}/{connection_id}/grants/{grant_id}", rbacHandler.UserResourceConnectionUseGrant)
	handler.HandleFunc("PUT /auth/v1/connections/{collection_id}/{connection_id}", rbacHandler.UserResourceConnection)
	handler.HandleFunc("DELETE /auth/v1/connections/{collection_id}/{connection_id}", rbacHandler.UserResourceConnection)
	handler.HandleFunc("PUT /auth/v1/connections/{collection_id}/{connection_id}/api-key", rbacHandler.UserResourceConnectionAPIKey)
	handler.HandleFunc("DELETE /auth/v1/connections/{collection_id}/{connection_id}/api-key", rbacHandler.UserResourceConnectionAPIKey)
	handler.HandleFunc("GET /auth/v1/account/devices", rbacHandler.AccountDevices)
	handler.HandleFunc("DELETE /auth/v1/account/devices/{id}", rbacHandler.AccountDevices)
	handler.HandleFunc("GET /auth/v1/account/consent", rbacHandler.AccountConsentGrants)
	handler.HandleFunc("DELETE /auth/v1/account/consent/{id}", rbacHandler.AccountConsentGrants)
	handler.HandleFunc("GET /auth/v1/account/connections/{collection_id}", rbacHandler.AccountConnections)
	handler.HandleFunc("POST /auth/v1/account/connections/{collection_id}", rbacHandler.AccountConnections)
	handler.HandleFunc("GET /auth/v1/account/connections/{collection_id}/{connection_id}", rbacHandler.AccountConnection)
	handler.HandleFunc("GET /auth/v1/account/connections/{collection_id}/{connection_id}/api-key", rbacHandler.AccountConnectionAPIKey)
	handler.HandleFunc("POST /auth/v1/connection-grants/{grant_id}/invoke", rbacHandler.InvokeConnectionGrant)
	handler.HandleFunc("POST /auth/v1/connection-handoffs", rbacHandler.CreateConnectionHandoff)
	handler.HandleFunc("POST /auth/v1/connection-grants/{grant_id}/credential", rbacHandler.DeliverConnectionCredential)
	handler.HandleFunc("POST /auth/v1/connection-grants/{grant_id}/refresh", rbacHandler.RefreshConnectionCredential)
	handler.HandleFunc("GET /auth/v1/connection-grants/{grant_id}/credential-status", rbacHandler.ConnectionCredentialStatus)
	handler.HandleFunc("GET /account/connection-handoffs/{handoff_id}", rbacHandler.ConnectionHandoffPage)
	handler.HandleFunc("POST /account/connection-handoffs/{handoff_id}", rbacHandler.ConnectionHandoffPage)
	handler.HandleFunc("GET /auth/v1/account/connection-handoffs/{handoff_id}", rbacHandler.OwnerConnectionHandoff)
	handler.HandleFunc("POST /auth/v1/account/connection-handoffs/{handoff_id}", rbacHandler.OwnerConnectionHandoff)
	handler.HandleFunc("GET /auth/v1/account/connections/{collection_id}/{connection_id}/api-key/connector", rbacHandler.AccountConnectionAPIKeyConnector)
	handler.HandleFunc("POST /auth/v1/account/connections/{collection_id}/{connection_id}/oauth2", rbacHandler.AccountConnectionOAuth2Start)
	handler.HandleFunc("GET /auth/v1/account/connections/{collection_id}/{connection_id}/oauth2", rbacHandler.AccountConnectionOAuth2Status)
	handler.HandleFunc("DELETE /auth/v1/account/connections/{collection_id}/{connection_id}/oauth2", rbacHandler.AccountConnectionOAuth2Revoke)
	handler.HandleFunc("POST /auth/v1/account/connections/{collection_id}/{connection_id}/oauth2/reconnect", rbacHandler.AccountConnectionOAuth2Reconnect)
	handler.HandleFunc("POST /auth/v1/account/connections/{collection_id}/{connection_id}/oauth2/refresh", rbacHandler.AccountConnectionOAuth2Refresh)
	handler.HandleFunc("POST /auth/v1/account/connections/{collection_id}/{connection_id}/grants", rbacHandler.AccountConnectionUseGrants)
	handler.HandleFunc("GET /auth/v1/account/connections/{collection_id}/{connection_id}/grants", rbacHandler.AccountConnectionUseGrants)
	handler.HandleFunc("PUT /auth/v1/account/connections/{collection_id}/{connection_id}/grants/{grant_id}", rbacHandler.AccountConnectionUseGrant)
	handler.HandleFunc("DELETE /auth/v1/account/connections/{collection_id}/{connection_id}/grants/{grant_id}", rbacHandler.AccountConnectionUseGrant)
	handler.HandleFunc("GET /auth/v1/saas/callback/{provider_id}", rbacHandler.AccountConnectionOAuth2Callback)
	handler.HandleFunc("PUT /auth/v1/account/connections/{collection_id}/{connection_id}/api-key", rbacHandler.AccountConnectionAPIKey)
	handler.HandleFunc("DELETE /auth/v1/account/connections/{collection_id}/{connection_id}/api-key", rbacHandler.AccountConnectionAPIKey)
	handler.HandleFunc("PUT /auth/v1/account/connections/{collection_id}/{connection_id}", rbacHandler.AccountConnection)
	handler.HandleFunc("DELETE /auth/v1/account/connections/{collection_id}/{connection_id}", rbacHandler.AccountConnection)
	handler.HandleFunc("GET /auth/v1/clients/{id}/scopes", claimsHandler.BootstrapClientScopes)
	handler.HandleFunc("PUT /auth/v1/clients/{id}/scopes", claimsHandler.BootstrapClientScopes)
	handler.HandleFunc("GET /auth/v1/clients/{id}/claims", claimsHandler.BootstrapClientCredentialsClaims)
	handler.HandleFunc("PUT /auth/v1/clients/{id}/claims", claimsHandler.BootstrapClientCredentialsClaims)
	handler.HandleFunc("GET /auth/v1/users", rbacHandler.Users)
	handler.Handle("GET /auth/v1/users/values_config", rbacHandler.UserValuesConfigHandler(openRegistration.Enabled))
	handler.HandleFunc("POST /auth/v1/users", rbacHandler.CreateUser)
	handler.HandleFunc("POST /auth/v1/users/{subject}/webauthn/admin_register", rbacHandler.AdminRegisterPasskey)
	handler.HandleFunc("POST /auth/v1/users/{subject}/convert_password", rbacHandler.AdminConvertPassword)
	handler.HandleFunc("GET /auth/v1/users/{subject}", rbacHandler.User)
	handler.HandleFunc("PUT /auth/v1/users/{subject}", rbacHandler.UpdateUser)
	handler.HandleFunc("PUT /auth/v1/users/{subject}/self/preferred_username", rbacHandler.UpdatePreferredUsername)
	handler.HandleFunc("PATCH /auth/v1/users/{subject}", rbacHandler.PatchUserMembership)
	handler.HandleFunc("GET /auth/v1/clients/{id}/login-restriction", rbacHandler.LoginRestriction)
	handler.HandleFunc("PUT /auth/v1/clients/{id}/login-restriction", rbacHandler.LoginRestriction)
	handler.Handle("GET /auth/v1/theme/global.css", branding.GlobalCSSHandler())
	handler.Handle("GET /auth/v1/elysdui.css", login.UIStylesheet())
	handler.Handle("GET /auth/v1/branding/{name}", branding.BrandAssetHandler())
	if err := ui.BindAssets(handler); err != nil {
		return fmt.Errorf("configure UI assets: %w", err)
	}
	handler.HandleFunc("GET /auth/v1/theme/{client_id}/{timestamp}", themeHandler.Theme)
	handler.HandleFunc("GET /auth/v1/branding/theme/{timestamp}", themeHandler.GlobalTheme)
	handler.HandleFunc("POST /auth/v1/branding/theme", themeHandler.GlobalTheme)
	handler.HandleFunc("PUT /auth/v1/branding/theme", themeHandler.GlobalTheme)
	handler.HandleFunc("DELETE /auth/v1/branding/theme", themeHandler.GlobalTheme)
	handler.HandleFunc("POST /auth/v1/branding/legacy/resolve", themeHandler.ResolveLegacy)
	handler.HandleFunc("GET /auth/v1/branding/legacy", themeHandler.LegacyStatus)
	handler.HandleFunc("GET /auth/v1/branding/legacy/theme", themeHandler.LegacyTheme)
	handler.HandleFunc("GET /auth/v1/branding/legacy/logo", clientLogoHandler.LegacyLogo)
	handler.HandleFunc("GET /auth/v1/branding/logo", clientLogoHandler.GlobalLogo)
	handler.HandleFunc("PUT /auth/v1/branding/logo", clientLogoHandler.GlobalLogo)
	handler.HandleFunc("DELETE /auth/v1/branding/logo", clientLogoHandler.GlobalLogo)
	handler.HandleFunc("GET /auth/v1/branding/favicon", clientLogoHandler.GlobalFavicon)
	handler.HandleFunc("PUT /auth/v1/branding/favicon", clientLogoHandler.GlobalFavicon)
	handler.HandleFunc("DELETE /auth/v1/branding/favicon", clientLogoHandler.GlobalFavicon)
	handler.HandleFunc("POST /auth/v1/theme/{client_id}", themeHandler.Theme)
	handler.HandleFunc("PUT /auth/v1/theme/{client_id}", themeHandler.Theme)
	handler.HandleFunc("DELETE /auth/v1/theme/{client_id}", themeHandler.Theme)
	handler.HandleFunc("GET /auth/v1/clients/{id}/logo", clientLogoHandler.Logo)
	handler.HandleFunc("PUT /auth/v1/clients/{id}/logo", clientLogoHandler.Logo)
	handler.HandleFunc("DELETE /auth/v1/clients/{id}/logo", clientLogoHandler.Logo)
	handler.HandleFunc("GET /auth/v1/clients/{id}/favicon", clientLogoHandler.Favicon)
	handler.HandleFunc("PUT /auth/v1/clients/{id}/favicon", clientLogoHandler.Favicon)
	handler.HandleFunc("DELETE /auth/v1/clients/{id}/favicon", clientLogoHandler.Favicon)
	mountProviderLogoRoutes(handler, providerLogoHandler)
	mountProviderRegistryRoutes(handler, providerRegistryHandler)
	handler.HandleFunc("GET /account/password", accountHandler.GetPassword)
	handler.HandleFunc("GET /account", accountHandler.Dashboard)
	handler.HandleFunc("GET /account/data", accountHandler.Dashboard)
	handler.HandleFunc("GET /account/app.js", accountHandler.Dashboard)
	handler.HandleFunc("GET /account/locale.js", accountHandler.Dashboard)
	handler.HandleFunc("GET /account/connections.js", accountHandler.Dashboard)
	handler.HandleFunc("GET /account/connection-grants.js", accountHandler.Dashboard)
	handler.HandleFunc("GET /account/devices.js", accountHandler.Dashboard)
	handler.HandleFunc("GET /account/consent.js", accountHandler.Dashboard)
	handler.HandleFunc("GET /account/account.css", accountHandler.Dashboard)
	handler.HandleFunc("PUT /auth/v1/users/{subject}/self", accountHandler.PutSelfPassword)
	docFeatures := apidocs.Features{
		DCR: registrationHandler != nil, DCRAnonymous: dcrAnonymous, Passkeys: passkeyService != nil,
		Recovery: recoveryService != nil, OpenRegistration: openRegistration.Enabled,
		Blacklist: blacklistEnabled, WebID: webIDEnabled,
		FedCM: fedcmRuntime != nil, Upstream: true,
	}
	if fedcmRuntime != nil {
		docFeatures.FedCMLanding = fedcmRuntime.loginURL
	}
	if err := mountSwaggerRoutes(handler, swaggerConfig, issuer, docFeatures, browserAdmin, commonBrand); err != nil {
		return fmt.Errorf("configure API documentation: %w", err)
	}

	// --- Metrics server (opt-in, disabled by default) -----------------------
	var metricsServer *http.Server
	var appHandler http.Handler = branding.BrowserPageErrorsWithBrand(issuer, handler, commonBrand)
	if geoConfig.Enabled {
		appHandler = geoblock.Middleware(geoConfig.Policy, geoConfig.Header, trustedProxies, geoReader, appHandler)
	}
	if blacklistEnabled {
		appHandler = ipblacklist.Middleware(blacklistStore, func(r *http.Request) (netip.Addr, error) {
			return netip.ParseAddr(browser.PeerIPFromContext(r.Context()))
		})(appHandler)
	}
	appHandler = tracing.Middleware(appHandler)
	appHandler = admissionBypass(appHandler, handler)
	appHandler = secureTransportHeaders(appHandler)
	// Latency diagnostics remain available without an exposed metrics listener.
	oauthServer.SetMetrics(registry)
	loginHandler.SetMetrics(registry)
	identityStore.SetMetrics(registry)
	appHandler = registry.Instrument(appHandler)
	var metricsErrCh chan error
	metricsAddr, metricsAddrErr := metricsListenAddrFromEnv(os.Getenv)
	if metricsAddrErr != nil {
		return metricsAddrErr
	}
	if metricsAddr != "" {
		metricsToken, tokErr := loadMetricsToken(os.Getenv)
		if tokErr != nil {
			return tokErr
		}
		metricsMux := newMetricsMux(registry, metricsToken, backend.metrics, newArchiveStatsHandler())
		metricsServer = &http.Server{
			Addr:              metricsAddr,
			Handler:           metricsMux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    16 << 10,
		}
		metricsLn, lnErr := net.Listen("tcp", metricsAddr)
		if lnErr != nil {
			return fmt.Errorf("listen metrics %s: %w", metricsAddr, lnErr)
		}
		metricsErrCh = make(chan error, 1)
		workers.Add(1)
		go func() {
			defer workers.Done()
			metricsErrCh <- metricsServer.Serve(metricsLn)
		}()
	}

	gate.activate(healthBypass(issuerPathMiddleware(peerIPMiddleware(appHandler, trustedProxies), issuer), handler))

	dbCloseAllowed, err = drain.runLifecycle(ctx, server, metricsServer, errCh, metricsErrCh, func() {
		providerStore.CloseConnections()
		saasCredentials.CloseConnections()
		closeSaaSProviders()
	})
	return err
}

// newMetricsMux keeps the opt-in metrics listener limited to its exact routes.
// The native handler is mounted only beneath the protected object-store path;
// its other Rhiza API routes remain unreachable here.
func newMetricsMux(registry *metrics.Registry, token string, objectStoreHandler, archiveStatsHandler http.Handler) *http.ServeMux {
	if objectStoreHandler == nil {
		objectStoreHandler = http.NotFoundHandler()
	}
	if archiveStatsHandler == nil {
		archiveStatsHandler = http.NotFoundHandler()
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", registry.Handler(token))
	mux.Handle("GET /metrics/object-store", metrics.AuthenticatedHandler(objectStoreHandler, token))
	mux.Handle("GET /metrics/archive/v1", metrics.AuthenticatedHandler(archiveStatsHandler, token))
	return mux
}

const unavailableArchiveStatsV1 = `{"schema_version":1,"stages":{"publication_admission":{"available":false,"count":null,"duration_ns_sum":null},"archive_load":{"available":false,"count":null,"duration_ns_sum":null},"extent_build_upload":{"available":false,"count":null,"duration_ns_sum":null},"head_publish":{"available":false,"count":null,"duration_ns_sum":null},"publication_release":{"available":false,"count":null,"duration_ns_sum":null}}}`

func newArchiveStatsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(unavailableArchiveStatsV1 + "\n"))
	})
}

// metricsListenAddrFromEnv validates the optional metrics TCP bind address
// before opening a listener. Port zero is allowed for OS-assigned test and
// development listeners; production deployments should configure a fixed
// port.
func metricsListenAddrFromEnv(getenv func(string) string) (string, error) {
	if getenv == nil {
		return "", errors.New("metrics listen address requires environment reader")
	}
	address := getenv("GOAUTHY_METRICS_LISTEN_ADDR")
	if address == "" {
		return "", nil
	}
	if strings.TrimSpace(address) != address || strings.ContainsAny(address, "\r\n\t") {
		return "", errors.New("GOAUTHY_METRICS_LISTEN_ADDR must be a trimmed host:port address")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || port == "" {
		return "", errors.New("GOAUTHY_METRICS_LISTEN_ADDR must be a host:port address")
	}
	if port != "0" && strings.HasPrefix(port, "0") {
		return "", errors.New("GOAUTHY_METRICS_LISTEN_ADDR port must be canonical decimal")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 0 || portNumber > 65535 {
		return "", errors.New("GOAUTHY_METRICS_LISTEN_ADDR port must be between 0 and 65535")
	}
	if host == "" {
		return address, nil
	}
	if strings.ContainsAny(host, " \t\r\n/") {
		return "", errors.New("GOAUTHY_METRICS_LISTEN_ADDR host is invalid")
	}
	return address, nil
}

// issuerPathMiddleware keeps the public issuer namespace separate from the
// internal root mux. The health endpoints remain the only root routes.
func issuerPathMiddleware(next http.Handler, issuer string) http.Handler {
	u, err := url.Parse(issuer)
	if err != nil {
		return next
	}
	base := strings.TrimRight(u.Path, "/")
	rfc8414 := "/.well-known/oauth-authorization-server" + base
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawPath != "" {
			http.NotFound(w, r)
			return
		}
		if base == "" {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == rfc8414 {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == base+"/.well-known/oauth-authorization-server" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path != base && !strings.HasPrefix(r.URL.Path, base+"/") {
			http.NotFound(w, r)
			return
		}
		clone := r.Clone(r.Context())
		urlCopy := *r.URL
		clone.URL = &urlCopy
		if clone.URL.Path == base {
			clone.URL.Path = "/"
		} else {
			clone.URL.Path = strings.TrimPrefix(clone.URL.Path, base)
		}
		if clone.URL.Path == "/livez" || clone.URL.Path == "/readyz" {
			http.NotFound(w, r)
			return
		}
		clone.URL.RawPath = ""
		next.ServeHTTP(w, clone)
	})
}

func mountDeviceRoutes(mux *http.ServeMux, handler http.Handler) {
	mux.Handle("POST /oidc/device", handler)
	mux.Handle("GET /oidc/device/verify", handler)
	mux.Handle("POST /oidc/device/verify", handler)
}

func mountWebIDRoutes(mux *http.ServeMux, enabled bool, handler http.Handler) {
	if enabled {
		mux.Handle("GET /auth/{subject}/profile", handler)
	}
}

func mountDCRRoutes(mux *http.ServeMux, handler http.Handler) {
	mux.Handle("POST /oidc/register", handler)
	mux.Handle("GET /oidc/register/{id}", handler)
	mux.Handle("PUT /oidc/register/{id}", handler)
	mux.Handle("DELETE /oidc/register/{id}", handler)
}

func mountBlacklistRoutes(mux *http.ServeMux, enabled bool, handler http.Handler) {
	if !enabled {
		return
	}
	mux.Handle("/auth/v1/blacklist", handler)
	mux.Handle("/auth/v1/blacklist/", handler)
}

func mountMasterKeyRetirementRoutes(mux *http.ServeMux, handler http.Handler) {
	mux.Handle("GET /auth/v1/master_key_retirement", handler)
	mux.Handle("POST /auth/v1/master_key_retirement/{action}", handler)
	// Keep the exact base path registered for unsupported methods (for example
	// POST without an action) so the handler can return 405 deterministically.
	mux.Handle("/auth/v1/master_key_retirement", handler)
}

func mountPasskeyAccountRoutes(mux *http.ServeMux, enabled bool, mfaToken, authStart, authFinish, convert http.HandlerFunc) {
	if !enabled {
		return
	}
	mux.HandleFunc("POST /auth/v1/users/{subject}/mfa_token", mfaToken)
	mux.HandleFunc("POST /auth/v1/users/{subject}/webauthn/auth/start", authStart)
	mux.HandleFunc("POST /auth/v1/users/{subject}/webauthn/auth/finish", authFinish)
	mux.HandleFunc("POST /auth/v1/users/{subject}/self/convert_passkey", convert)
}

func mountAccountRoutes(mux *http.ServeMux, deleteUser, selfDelete http.HandlerFunc) {
	mux.HandleFunc("DELETE /auth/v1/users/{subject}", deleteUser)
	mux.HandleFunc("GET /auth/v1/users/{subject}/self/delete", selfDelete)
	mux.HandleFunc("DELETE /auth/v1/users/{subject}/self/delete", selfDelete)
}

func deviceSessionSubject(store *browser.Store, issuer string, requireMFA ...bool) device.Subject {
	cookieName, err := browser.CookieName(issuer)
	if err != nil {
		return func(*http.Request) (device.AuthenticatedSubject, bool) { return device.AuthenticatedSubject{}, false }
	}
	return func(r *http.Request) (device.AuthenticatedSubject, bool) {
		cookie, err := r.Cookie(cookieName)
		if err != nil || cookie.Value == "" {
			return device.AuthenticatedSubject{}, false
		}
		peerIP := browser.PeerIPFromContext(r.Context())
		session, err := store.LoadSessionReadOnlyForPeer(r.Context(), cookie.Value, peerIP)
		if err != nil || session.Subject == "" {
			return device.AuthenticatedSubject{}, false
		}
		if len(requireMFA) != 0 && requireMFA[0] && session.AuthenticationMethod != "mfa" {
			return device.AuthenticatedSubject{}, false
		}
		return device.AuthenticatedSubject{
			Session: session,
			SessionGuard: func() (string, []any) {
				return store.SessionAuthorizationGuard(session, peerIP)
			},
		}, true
	}
}

func bootstrapUser(ctx context.Context, store *identity.Store, getenv func(string) string) error {
	path := getenv("GOAUTHY_BOOTSTRAP_USER_PASSWORD_PHC_FILE")
	if path == "" {
		return nil
	}
	encoded, err := securefile.Read(path, 1<<20)
	if err != nil {
		return fmt.Errorf("read bootstrap user password credential: %w", err)
	}
	if _, err := store.BootstrapUser(ctx,
		envValue(getenv, "GOAUTHY_BOOTSTRAP_USER_SUBJECT", "bootstrap-admin"),
		envValue(getenv, "GOAUTHY_BOOTSTRAP_USER", "admin"),
		strings.TrimSpace(string(encoded)),
	); err != nil {
		return fmt.Errorf("bootstrap user: %w", err)
	}
	return nil
}

func bootstrapPrincipalFromEnv(getenv func(string) string) ([]string, []string, error) {
	roles, err := bootstrapPrincipalValues(getenv("GOAUTHY_BOOTSTRAP_USER_ROLES"), "GOAUTHY_BOOTSTRAP_USER_ROLES", rbac.ValidateRoleName)
	if err != nil {
		return nil, nil, err
	}
	groups, err := bootstrapPrincipalValues(getenv("GOAUTHY_BOOTSTRAP_USER_GROUPS"), "GOAUTHY_BOOTSTRAP_USER_GROUPS", rbac.ValidateGroupName)
	if err != nil {
		return nil, nil, err
	}
	return roles, groups, nil
}

func bootstrapPrincipalValues(raw, name string, validate func(string) error) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	var values []string
	if json.Unmarshal([]byte(raw), &values) != nil || values == nil || len(values) > 64 {
		return nil, fmt.Errorf("%s must be a JSON string array with at most 64 values", name)
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if _, exists := seen[value]; exists || validate(value) != nil {
			return nil, fmt.Errorf("%s contains an invalid or duplicate value", name)
		}
		seen[value] = struct{}{}
	}
	return values, nil
}

func dcrRegistrationToken(getenv func(string) string) (string, error) {
	path := getenv("GOAUTHY_DCR_REGISTRATION_TOKEN_FILE")
	if path == "" {
		return "", nil
	}
	token, err := dcr.LoadRegistrationToken(path)
	if err != nil {
		return "", fmt.Errorf("load DCR registration token: %w", err)
	}
	return token, nil
}

func dcrSoftwareStatementConfig(getenv func(string) string) (dcr.SoftwareStatementConfig, error) {
	path := getenv("GOAUTHY_DCR_SOFTWARE_STATEMENT_TRUST_FILE")
	if path == "" {
		return dcr.SoftwareStatementConfig{}, nil
	}
	config, err := dcr.LoadSoftwareStatementConfig(path)
	if err != nil {
		return dcr.SoftwareStatementConfig{}, fmt.Errorf("load DCR software-statement trust: %w", err)
	}
	return config, nil
}

func dcrAnonymousConfig(getenv func(string) string) (bool, time.Duration, error) {
	enabled, err := strconv.ParseBool(envValue(getenv, "GOAUTHY_DCR_ANONYMOUS", "false"))
	if err != nil {
		return false, 0, errors.New("GOAUTHY_DCR_ANONYMOUS must be a boolean")
	}
	if !enabled {
		return false, 0, nil
	}
	seconds, err := strconv.ParseInt(envValue(getenv, "GOAUTHY_DCR_RATE_LIMIT_SECONDS", "60"), 10, 64)
	if err != nil || seconds < 1 || seconds > 24*60*60 {
		return false, 0, errors.New("GOAUTHY_DCR_RATE_LIMIT_SECONDS must be an integer from 1 to 86400")
	}
	return true, time.Duration(seconds) * time.Second, nil
}

func rfc8252LoopbackRedirects(getenv func(string) string) (bool, error) {
	value, err := strconv.ParseBool(envValue(getenv, "GOAUTHY_RFC8252_LOOPBACK_REDIRECTS", "false"))
	if err != nil {
		return false, errors.New("GOAUTHY_RFC8252_LOOPBACK_REDIRECTS must be a boolean")
	}
	return value, nil
}

func dcrScopePolicy(getenv func(string) string) (dcr.ScopePolicy, error) {
	allowed := strings.Fields(envValue(getenv, "GOAUTHY_DCR_ALLOWED_SCOPES", "openid profile email groups"))
	defaults := strings.Fields(envValue(getenv, "GOAUTHY_DCR_DEFAULT_SCOPES", "openid"))
	policy, err := dcr.NewScopePolicy(allowed, defaults)
	if err != nil {
		return dcr.ScopePolicy{}, fmt.Errorf("GOAUTHY_DCR_ALLOWED_SCOPES and GOAUTHY_DCR_DEFAULT_SCOPES must be unique valid scopes with defaults allowed: %w", err)
	}
	return policy, nil
}

func apiKeyBrowserAdmin(base func(http.ResponseWriter, *http.Request, bool) bool) func(http.ResponseWriter, *http.Request, bool) bool {
	return func(w http.ResponseWriter, r *http.Request, mutation bool) bool {
		if base == nil {
			return false
		}
		if r != nil && r.URL != nil && r.URL.RawQuery != "" && !r.URL.ForceQuery {
			allowedRoute := ((r.Method == http.MethodPut || r.Method == http.MethodDelete) && r.URL.Path == "/auth/v1/api_keys") ||
				(r.Method == http.MethodPut && r.URL.Path == "/auth/v1/api_keys/secret")
			if allowedRoute {
				if values, err := url.ParseQuery(r.URL.RawQuery); err == nil && len(values) == 1 {
					if names, ok := values["name"]; ok && len(names) == 1 && names[0] != "" {
						cloned := r.Clone(r.Context())
						cloned.URL.RawQuery = ""
						cloned.URL.ForceQuery = false
						return base(w, cloned, mutation)
					}
				}
			}
		}
		return base(w, r, mutation)
	}
}

func browserAdministrator(rbacStore *rbac.Store, browserStore *browser.Store, identityStore *identity.Store, issuer string, forceMFA bool) func(http.ResponseWriter, *http.Request, bool) bool {
	return func(w http.ResponseWriter, r *http.Request, mutation bool) bool {
		if r.URL.RawQuery != "" || apikey.HasAuthorization(r) || strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		name, err := browser.CookieName(issuer)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return false
		}
		cookie, err := r.Cookie(name)
		if err != nil || cookie.Value == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		// LoadSessionForPeer enforces activeSessionSubjectSQL (disabled=0 and unexpired).
		session, err := browserStore.LoadSessionForPeer(r.Context(), cookie.Value, browser.PeerIPFromContext(r.Context()))
		if err != nil || !session.Authenticated() {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		admin, err := rbacStore.IsAdmin(r.Context(), session.Subject)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return false
		}
		if !admin || (forceMFA && session.AuthenticationMethod != "mfa") {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		csrfToken := r.Header.Get("X-CSRF-Token")
		if mutation && csrfToken == "" && r.Method == http.MethodPost {
			media, _, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if parseErr == nil {
				switch media {
				case "multipart/form-data":
					r.Body = http.MaxBytesReader(w, r.Body, 10<<20)
					if err := r.ParseMultipartForm(10 << 20); err == nil {
						csrfToken = r.PostFormValue("csrf_token")
					}
				case "application/x-www-form-urlencoded":
					r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
					if err := r.ParseForm(); err == nil {
						csrfToken = r.PostFormValue("csrf_token")
					}
				}
			}
		}
		if mutation && browser.ValidateCSRFToken(cookie.Value, csrfToken) != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		return true
	}
}

func envBool(getenv func(string) string, name string) (bool, error) {
	value, err := strconv.ParseBool(envValue(getenv, name, "false"))
	if err != nil {
		return false, fmt.Errorf("%s must be a boolean", name)
	}
	return value, nil
}

// validateBootstrapPasskeyConfig rejects an impossible forced-MFA deployment.
// Passkeys remain opt-in when bootstrap MFA is not forced; when it is forced,
// startup must provide the service that can actually complete the UV flow.
func validateBootstrapPasskeyConfig(forceMFA bool, config *passkey.Config) error {
	if forceMFA && config == nil {
		return errors.New("GOAUTHY_BOOTSTRAP_FORCE_MFA requires passkey configuration")
	}
	return nil
}

func forwardAuthPasskeyEnrollment(service *passkey.Service) func(context.Context, string) (bool, error) {
	return func(ctx context.Context, subject string) (bool, error) {
		if service == nil {
			// Forward-auth remains useful without the optional passkey feature.
			// The MFA header must accurately report that no passkey factor is
			// enrolled; it must not turn an unrelated identity-header option
			// into an implicit passkey requirement.
			return false, nil
		}
		return service.HasCredentials(ctx, subject)
	}
}

func argonPolicyFromEnv(getenv func(string) string) (credential.Policy, error) {
	policy := credential.DefaultPolicy()
	var err error
	if policy.MemoryKiB, err = argonEnvUint32(getenv, "GOAUTHY_ARGON2_MEMORY_KIB", policy.MemoryKiB); err != nil {
		return credential.Policy{}, err
	}
	if policy.MemoryBudgetKiB, err = argonEnvUint32(getenv, "GOAUTHY_ARGON2_MEMORY_BUDGET_KIB", policy.MemoryBudgetKiB); err != nil {
		return credential.Policy{}, err
	}
	if policy.Iterations, err = argonEnvUint32(getenv, "GOAUTHY_ARGON2_ITERATIONS", policy.Iterations); err != nil {
		return credential.Policy{}, err
	}
	if policy.Parallelism, err = argonEnvUint8(getenv, "GOAUTHY_ARGON2_PARALLELISM", policy.Parallelism); err != nil {
		return credential.Policy{}, err
	}
	if policy.MaxConcurrency, err = argonEnvInt(getenv, "GOAUTHY_ARGON2_MAX_CONCURRENCY", policy.MaxConcurrency); err != nil {
		return credential.Policy{}, err
	}
	if _, err := credential.NewHasher(policy); err != nil {
		return credential.Policy{}, fmt.Errorf("invalid Argon2 password policy: %w", err)
	}
	return policy, nil
}

func openRegistrationFromEnv(getenv func(string) string, recoveryEnabled bool, issuer string) (recovery.RegistrationConfig, time.Duration, error) {
	enabled, err := strconv.ParseBool(envValue(getenv, "GOAUTHY_OPEN_USER_REG", "false"))
	if err != nil {
		return recovery.RegistrationConfig{}, 0, errors.New("GOAUTHY_OPEN_USER_REG must be a boolean")
	}
	ttl, err := time.ParseDuration(envValue(getenv, "GOAUTHY_PASSWORD_NEW_EXPIRY", "72h"))
	if err != nil || ttl < time.Minute || ttl > 7*24*time.Hour {
		return recovery.RegistrationConfig{}, 0, errors.New("GOAUTHY_PASSWORD_NEW_EXPIRY must be between 1m and 168h")
	}
	if !enabled {
		return recovery.RegistrationConfig{}, ttl, nil
	}
	if !recoveryEnabled {
		return recovery.RegistrationConfig{}, 0, errors.New("GOAUTHY_PASSWORD_RECOVERY_ENABLED must be true when GOAUTHY_OPEN_USER_REG is enabled")
	}
	allowed, err := openRegistrationDomains(getenv("GOAUTHY_USER_REG_DOMAIN_RESTRICTION"), false)
	if err != nil {
		return recovery.RegistrationConfig{}, 0, err
	}
	blacklisted, err := openRegistrationDomains(getenv("GOAUTHY_USER_REG_DOMAIN_BLACKLIST"), true)
	if err != nil {
		return recovery.RegistrationConfig{}, 0, err
	}
	if len(allowed) != 0 && len(blacklisted) != 0 {
		return recovery.RegistrationConfig{}, 0, errors.New("GOAUTHY_USER_REG_DOMAIN_RESTRICTION and GOAUTHY_USER_REG_DOMAIN_BLACKLIST cannot both be set")
	}
	parsedIssuer, err := url.Parse(issuer)
	if err != nil {
		return recovery.RegistrationConfig{}, 0, errors.New("invalid issuer")
	}
	passkeyEnabled, err := strconv.ParseBool(envValue(getenv, "GOAUTHY_PASSKEY_REGISTRATION_ENABLED", "false"))
	if err != nil {
		return recovery.RegistrationConfig{}, 0, errors.New("GOAUTHY_PASSKEY_REGISTRATION_ENABLED must be a boolean")
	}
	config := recovery.RegistrationConfig{Enabled: true, PasskeyEnabled: passkeyEnabled, AllowedDomains: allowed, BlacklistedDomains: blacklisted, AllowHTTPRedirectURI: parsedIssuer.Scheme == "http", RedirectValidator: func(string) bool { return true }}
	if err := config.Validate(); err != nil {
		return recovery.RegistrationConfig{}, 0, fmt.Errorf("invalid open registration configuration: %w", err)
	}
	return config, ttl, nil
}

func openRegistrationDomains(raw string, multiline bool) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	if !multiline && strings.Contains(raw, "\n") {
		return nil, errors.New("GOAUTHY_USER_REG_DOMAIN_RESTRICTION must be one exact domain")
	}
	parts := []string{raw}
	if multiline {
		parts = strings.Split(raw, "\n")
	}
	for _, part := range parts {
		if part == "" || strings.TrimSpace(part) != part {
			return nil, errors.New("open registration domains must be newline-separated exact lower-case domains")
		}
	}
	return parts, nil
}

func passwordRulesFromEnvWithRecovery(getenv func(string) string, enabled bool) (credential.Rules, error) {
	rules := credential.DefaultRules()
	if !enabled {
		rules.ValidDays = 0
	}
	values := []struct {
		name string
		out  *int
	}{
		{"GOAUTHY_PASSWORD_LENGTH_MIN", &rules.LengthMin}, {"GOAUTHY_PASSWORD_LENGTH_MAX", &rules.LengthMax},
		{"GOAUTHY_PASSWORD_LOWER_CASE", &rules.LowerCase}, {"GOAUTHY_PASSWORD_UPPER_CASE", &rules.UpperCase},
		{"GOAUTHY_PASSWORD_DIGITS", &rules.Digits}, {"GOAUTHY_PASSWORD_SPECIAL", &rules.Special},
		{"GOAUTHY_PASSWORD_HISTORY", &rules.History}, {"GOAUTHY_PASSWORD_VALID_DAYS", &rules.ValidDays},
	}
	for _, value := range values {
		parsed, err := passwordRuleInt(getenv, value.name, *value.out)
		if err != nil {
			return credential.Rules{}, err
		}
		if !enabled && value.name == "GOAUTHY_PASSWORD_VALID_DAYS" && parsed != 0 {
			return credential.Rules{}, errors.New("GOAUTHY_PASSWORD_VALID_DAYS must be 0: password reset flow unavailable")
		}
		*value.out = parsed
	}
	if err := rules.Validate(); err != nil {
		return credential.Rules{}, fmt.Errorf("invalid password rules: %w", err)
	}
	return rules, nil
}

func newIdentityStore(db storage.Database, hasher *credential.Hasher, rules credential.Rules, resetKey []byte) (*identity.Store, error) {
	if len(resetKey) == 0 {
		return identity.NewStoreWithPolicies(db, hasher, rules)
	}
	return identity.NewStoreWithPasswordReset(db, hasher, rules, resetKey)
}

func loadPasswordResetKey(getenv func(string) string) ([]byte, error) {
	path := getenv("GOAUTHY_PASSWORD_RESET_KEY_FILE")
	if path == "" {
		return nil, errors.New("GOAUTHY_PASSWORD_RESET_KEY_FILE is required when password recovery is enabled")
	}
	key, err := securefile.Read(path, 32)
	if err != nil {
		return nil, fmt.Errorf("read password reset key: %w", err)
	}
	if len(key) != 32 {
		return nil, errors.New("password reset key must be exactly 32 bytes")
	}
	return key, nil
}

func passwordProofConfig(getenv func(string) string) (uint8, time.Duration, error) {
	difficulty := uint64(19)
	if getenv("GOAUTHY_POW_DIFFICULTY") != "" {
		parsed, err := argonEnvUint(getenv, "GOAUTHY_POW_DIFFICULTY", 8)
		if err != nil {
			return 0, 0, err
		}
		difficulty = parsed
	}
	if difficulty < 10 || difficulty > 98 {
		return 0, 0, errors.New("GOAUTHY_POW_DIFFICULTY must be between 10 and 98")
	}
	ttl, err := time.ParseDuration(envValue(getenv, "GOAUTHY_POW_EXPIRY", "30s"))
	if err != nil || ttl < time.Second || ttl > recovery.MaxProofTTL {
		return 0, 0, fmt.Errorf("GOAUTHY_POW_EXPIRY must be a duration between 1s and %s", recovery.MaxProofTTL)
	}
	return uint8(difficulty), ttl, nil
}

func passkeyConfigFromEnv(getenv func(string) string) (*passkey.Config, error) {
	rpID := getenv("GOAUTHY_PASSKEY_RP_ID")
	originsRaw := getenv("GOAUTHY_PASSKEY_ORIGINS")
	keyPath := getenv("GOAUTHY_PASSKEY_KEY_FILE")
	configured := 0
	for _, value := range []string{rpID, originsRaw, keyPath} {
		if value != "" {
			configured++
		}
	}
	if configured == 0 {
		if getenv("GOAUTHY_PASSKEY_ATTESTATION") != "" || getenv("GOAUTHY_PASSKEY_MDS_FILE") != "" {
			return nil, errors.New("passkey attestation requires passkey configuration")
		}
		return nil, nil
	}
	if configured != 3 {
		return nil, errors.New("GOAUTHY_PASSKEY_RP_ID, GOAUTHY_PASSKEY_ORIGINS, and GOAUTHY_PASSKEY_KEY_FILE must be set together")
	}
	origins, err := passkeyOrigins(originsRaw)
	if err != nil {
		return nil, err
	}
	key, err := loadPasskeyCookieKey(keyPath)
	if err != nil {
		return nil, err
	}
	forceUV, err := strconv.ParseBool(envValue(getenv, "GOAUTHY_PASSKEY_FORCE_UV", "false"))
	if err != nil {
		return nil, errors.New("GOAUTHY_PASSKEY_FORCE_UV must be a boolean")
	}
	cfg := &passkey.Config{
		RPID:          rpID,
		RPDisplayName: envValue(getenv, "GOAUTHY_PASSKEY_DISPLAY_NAME", "GoAuthy"),
		Origins:       origins,
		ForceUV:       forceUV,
		CookieKey:     key,
	}
	attestation := strings.ToLower(strings.TrimSpace(envValue(getenv, "GOAUTHY_PASSKEY_ATTESTATION", "off")))
	if attestation != "off" && attestation != "required" {
		return nil, errors.New("GOAUTHY_PASSKEY_ATTESTATION must be off or required")
	}
	mdsFile := getenv("GOAUTHY_PASSKEY_MDS_FILE")
	if attestation == "required" {
		if mdsFile == "" {
			return nil, errors.New("GOAUTHY_PASSKEY_MDS_FILE is required when attestation is required")
		}
		allowZero, err := strconv.ParseBool(envValue(getenv, "GOAUTHY_PASSKEY_MDS_ALLOW_ZERO_AAGUID", "false"))
		if err != nil {
			return nil, errors.New("GOAUTHY_PASSKEY_MDS_ALLOW_ZERO_AAGUID must be a boolean")
		}
		provider, err := passkey.LoadMDSFile(mdsFile, allowZero)
		if err != nil {
			return nil, fmt.Errorf("load passkey MDS: %w", err)
		}
		cfg.AttestationRequired = true
		cfg.MDS = provider
	} else if mdsFile != "" {
		return nil, errors.New("GOAUTHY_PASSKEY_MDS_FILE requires GOAUTHY_PASSKEY_ATTESTATION=required")
	}
	if prevPath := getenv("GOAUTHY_PASSKEY_COOKIE_KEY_FILE_PREVIOUS"); prevPath != "" {
		prevKey, err := loadPasskeyCookieKey(prevPath)
		if err != nil {
			return nil, fmt.Errorf("GOAUTHY_PASSKEY_COOKIE_KEY_FILE_PREVIOUS: %w", err)
		}
		cfg.PreviousCookieKey = prevKey
	}
	return cfg, nil
}

// loadPasskeyCookieKey accepts only a regular, owner-only key file. Lstat
// rejects symlinks; comparing it with the opened descriptor also fails closed
// if the pathname is replaced between inspection and open.
func loadPasskeyCookieKey(path string) ([]byte, error) {
	key, err := securefile.Read(path, 32)
	if err != nil {
		return nil, fmt.Errorf("read passkey key file: %w", err)
	}
	if len(key) != 32 {
		return nil, errors.New("passkey key must be exactly 32 bytes")
	}
	return key, nil
}

func passkeyOrigins(raw string) ([]string, error) {
	if raw == "" {
		return nil, errors.New("GOAUTHY_PASSKEY_ORIGINS must contain exact origins")
	}
	parts := strings.Split(raw, ",")
	origins := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, origin := range parts {
		if origin == "" || strings.TrimSpace(origin) != origin {
			return nil, errors.New("GOAUTHY_PASSKEY_ORIGINS must be comma-separated exact origins")
		}
		parsed, err := url.ParseRequestURI(origin)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.String() != origin {
			return nil, errors.New("GOAUTHY_PASSKEY_ORIGINS must be comma-separated exact origins")
		}
		if _, duplicate := seen[origin]; duplicate {
			return nil, errors.New("GOAUTHY_PASSKEY_ORIGINS contains a duplicate origin")
		}
		seen[origin] = struct{}{}
		origins = append(origins, origin)
	}
	return origins, nil
}

func smtpSenderFromEnv(getenv func(string) string) (*recovery.SMTPSender, error) {
	templates, err := recovery.LoadEmailTemplates(getenv("GOAUTHY_EMAIL_TEMPLATES_FILE"))
	if err != nil {
		return nil, fmt.Errorf("load email templates: %w", err)
	}
	template, passwordNewTemplate, alreadyRegisteredTemplate, err := emailTemplatesForLanguage(templates, envValue(getenv, "GOAUTHY_EMAIL_TEMPLATE_LANG", "en"))
	if err != nil {
		return nil, err
	}
	cfg, err := smtpConfigFromEnv(getenv)
	if err != nil {
		return nil, err
	}
	cfg.Templates, cfg.Template = templates, template
	cfg.PasswordNewTemplate, cfg.AlreadyRegisteredTemplate = passwordNewTemplate, alreadyRegisteredTemplate
	sender, err := recovery.NewSMTPSender(cfg)
	if err != nil {
		return nil, fmt.Errorf("configure SMTP sender: %w", err)
	}
	return sender, nil
}

func smtpConfigFromEnv(getenv func(string) string) (recovery.SMTPConfig, error) {
	port, err := strconv.Atoi(envValue(getenv, "GOAUTHY_SMTP_PORT", "587"))
	if err != nil {
		return recovery.SMTPConfig{}, errors.New("GOAUTHY_SMTP_PORT must be a port")
	}
	timeout, err := time.ParseDuration(envValue(getenv, "GOAUTHY_SMTP_TIMEOUT", "10s"))
	if err != nil {
		return recovery.SMTPConfig{}, errors.New("GOAUTHY_SMTP_TIMEOUT must be a duration")
	}
	implicitTLS, err := strconv.ParseBool(envValue(getenv, "GOAUTHY_SMTP_IMPLICIT_TLS", "false"))
	if err != nil {
		return recovery.SMTPConfig{}, errors.New("GOAUTHY_SMTP_IMPLICIT_TLS must be a boolean")
	}
	allowInsecure, err := strconv.ParseBool(envValue(getenv, "GOAUTHY_SMTP_ALLOW_INSECURE", "false"))
	if err != nil {
		return recovery.SMTPConfig{}, errors.New("GOAUTHY_SMTP_ALLOW_INSECURE must be a boolean")
	}
	return recovery.SMTPConfig{Host: getenv("GOAUTHY_SMTP_HOST"), Port: port, From: getenv("GOAUTHY_SMTP_FROM"), Username: getenv("GOAUTHY_SMTP_USERNAME"), Password: getenv("GOAUTHY_SMTP_PASSWORD"), Timeout: timeout, ImplicitTLS: implicitTLS, AllowInsecure: allowInsecure}, nil
}

func emailTemplateFromEnv(getenv func(string) string) (recovery.EmailTemplate, error) {
	template, _, _, err := emailTemplatesFromEnv(getenv)
	return template, err
}

type emailTemplateAdapter struct {
	templates recovery.EmailTemplates
}

func (a *emailTemplateAdapter) Types() []string { return a.templates.TemplateTypes() }
func (a *emailTemplateAdapter) Languages(typ string) []string {
	return a.templates.TemplateLanguages(typ)
}
func (a *emailTemplateAdapter) Render(typ, lang string) (admin.EmailTemplateInfo, error) {
	var t recovery.EmailTemplate
	var err error
	switch typ {
	case "password_reset":
		t, err = a.templates.PasswordResetExact(lang)
	case "password_new":
		t, err = a.templates.PasswordNewExact(lang)
	case "registered_already":
		t, err = a.templates.AlreadyRegisteredExact(lang)
	case "email_change_confirm":
		t, err = a.templates.EmailChangeConfirmExact(lang)
	default:
		return admin.EmailTemplateInfo{}, fmt.Errorf("unknown template type %q", typ)
	}
	if err != nil {
		return admin.EmailTemplateInfo{}, err
	}
	return admin.EmailTemplateInfo{
		Subject:   t.Subject,
		Header:    t.Header,
		Text:      t.Text,
		ClickLink: t.ClickLink,
		Validity:  t.Validity,
		Expires:   t.Expires,
		Button:    t.Button,
		Footer:    t.Footer,
	}, nil
}

func emailTemplatesFromEnv(getenv func(string) string) (recovery.EmailTemplate, recovery.EmailTemplate, recovery.EmailTemplate, error) {
	templates, err := recovery.LoadEmailTemplates(getenv("GOAUTHY_EMAIL_TEMPLATES_FILE"))
	if err != nil {
		return recovery.EmailTemplate{}, recovery.EmailTemplate{}, recovery.EmailTemplate{}, fmt.Errorf("load email templates: %w", err)
	}
	return emailTemplatesForLanguage(templates, envValue(getenv, "GOAUTHY_EMAIL_TEMPLATE_LANG", "en"))
}

func emailTemplatesForLanguage(templates recovery.EmailTemplates, lang string) (recovery.EmailTemplate, recovery.EmailTemplate, recovery.EmailTemplate, error) {
	template, err := templates.PasswordResetExact(lang)
	if err != nil {
		return recovery.EmailTemplate{}, recovery.EmailTemplate{}, recovery.EmailTemplate{}, err
	}
	passwordNew, err := templates.PasswordNewExact(lang)
	if err != nil {
		return recovery.EmailTemplate{}, recovery.EmailTemplate{}, recovery.EmailTemplate{}, err
	}
	alreadyRegistered, err := templates.AlreadyRegisteredExact(lang)
	if err != nil {
		return recovery.EmailTemplate{}, recovery.EmailTemplate{}, recovery.EmailTemplate{}, err
	}
	return template, passwordNew, alreadyRegistered, nil
}

func passwordRulesFromEnv(getenv func(string) string) (credential.Rules, error) {
	return passwordRulesFromEnvWithRecovery(getenv, false)
}

func passwordRuleInt(getenv func(string) string, name string, fallback int) (int, error) {
	if getenv(name) == "" {
		return fallback, nil
	}
	value, err := argonEnvUint(getenv, name, strconv.IntSize)
	if err != nil {
		return 0, err
	}
	return int(value), nil
}

func argonEnvUint32(getenv func(string) string, name string, fallback uint32) (uint32, error) {
	value, err := argonEnvUint(getenv, name, 32)
	if err != nil {
		return 0, err
	}
	if value == 0 && getenv(name) == "" {
		return fallback, nil
	}
	return uint32(value), nil
}

func argonEnvUint8(getenv func(string) string, name string, fallback uint8) (uint8, error) {
	value, err := argonEnvUint(getenv, name, 8)
	if err != nil {
		return 0, err
	}
	if value == 0 && getenv(name) == "" {
		return fallback, nil
	}
	return uint8(value), nil
}

func argonEnvInt(getenv func(string) string, name string, fallback int) (int, error) {
	value, err := argonEnvUint(getenv, name, strconv.IntSize)
	if err != nil {
		return 0, err
	}
	if value == 0 && getenv(name) == "" {
		return fallback, nil
	}
	return int(value), nil
}

func argonEnvUint(getenv func(string) string, name string, bits int) (uint64, error) {
	raw := getenv(name)
	if raw == "" {
		return 0, nil
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("%s must be an unsigned decimal integer", name)
		}
	}
	value, err := strconv.ParseUint(raw, 10, bits)
	if err != nil || strconv.FormatUint(value, 10) != raw {
		return 0, fmt.Errorf("%s must be an unsigned decimal integer", name)
	}
	return value, nil
}

func configureCIMD(db storage.Database, enabled bool, policy cimd.Policy) (*cimd.Resolver, error) {
	if !enabled {
		return nil, nil
	}
	resolver, err := cimd.NewResolver(db, cimd.NewFetcherWithPolicy(policy))
	if err != nil {
		return nil, fmt.Errorf("configure CIMD resolver: %w", err)
	}
	return resolver, nil
}

func bootstrapAllowedResources(getenv func(string) string) ([]string, error) {
	raw := getenv("GOAUTHY_BOOTSTRAP_ALLOWED_RESOURCES")
	if raw == "" {
		return nil, nil
	}
	var resources []string
	if err := json.Unmarshal([]byte(raw), &resources); err != nil || resources == nil {
		return nil, fmt.Errorf("GOAUTHY_BOOTSTRAP_ALLOWED_RESOURCES must be a JSON array of HTTPS resource URLs")
	}
	return resources, nil
}

// An unset resource disables Bearer access, without affecting owner browser access.
func resourceFromEnv(getenv func(string) string, name string, allowedResources []string) (string, error) {
	resource := getenv(name)
	if resource == "" {
		return "", nil
	}
	for _, allowed := range allowedResources {
		if resource == allowed {
			return resource, nil
		}
	}
	return "", fmt.Errorf("%s must match a resource in GOAUTHY_BOOTSTRAP_ALLOWED_RESOURCES", name)
}

func bootstrapDefaultAudience(getenv func(string) string) (string, error) {
	raw := getenv("GOAUTHY_BOOTSTRAP_DEFAULT_AUD")
	if raw == "" {
		return "", nil
	}
	if len(raw) > 2048 || strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("GOAUTHY_BOOTSTRAP_DEFAULT_AUD must be one absolute HTTPS resource URL")
	}
	return raw, nil
}

func bootstrapPostLogoutRedirectURIs(getenv func(string) string) ([]string, error) {
	raw := getenv("GOAUTHY_BOOTSTRAP_POST_LOGOUT_REDIRECT_URIS")
	if raw == "" {
		return nil, nil
	}
	var redirects []string
	if err := json.Unmarshal([]byte(raw), &redirects); err != nil || redirects == nil {
		return nil, fmt.Errorf("GOAUTHY_BOOTSTRAP_POST_LOGOUT_REDIRECT_URIS must be a JSON array of registered redirect URLs")
	}
	return redirects, nil
}

func signingKeyRotationPeriod(getenv func(string) string) (time.Duration, error) {
	const defaultPeriod = 30 * 24 * time.Hour
	raw := getenv("GOAUTHY_SIGNING_KEY_ROTATION_PERIOD")
	if raw == "" {
		return defaultPeriod, nil
	}
	period, err := time.ParseDuration(raw)
	if err != nil || period < oidc.JWKSCacheMaxAge || period > 366*24*time.Hour {
		return 0, fmt.Errorf("GOAUTHY_SIGNING_KEY_ROTATION_PERIOD must be between %s and 8784h", oidc.JWKSCacheMaxAge)
	}
	return period, nil
}

func browserSessionIdleTimeout(getenv func(string) string) (time.Duration, error) {
	raw := getenv("GOAUTHY_BROWSER_SESSION_IDLE_TIMEOUT")
	if raw == "" {
		return browser.DefaultIdleTimeout, nil
	}
	timeout, err := time.ParseDuration(raw)
	if err != nil || timeout < 10*time.Second || timeout > 4*time.Hour {
		return 0, errors.New("GOAUTHY_BROWSER_SESSION_IDLE_TIMEOUT must be between 10s and 4h")
	}
	return timeout, nil
}

func clientCredentialsTokenLifetime(getenv func(string) string) (time.Duration, error) {
	raw := getenv("GOAUTHY_BOOTSTRAP_CLIENT_CREDENTIALS_TOKEN_LIFETIME")
	if raw == "" {
		return time.Hour, nil
	}
	lifetime, err := time.ParseDuration(raw)
	if err != nil || lifetime < 2*time.Second || lifetime > oidc.MaxAccessTokenLifetime {
		return 0, errors.New("GOAUTHY_BOOTSTRAP_CLIENT_CREDENTIALS_TOKEN_LIFETIME must be between 2s and 24h")
	}
	return lifetime, nil
}

// startBackchannelDelivery starts the back-channel logout delivery worker. It
// runs for every configuration and the worker ignores an empty queue: managed
// clients register their logout URIs through the API and enqueue deliveries
// independently of the bootstrap client's endpoint.
func startBackchannelDelivery(ctx context.Context, workers *sync.WaitGroup, getenv func(string) string, db storage.Database, issuer, workerID string, rootCAReloader *backchannel.RootCAReloader, loadSigningKey func(context.Context) (oidc.SigningKey, error)) error {
	_, allowPrivate, allowHTTP, retryBase, err := backchannelSettings(getenv)
	if err != nil {
		return err
	}
	worker := backchannel.Worker{
		DB: db, Issuer: issuer, WorkerID: workerID, RetryBase: retryBase,
		TickInterval: max(time.Second, min(retryBase/4, 5*time.Second)), LeaseDuration: 30 * time.Second,
		RequestTimeout: 10 * time.Second, MaxAttempts: 100, TokenLifetime: 30 * time.Second, RootCAReloader: rootCAReloader,
		AllowPrivate: allowPrivate, AllowHTTP: allowHTTP, LoadSigningKey: loadSigningKey,
		OnError: func(err error) { slog.Error("back-channel logout delivery failed", "error", err) },
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		if err := worker.Run(ctx); err != nil {
			slog.Error("back-channel logout worker stopped", "error", err)
		}
	}()
	return nil
}

func backchannelSettings(getenv func(string) string) (string, bool, bool, time.Duration, error) {
	uri := getenv("GOAUTHY_BOOTSTRAP_BACKCHANNEL_LOGOUT_URI")
	allowPrivate, err := strconv.ParseBool(envValue(getenv, "GOAUTHY_BOOTSTRAP_BACKCHANNEL_ALLOW_PRIVATE", "false"))
	if err != nil {
		return "", false, false, 0, errors.New("GOAUTHY_BOOTSTRAP_BACKCHANNEL_ALLOW_PRIVATE must be a boolean")
	}
	allowHTTP, err := strconv.ParseBool(envValue(getenv, "GOAUTHY_BOOTSTRAP_BACKCHANNEL_ALLOW_HTTP", "false"))
	if err != nil {
		return "", false, false, 0, errors.New("GOAUTHY_BOOTSTRAP_BACKCHANNEL_ALLOW_HTTP must be a boolean")
	}
	retryBase, err := time.ParseDuration(envValue(getenv, "GOAUTHY_BACKCHANNEL_RETRY_BASE", "60s"))
	if err != nil || retryBase < time.Second || retryBase > time.Hour {
		return "", false, false, 0, errors.New("GOAUTHY_BACKCHANNEL_RETRY_BASE must be between 1s and 1h")
	}
	if uri == "" && (allowPrivate || allowHTTP) {
		return "", false, false, 0, errors.New("GOAUTHY_BOOTSTRAP_BACKCHANNEL_LOGOUT_URI is required when network exceptions are enabled")
	}
	return uri, allowPrivate, allowHTTP, retryBase, nil
}

func tlsConfigFromEnv(getenv func(string) string) (*tls.Config, *tlsconfig.Reloader, error) {
	certificateFile, keyFile := getenv("GOAUTHY_TLS_CERT_FILE"), getenv("GOAUTHY_TLS_KEY_FILE")
	if certificateFile == "" && keyFile == "" {
		return nil, nil, nil
	}
	if certificateFile == "" || keyFile == "" {
		return nil, nil, errors.New("GOAUTHY_TLS_CERT_FILE and GOAUTHY_TLS_KEY_FILE must be set together")
	}
	reloader, err := tlsconfig.New(certificateFile, keyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load TLS certificate: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: reloader.GetCertificate}, reloader, nil
}

func validateIssuerTLS(issuer string, directTLS bool) error {
	if directTLS && !strings.HasPrefix(issuer, "https://") {
		return errors.New("GOAUTHY_ISSUER must use HTTPS when direct TLS is enabled")
	}
	return nil
}

func reloadTLS(ctx context.Context, reloader *tlsconfig.Reloader) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := reloader.Reload(); err != nil {
				slog.Error("TLS certificate reload failed", "error", err)
			}
		}
	}
}

// runOpenRegistrationCleanup reconciles immediately, then periodically. The
// clock is an argument so a scheduler tick is directly testable without time
// passing; cleanup itself is a bounded, replicated identity-store operation.
func runOpenRegistrationCleanup(ctx context.Context, store *identity.Store, interval time.Duration, now func() time.Time, onError func(error)) error {
	if store == nil || interval <= 0 || now == nil {
		return errors.New("open registration cleanup is not configured")
	}
	step := func() {
		if err := cleanupOpenRegistrationTick(ctx, store, now()); err != nil && ctx.Err() == nil && onError != nil {
			onError(err)
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	step()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			step()
		}
	}
}

func cleanupOpenRegistrationTick(ctx context.Context, store *identity.Store, now time.Time) error {
	if store == nil || now.IsZero() {
		return errors.New("open registration cleanup requires store and time")
	}
	return store.CleanupExpiredOpenRegistrations(ctx, now.UTC())
}

// newEmailDeliveryFailureHandler builds the SMTP failure callback shared by
// both sender initialization branches so they cannot diverge (GA-MAIL-005). A
// failed authentication notification produces one durable audit event and, when
// the outbox is configured, a retry entry. The audit write failure is logged
// instead of being dropped, which is also why it never generates more mail.
func newEmailDeliveryFailureHandler(ctx context.Context, db storage.Database, outbox *recovery.EmailOutbox) func(recipient, mailType, subject, textBody, htmlBody string, err error) {
	return func(recipient, mailType, subject, textBody, htmlBody string, err error) {
		slog.Error("email delivery failed", "mail_type", mailType, "recipient", recipient, "error", err)
		if writeErr := recordEmailSendFailure(ctx, db, mailType, recipient, time.Now()); writeErr != nil {
			slog.Error("email delivery failure event was not written", "mail_type", mailType, "error", writeErr)
		}
		if outbox != nil {
			if queueErr := outbox.Enqueue(ctx, recipient, mailType, subject, htmlBody, textBody); queueErr != nil {
				slog.Error("email outbox enqueue failed", "error", queueErr)
			}
		}
	}
}

// recordEmailSendFailure writes one EmailSendError event. The operation ID is
// also the mutation request ID, without which the replicated store rejects the
// statement and the failure stays invisible to the audit trail.
func recordEmailSendFailure(ctx context.Context, db storage.Database, mailType, recipient string, at time.Time) error {
	if storage.IsNilDatabase(db) {
		return errors.New("email failure event requires a database")
	}
	operation := "email-error/" + rand.Text()
	event := eventlog.EmailSendErrorEvent(operation, mailType, recipient, at)
	statement, err := event.Statement("1=1")
	if err != nil {
		return err
	}
	_, err = storage.Execute(storage.WithAsyncWrite(ctx), db, rhiza.ExecuteRequest{RequestID: operation, Statements: []rhiza.SQLStatement{statement}})
	return err
}

// shutdownServer gracefully shuts down an http.Server with a 10-second
// timeout. Nil servers return nil immediately.
func shutdownServer(s *http.Server) error {
	if s == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), serverShutdownTimeout)
	defer cancel()
	return s.Shutdown(ctx)
}

// lifecycle waits for one of three terminal events (context cancellation,
// app server error, or metrics server error), shuts down both servers, and
// returns the appropriate error. When metrics is nil, only the app and
// context paths are live.
//
// The select covers every combination:
//   - ctx Done first: shut down both, return app shutdown error directly
//   - app error first: shut down metrics, return app error
//   - metrics error first: shut down app, wait for app to finish, return metrics error
//   - metrics error (ErrServerClosed) first: app still live, wait for app
//
// Each path shuts down both servers. Nil channel sends are never selected
// (a nil channel blocks forever), so metrics=nil safely disables the
// metrics case. Nil servers are no-ops.
func lifecycle(ctx context.Context, appServer *http.Server, metricsServer *http.Server, appErr <-chan error, metricsErr <-chan error) error {
	select {
	case <-ctx.Done():
		_ = shutdownServer(metricsServer)
		return shutdownServer(appServer)

	case err := <-appErr:
		_ = shutdownServer(metricsServer)
		_ = shutdownServer(appServer)
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err

	case err := <-metricsErr:
		_ = shutdownServer(appServer)
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		// Metrics stopped gracefully (e.g. from ctx cancellation or app
		// failure); drain app server for clean exit.
		select {
		case <-ctx.Done():
			err := <-appErr
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case err := <-appErr:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		}
	}
}

// maxMetricsTokenFileSize is the upper bound for GOAUTHY_METRICS_TOKEN_FILE
// reads. Tokens larger than this are rejected at startup to prevent
// accidental memory exhaustion from a misconfigured path.
const maxMetricsTokenFileSize = 64 << 10

// loadMetricsToken reads a bearer token for the metrics endpoint from the
// file at GOAUTHY_METRICS_TOKEN_FILE. It trims exactly one trailing LF or
// CRLF, then rejects the token if it is empty, contains only whitespace,
// or contains a comma. The file must exist, be readable, and be at most
// maxMetricsTokenFileSize bytes. The raw token is never logged.
func loadMetricsToken(getenv func(string) string) (string, error) {
	path := getenv("GOAUTHY_METRICS_TOKEN_FILE")
	if path == "" {
		return "", errors.New("GOAUTHY_METRICS_LISTEN_ADDR requires GOAUTHY_METRICS_TOKEN_FILE")
	}
	data, err := securefile.Read(path, maxMetricsTokenFileSize)
	if err != nil {
		return "", fmt.Errorf("read metrics token: %w", err)
	}
	token := strings.TrimSuffix(string(data), "\r\n")
	token = strings.TrimSuffix(token, "\n")
	if token == "" || strings.ContainsAny(token, " \t\r\n,") {
		return "", errors.New("metrics token must be non-empty, contain no whitespace or comma")
	}
	return token, nil
}

// closeRhizaAfterStartupComplete closes Rhiza storage unless shutdown draining
// timed out with active handlers still running.
func closeRhizaAfterStartupComplete(db *rhiza.DB, closeAllowed bool, current error) error {
	if !closeAllowed || db == nil {
		return current
	}
	return errors.Join(current, closeWithin(db.Close, rhizaShutdownTimeout))
}

func newHandler(db *rhiza.DB) *http.ServeMux {
	return newHandlerWithReadiness(db, nil)
}

// secureTransportHeaders emits HSTS only for direct TLS or deployment ingress
// that explicitly forwards the canonical HTTPS scheme.
func secureTransportHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
			w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		}
		next.ServeHTTP(w, r)
	})
}

func newHandlerWithReadiness(db *rhiza.DB, readiness func(bool), validators ...func(context.Context) error) *http.ServeMux {
	return newHandlerWithReadinessCheck(func(ctx context.Context) error { return storage.Ready(ctx, db) }, readiness, validators...)
}

func newHandlerWithReadinessCheck(check func(context.Context) error, readiness func(bool), validators ...func(context.Context) error) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		// Local Ready does not imply quorum. Bound the linearizable read and
		// validators below Kubernetes' default one-second probe timeout.
		ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
		defer cancel()
		if check == nil || check(ctx) != nil || !readinessValidatorsOK(ctx, validators) {
			if readiness != nil {
				readiness(false)
			}
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		if readiness != nil {
			readiness(true)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func readinessValidatorsOK(ctx context.Context, validators []func(context.Context) error) bool {
	for _, validator := range validators {
		if validator != nil && validator(ctx) != nil {
			return false
		}
	}
	return true
}

func rhizaMemberIDs(config rhiza.Config) []string {
	if len(config.Members) == 0 {
		return []string{config.NodeID}
	}
	members := make([]string, 0, len(config.Members))
	for _, member := range config.Members {
		members = append(members, string(member.ID))
	}
	return members
}

func env(name, fallback string) string {
	return envValue(os.Getenv, name, fallback)
}

func envValue(getenv func(string) string, name, fallback string) string {
	if value := getenv(name); value != "" {
		return value
	}
	return fallback
}

func rfc9068ATJWTFromEnv(getenv func(string) string) (bool, error) {
	value, err := strconv.ParseBool(envValue(getenv, "GOAUTHY_RFC9068_AT_JWT", "false"))
	if err != nil {
		return false, errors.New("GOAUTHY_RFC9068_AT_JWT must be a boolean")
	}
	return value, nil
}

// consentClientsFromEnv returns the clients that require a stored consent
// grant. An empty value disables enforcement. Client IDs are validated by
// oauth.Server.SetConsentClients.
func consentClientsFromEnv(getenv func(string) string) ([]string, error) {
	raw := strings.TrimSpace(getenv("GOAUTHY_CONSENT_CLIENT_IDS"))
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	clients := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, errors.New("GOAUTHY_CONSENT_CLIENT_IDS contains an empty client id")
		}
		clients = append(clients, part)
	}
	return clients, nil
}

// peerIPMiddleware resolves the canonical peer IP once at the HTTP boundary
// for every request. With trusted proxies it uses PeerIPFromRequest; in direct
// mode it falls back to the raw TCP peer via loginpolicy.PeerIP. The resolved
// IP is stored in request context and retrieved by handlers via
// browser.PeerIPFromContext.
func peerIPMiddleware(next http.Handler, trustedProxies []netip.Prefix) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var peerIP string
		var ok bool
		if len(trustedProxies) > 0 {
			peerIP, ok = loginpolicy.PeerIPFromRequest(r.RemoteAddr, r.Header, trustedProxies)
		} else {
			peerIP, ok = loginpolicy.PeerIP(r.RemoteAddr)
		}
		if !ok {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		next.ServeHTTP(w, r.WithContext(browser.ContextWithPeerIP(r.Context(), peerIP)))
	})
}

func trustedProxiesFromEnv(getenv func(string) string) ([]netip.Prefix, error) {
	raw := getenv("GOAUTHY_TRUSTED_PROXIES")
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	prefixes, err := loginpolicy.ParseTrustedProxyCIDRs(parts)
	if err != nil {
		return nil, errors.New("GOAUTHY_TRUSTED_PROXIES must be a comma-separated list of CIDR prefixes")
	}
	return prefixes, nil
}

type geoblockConfig struct {
	Enabled     bool
	Policy      geoblock.Policy
	Header      string
	MaxMindPath string
}

func geoblockConfigFromEnv(getenv func(string) string) (geoblockConfig, error) {
	header := getenv("GOAUTHY_GEOBLOCK_COUNTRY_HEADER")
	if header != "" && !httpguts.ValidHeaderFieldName(header) {
		return geoblockConfig{}, errors.New("GOAUTHY_GEOBLOCK_COUNTRY_HEADER must be a valid non-empty header name")
	}
	enabled, err := strconv.ParseBool(envValue(getenv, "GOAUTHY_GEOBLOCK_ENABLED", "false"))
	if err != nil {
		return geoblockConfig{}, errors.New("GOAUTHY_GEOBLOCK_ENABLED must be a boolean")
	}
	if !enabled {
		// Location notifications use the database even without country admission rules.
		return geoblockConfig{Header: header, MaxMindPath: getenv("GOAUTHY_GEOBLOCK_MAXMIND_DB")}, nil
	}
	kind := geoblock.ListType(envValue(getenv, "GOAUTHY_GEOBLOCK_TYPE", ""))
	rawCountries := getenv("GOAUTHY_GEOBLOCK_COUNTRIES")
	if kind == "" || rawCountries == "" {
		return geoblockConfig{}, errors.New("GOAUTHY_GEOBLOCK_TYPE and GOAUTHY_GEOBLOCK_COUNTRIES are required when geoblock is enabled")
	}
	parts := strings.Split(rawCountries, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
		if parts[i] == "" {
			return geoblockConfig{}, errors.New("GOAUTHY_GEOBLOCK_COUNTRIES must be comma-separated ISO country codes")
		}
	}
	blockUnknown, err := strconv.ParseBool(envValue(getenv, "GOAUTHY_GEOBLOCK_BLOCK_UNKNOWN", "false"))
	if err != nil {
		return geoblockConfig{}, errors.New("GOAUTHY_GEOBLOCK_BLOCK_UNKNOWN must be a boolean")
	}
	policy, err := geoblock.NewPolicy(kind, parts, blockUnknown)
	if err != nil {
		return geoblockConfig{}, fmt.Errorf("invalid geoblock policy: %w", err)
	}
	path := getenv("GOAUTHY_GEOBLOCK_MAXMIND_DB")
	if path == "" && header == "" {
		return geoblockConfig{}, errors.New("GOAUTHY_GEOBLOCK_COUNTRY_HEADER or GOAUTHY_GEOBLOCK_MAXMIND_DB is required when geoblock is enabled")
	}
	return geoblockConfig{Enabled: true, Policy: policy, Header: header, MaxMindPath: path}, nil
}

func validateGeoblockRuntime(config geoblockConfig, trustedProxies []netip.Prefix) error {
	if config.Enabled && config.MaxMindPath == "" && config.Header != "" && len(trustedProxies) == 0 {
		return errors.New("GOAUTHY_GEOBLOCK_COUNTRY_HEADER requires GOAUTHY_TRUSTED_PROXIES when no MaxMind database is configured")
	}
	return nil
}

// startupGate publishes the complete handler only after initialization.
type startupGate struct {
	active atomic.Pointer[http.Handler]
}

func (g *startupGate) activate(handler http.Handler) { g.active.Store(&handler) }

func (g *startupGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if handler := g.active.Load(); handler != nil {
		(*handler).ServeHTTP(w, r)
		return
	}
	if r.Method == http.MethodGet && r.URL.RawPath == "" && r.URL.Path == "/livez" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
}

func healthBypass(next, health http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawPath != "" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/livez" || r.URL.Path == "/readyz" {
			health.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func admissionBypass(next, handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/v1/blacklist" || strings.HasPrefix(r.URL.Path, "/auth/v1/blacklist/") {
			handler.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
