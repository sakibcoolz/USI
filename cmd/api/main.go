// Command api runs the USI HTTP service. It loads configuration, wires
// dependencies explicitly and serves until SIGINT or SIGTERM, then shuts down
// gracefully within SHUTDOWN_TIMEOUT.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sakibcoolz/USI/api"
	"github.com/sakibcoolz/USI/internal/apidocs"
	"github.com/sakibcoolz/USI/internal/audit"
	"github.com/sakibcoolz/USI/internal/auth"
	"github.com/sakibcoolz/USI/internal/config"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/platform/health"
	"github.com/sakibcoolz/USI/internal/platform/httpx"
	"github.com/sakibcoolz/USI/internal/platform/migrate"
	"github.com/sakibcoolz/USI/internal/ratelimit"
	"github.com/sakibcoolz/USI/internal/rbac"
	"github.com/sakibcoolz/USI/internal/session"
	"github.com/sakibcoolz/USI/internal/tenant"
	"github.com/sakibcoolz/USI/internal/user"
	"github.com/sakibcoolz/USI/migrations"
)

const serviceName = "usi-api"

// Server timeouts. Request handling must finish within WriteTimeout.
const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 15 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 60 * time.Second
	maxHeaderBytes    = 32 << 10
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.LookupEnv, os.Stdout, nil); err != nil {
		fmt.Fprintln(os.Stderr, "usi-api:", err)
		os.Exit(1)
	}
}

// run starts the service and blocks until ctx is cancelled or the server
// fails. If ready is non-nil, the bound listener address is sent on it once
// the server accepts connections (used by tests).
func run(ctx context.Context, lookup config.LookupFunc, logOut io.Writer, ready chan<- string) error {
	cfg, err := config.Load(lookup)
	authCfg, authErr := config.LoadAuth(lookup)
	if err := errors.Join(err, authErr); err != nil {
		return err
	}

	logger := newLogger(logOut, cfg)

	db, err := database.Open(cfg.DatabaseURL.Reveal(), database.PoolConfig{
		MaxOpenConns:    cfg.DBMaxOpenConns,
		MaxIdleConns:    cfg.DBMaxIdleConns,
		ConnMaxLifetime: cfg.DBConnMaxLife,
	})
	if err != nil {
		return err
	}
	defer db.Close()

	handler, err := newHandler(ctx, logger, db, cfg, authCfg)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", cfg.HTTPAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.HTTPAddr, err)
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()

	logger.Info("server started", slog.String("addr", ln.Addr().String()))
	if ready != nil {
		ready <- ln.Addr().String()
	}

	select {
	case err := <-serveErr:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}

	logger.Info("shutting down", slog.Duration("timeout", cfg.ShutdownTimeout))
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	logger.Info("server stopped")
	return nil
}

func newLogger(w io.Writer, cfg config.Config) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: cfg.LogLevel})).With(
		slog.String("service", serviceName),
		slog.String("env", cfg.Env),
	)
}

// newHandler wires every dependency, route and the middleware stack.
func newHandler(ctx context.Context, logger *slog.Logger, db *sql.DB, cfg config.Config, authCfg config.Auth) (http.Handler, error) {
	// The API never applies migrations itself; usi-migrate does, as a
	// separate deployment step. Readiness stays 503 until the schema matches
	// this build.
	schema, err := migrate.New(db, migrations.FS)
	if err != nil {
		return nil, err
	}
	healthHandler, err := health.NewHandler(health.DefaultCheckTimeout,
		health.Check{Name: "postgres", Checker: db},
		health.Check{Name: "schema", Checker: schema},
	)
	if err != nil {
		return nil, err
	}

	pool := database.SQLPool{DB: db}
	hasher, err := auth.NewBcryptHasher(cfg.BcryptCost)
	if err != nil {
		return nil, err
	}
	// Every mutation writes its audit entry in its own transaction (ADR 0007).
	auditLog := audit.Repository{}
	tenants, err := tenant.NewService(pool, tenant.Repository{}, hasher, auditLog)
	if err != nil {
		return nil, err
	}
	users, err := user.NewService(pool, user.Repository{}, hasher, auditLog)
	if err != nil {
		return nil, err
	}
	roles, err := rbac.NewService(pool, rbac.Repository{}, auditLog)
	if err != nil {
		return nil, err
	}
	audits, err := audit.NewService(pool, auditLog)
	if err != nil {
		return nil, err
	}

	accessTokens, err := session.NewAccessTokens(authCfg, time.Now)
	if err != nil {
		return nil, err
	}
	// The permission cache is per replica and keyed by authz_version, which
	// every request reads, so a change on one replica is seen by all.
	sessions, err := session.NewService(ctx, pool, session.Repository{}, hasher, accessTokens, authCfg.RefreshTokenTTL, time.Now,
		auditLog, session.NewLRUCache(cfg.AuthzCacheSize))
	if err != nil {
		return nil, err
	}
	limiter, err := ratelimit.New(pool)
	if err != nil {
		return nil, err
	}
	sessionHandler := session.NewHandler(sessions).WithLimits(session.Limits{
		Limiter:      limiter,
		LoginIP:      ratelimit.Rule{Name: "login_ip", Limit: cfg.RateLimitLoginIP.Limit, Window: cfg.RateLimitLoginIP.Window},
		LoginAccount: ratelimit.Rule{Name: "login_account", Limit: cfg.RateLimitLoginAccount.Limit, Window: cfg.RateLimitLoginAccount.Window},
		RefreshIP:    ratelimit.Rule{Name: "refresh_ip", Limit: cfg.RateLimitRefreshIP.Limit, Window: cfg.RateLimitRefreshIP.Window},
	})

	// Every non-public route authenticates the bearer access token and
	// re-checks its session on each request (ADR 0004).
	var docs *apidocs.Handler
	if cfg.DocsEnabled {
		if docs, err = apidocs.NewHandler(api.Spec); err != nil {
			return nil, err
		}
	}

	rt := &httpx.Router{Authenticate: sessionHandler.Authenticate}
	registerRoutes(rt, handlers{
		docs:     docs,
		health:   healthHandler,
		sessions: sessionHandler,
		tenants:  tenant.NewHandler(tenants),
		users:    user.NewHandler(users),
		roles:    rbac.NewHandler(roles),
		audits:   audit.NewHandler(audits),
	})

	return httpx.Chain(rt.Handler(),
		httpx.WithRequestID(logger),
		httpx.WithAccessLog,
		httpx.WithRecovery,
	), nil
}

type handlers struct {
	docs     *apidocs.Handler // nil when DOCS_ENABLED=false
	health   *health.Handler
	sessions *session.Handler
	tenants  *tenant.Handler
	users    *user.Handler
	roles    *rbac.Handler
	audits   *audit.Handler
}

// registerRoutes declares every operation with its access class and, for
// tenant routes, its required permission. Keep in sync with api/openapi.yaml;
// TestRoutesMatchOpenAPI enforces it.
func registerRoutes(rt *httpx.Router, h handlers) {
	rt.Handle(httpx.Route{Method: http.MethodGet, Path: "/health/live", Access: httpx.AccessPublic, Handler: http.HandlerFunc(h.health.Live)})
	rt.Handle(httpx.Route{Method: http.MethodGet, Path: "/health/ready", Access: httpx.AccessPublic, Handler: http.HandlerFunc(h.health.Ready)})
	h.sessions.Routes(rt)
	h.tenants.Routes(rt)
	h.users.Routes(rt)
	h.roles.Routes(rt)
	h.audits.Routes(rt)
	if h.docs != nil {
		h.docs.Routes(rt)
	}
}
