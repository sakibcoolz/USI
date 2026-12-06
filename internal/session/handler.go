package session

import (
	"context"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/platform/httpx"
	"github.com/sakibcoolz/USI/internal/principal"
	"github.com/sakibcoolz/USI/internal/ratelimit"
)

// Operations is the service surface the handlers call.
type Operations interface {
	Login(ctx context.Context, in LoginInput) (Tokens, error)
	PlatformLogin(ctx context.Context, in PlatformLoginInput) (Tokens, error)
	Refresh(ctx context.Context, refreshToken string) (Tokens, error)
	PlatformRefresh(ctx context.Context, refreshToken string) (Tokens, error)
	Logout(ctx context.Context, p principal.Principal) error
	PlatformLogout(ctx context.Context, p principal.Principal) error
	Verify(ctx context.Context, accessToken string) (principal.Principal, error)
}

// Limiter counts one attempt against a rule. *ratelimit.Limiter
// implements it.
type Limiter interface {
	Allow(ctx context.Context, rule ratelimit.Rule, key string) error
}

// Limits are the credential-endpoint rate limits (ADR 0007). Disabled
// rules, and a nil Limiter, allow everything.
type Limits struct {
	Limiter Limiter
	// LoginIP counts every login attempt from one client address.
	LoginIP ratelimit.Rule
	// LoginAccount counts login attempts naming one account: a tenant code
	// and email, or a platform email.
	LoginAccount ratelimit.Rule
	// RefreshIP counts every refresh attempt from one client address.
	RefreshIP ratelimit.Rule
}

// Handler adapts HTTP to Operations. It holds no policy.
type Handler struct {
	ops    Operations
	limits Limits
}

// NewHandler returns a Handler without rate limits.
func NewHandler(ops Operations) *Handler { return &Handler{ops: ops} }

// WithLimits sets the rate limits and returns h.
func (h *Handler) WithLimits(l Limits) *Handler {
	h.limits = l
	return h
}

// allow counts one attempt for key under rule.
func (h *Handler) allow(ctx context.Context, rule ratelimit.Rule, key string) error {
	if h.limits.Limiter == nil {
		return nil
	}
	return h.limits.Limiter.Allow(ctx, rule, key)
}

// clientIP is the connection's peer address. Deployments behind a proxy
// must preserve client addresses to the service (docs/deployment.md);
// forwarding headers are not trusted.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// accountKey names the account a login attempt targets. Case and
// surrounding space do not create new keys.
func accountKey(scope, email string) string {
	return strings.ToLower(strings.TrimSpace(scope)) + "\x00" + strings.ToLower(strings.TrimSpace(email))
}

// Routes registers the authentication routes.
func (h *Handler) Routes(rt *httpx.Router) {
	route := func(method, path string, access httpx.Access, fn http.HandlerFunc) {
		rt.Handle(httpx.Route{Method: method, Path: path, Access: access, Handler: fn})
	}
	route(http.MethodPost, "/api/v1/auth/login", httpx.AccessPublic, h.login)
	route(http.MethodPost, "/api/v1/auth/refresh", httpx.AccessPublic, h.refresh)
	route(http.MethodPost, "/api/v1/auth/logout", httpx.AccessTenantSession, h.logout)
	route(http.MethodPost, "/api/v1/platform/auth/login", httpx.AccessPublic, h.platformLogin)
	route(http.MethodPost, "/api/v1/platform/auth/refresh", httpx.AccessPublic, h.platformRefresh)
	route(http.MethodPost, "/api/v1/platform/auth/logout", httpx.AccessPlatformAdmin, h.platformLogout)
}

// Authenticate is the router's httpx.Authenticator. A request without an
// Authorization header is anonymous; a malformed header or token is
// invalid credentials. Access tokens are accepted only in the header, never
// in the URL, so they do not reach access logs or proxies.
func (h *Handler) Authenticate(r *http.Request) (principal.Principal, error) {
	header := r.Header.Get("Authorization")
	if header == "" {
		return principal.Principal{}, nil
	}
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t") {
		return principal.Principal{}, apperr.ErrInvalidCredentials
	}
	return h.ops.Verify(r.Context(), token)
}

type loginRequest struct {
	TenantCode string `json:"tenant_code"`
	Email      string `json:"email"`
	Password   string `json:"password"`
}

type platformLoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type tokenResponse struct {
	TokenType             string    `json:"token_type"`
	AccessToken           string    `json:"access_token"`
	ExpiresIn             int64     `json:"expires_in"`
	RefreshToken          string    `json:"refresh_token"`
	RefreshTokenExpiresAt time.Time `json:"refresh_token_expires_at"`
	SessionID             string    `json:"session_id"`
	UserID                string    `json:"user_id"`
	TenantID              string    `json:"tenant_id,omitempty"`
	MembershipID          string    `json:"membership_id,omitempty"`
}

// bodyLimit bounds credential requests well below the default.
const bodyLimit = 4 << 10

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	if err := h.allow(r.Context(), h.limits.LoginIP, clientIP(r)); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	var req loginRequest
	if err := httpx.DecodeJSON(w, r, &req, bodyLimit); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if err := h.allow(r.Context(), h.limits.LoginAccount, accountKey("tenant:"+req.TenantCode, req.Email)); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	t, err := h.ops.Login(r.Context(), LoginInput(req))
	writeTokens(w, r, t, err)
}

func (h *Handler) platformLogin(w http.ResponseWriter, r *http.Request) {
	if err := h.allow(r.Context(), h.limits.LoginIP, clientIP(r)); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	var req platformLoginRequest
	if err := httpx.DecodeJSON(w, r, &req, bodyLimit); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if err := h.allow(r.Context(), h.limits.LoginAccount, accountKey("platform", req.Email)); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	t, err := h.ops.PlatformLogin(r.Context(), PlatformLoginInput(req))
	writeTokens(w, r, t, err)
}

func (h *Handler) refresh(w http.ResponseWriter, r *http.Request) {
	if err := h.allow(r.Context(), h.limits.RefreshIP, clientIP(r)); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	var req refreshRequest
	if err := httpx.DecodeJSON(w, r, &req, bodyLimit); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	t, err := h.ops.Refresh(r.Context(), req.RefreshToken)
	writeTokens(w, r, t, err)
}

func (h *Handler) platformRefresh(w http.ResponseWriter, r *http.Request) {
	if err := h.allow(r.Context(), h.limits.RefreshIP, clientIP(r)); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	var req refreshRequest
	if err := httpx.DecodeJSON(w, r, &req, bodyLimit); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	t, err := h.ops.PlatformRefresh(r.Context(), req.RefreshToken)
	writeTokens(w, r, t, err)
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	if err := h.ops.Logout(r.Context(), principal.FromContext(r.Context())); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) platformLogout(w http.ResponseWriter, r *http.Request) {
	if err := h.ops.PlatformLogout(r.Context(), principal.FromContext(r.Context())); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeTokens(w http.ResponseWriter, r *http.Request, t Tokens, err error) {
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	// writeJSON already sets Cache-Control: no-store.
	w.Header().Set("Pragma", "no-cache")
	httpx.WriteData(w, r, http.StatusOK, tokenResponse{
		TokenType:             "Bearer",
		AccessToken:           t.AccessToken,
		ExpiresIn:             int64(t.ExpiresIn / time.Second),
		RefreshToken:          t.RefreshToken,
		RefreshTokenExpiresAt: t.RefreshExpiresAt.UTC(),
		SessionID:             t.SessionID,
		UserID:                t.UserID,
		TenantID:              t.TenantID,
		MembershipID:          t.MembershipID,
	})
}
