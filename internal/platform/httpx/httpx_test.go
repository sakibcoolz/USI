package httpx_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/platform/httpx"
)

type errorResponse struct {
	Error struct {
		Code    string              `json:"code"`
		Message string              `json:"message"`
		Details []apperr.FieldError `json:"details"`
	} `json:"error"`
	Meta struct {
		RequestID string `json:"request_id"`
	} `json:"meta"`
}

func decodeError(t *testing.T, body io.Reader) errorResponse {
	t.Helper()
	var got errorResponse
	if err := json.NewDecoder(body).Decode(&got); err != nil {
		t.Fatalf("decode error envelope: %v", err)
	}
	return got
}

// serve runs h behind the standard middleware with a discarded logger.
func serve(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	logger := slog.New(slog.DiscardHandler)
	rec := httptest.NewRecorder()
	httpx.Chain(h, httpx.WithRequestID(logger), httpx.WithAccessLog, httpx.WithRecovery).ServeHTTP(rec, req)
	return rec
}

func TestMapError(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"validation", apperr.Invalid(apperr.FieldError{Field: "name", Reason: "required"}), 422, "validation_failed"},
		{"bare validation", apperr.ErrValidation, 422, "validation_failed"},
		{"not found wrapped", fmt.Errorf("get tenant: %w", apperr.ErrNotFound), 404, "resource_not_found"},
		{"conflict", apperr.ErrConflict, 409, "conflict"},
		{"unauthenticated", apperr.ErrUnauthenticated, 401, "authentication_required"},
		{"invalid credentials", apperr.ErrInvalidCredentials, 401, "invalid_credentials"},
		{"token expired wrapped", fmt.Errorf("verify: %w", apperr.ErrTokenExpired), 401, "token_expired"},
		{"session revoked", apperr.ErrSessionRevoked, 401, "session_revoked"},
		{"permission denied", apperr.ErrPermissionDenied, 403, "permission_denied"},
		{"unavailable", apperr.ErrUnavailable, 503, "service_unavailable"},
		{"rate limited", fmt.Errorf("login: %w", &apperr.RateLimitedError{RetryAfter: time.Second}), 429, "rate_limited"},
		{"unknown", errors.New("pq: relation users_secret_idx violated"), 500, "internal_error"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := httpx.MapError(tt.err)
			if got.Status != tt.wantStatus || got.Body.Code != tt.wantCode {
				t.Fatalf("MapError() = %d %s, want %d %s", got.Status, got.Body.Code, tt.wantStatus, tt.wantCode)
			}
			if strings.Contains(got.Body.Message, "users_secret_idx") {
				t.Fatalf("public message leaks internal detail: %q", got.Body.Message)
			}
		})
	}
}

func TestWriteErrorEnvelope(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteError(w, r, apperr.Invalid(apperr.FieldError{Field: "email", Reason: "invalid_format"}))
	})
	rec := serve(h, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q", ct)
	}
	got := decodeError(t, rec.Body)
	if got.Error.Code != "validation_failed" || got.Error.Message != "The request is invalid." {
		t.Fatalf("error = %+v", got.Error)
	}
	if len(got.Error.Details) != 1 || got.Error.Details[0] != (apperr.FieldError{Field: "email", Reason: "invalid_format"}) {
		t.Fatalf("details = %+v", got.Error.Details)
	}
	if got.Meta.RequestID == "" || got.Meta.RequestID != rec.Header().Get(httpx.HeaderRequestID) {
		t.Fatalf("meta.request_id = %q, header = %q; want equal and non-empty", got.Meta.RequestID, rec.Header().Get(httpx.HeaderRequestID))
	}
}

func TestWriteErrorRetryAfter(t *testing.T) {
	for _, tt := range []struct {
		after time.Duration
		want  string
	}{{0, "1"}, {300 * time.Millisecond, "1"}, {time.Second, "1"}, {1500 * time.Millisecond, "2"}, {15 * time.Minute, "900"}} {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpx.WriteError(w, r, fmt.Errorf("x: %w", &apperr.RateLimitedError{RetryAfter: tt.after}))
		})
		rec := serve(h, httptest.NewRequest(http.MethodPost, "/", nil))
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != tt.want {
			t.Errorf("%s: status %d Retry-After %q, want 429 %q", tt.after, rec.Code, rec.Header().Get("Retry-After"), tt.want)
		}
	}
}

func TestWritePageEncodesEmptyCollection(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpx.WritePage(w, r, []string{}, 20, nil)
	})
	rec := serve(h, httptest.NewRequest(http.MethodGet, "/", nil))

	var got map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if string(got["data"]) != "[]" {
		t.Fatalf("data = %s, want []", got["data"])
	}
	var meta map[string]any
	if err := json.Unmarshal(got["meta"], &meta); err != nil {
		t.Fatal(err)
	}
	if meta["page_size"] != float64(20) || meta["next_cursor"] != nil {
		t.Fatalf("meta = %v", meta)
	}
	if _, ok := meta["next_cursor"]; !ok {
		t.Fatal("next_cursor must be present as null")
	}
}

func TestRequestID(t *testing.T) {
	tests := []struct {
		name     string
		incoming string
		keep     bool
	}{
		{name: "generated when absent", incoming: "", keep: false},
		{name: "client value kept", incoming: "abc-123_x.y", keep: true},
		{name: "unsafe characters replaced", incoming: "abc\ninjected", keep: false},
		{name: "oversized replaced", incoming: strings.Repeat("a", 65), keep: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var seen string
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen = httpx.RequestID(r.Context())
			})
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.incoming != "" {
				req.Header.Set(httpx.HeaderRequestID, tt.incoming)
			}
			rec := serve(h, req)

			if seen == "" || rec.Header().Get(httpx.HeaderRequestID) != seen {
				t.Fatalf("context id %q, header %q", seen, rec.Header().Get(httpx.HeaderRequestID))
			}
			if (seen == tt.incoming) != tt.keep {
				t.Fatalf("id = %q, incoming %q, keep = %v", seen, tt.incoming, tt.keep)
			}
			if !tt.keep && len(seen) != 32 {
				t.Fatalf("generated id %q, want 32 hex characters", seen)
			}
		})
	}
}

func TestRecoveryReturnsInternalError(t *testing.T) {
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom: secret detail") })
	rec := serve(h, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "secret detail") {
		t.Fatal("panic value leaked to client")
	}
	if got := decodeError(t, rec.Body); got.Error.Code != "internal_error" {
		t.Fatalf("code = %q", got.Error.Code)
	}
}

func TestAccessLogOmitsSensitiveData(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))

	rt := &httpx.Router{}
	rt.Handle(httpx.Route{Method: http.MethodGet, Path: "/items/{id}", Access: httpx.AccessPublic,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })})
	h := httpx.Chain(rt.Handler(), httpx.WithRequestID(logger), httpx.WithAccessLog, httpx.WithRecovery)

	req := httptest.NewRequest(http.MethodGet, "/items/42?token=abc", nil)
	req.Header.Set("Authorization", "Bearer very-secret")
	h.ServeHTTP(httptest.NewRecorder(), req)

	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("log line is not JSON: %v: %s", err, buf.String())
	}
	if line["route"] != "GET /items/{id}" || line["status"] != float64(http.StatusTeapot) || line["request_id"] == "" {
		t.Fatalf("log line = %v", line)
	}
	for _, leak := range []string{"very-secret", "token=abc", "/items/42"} {
		if strings.Contains(buf.String(), leak) {
			t.Errorf("access log contains %q: %s", leak, buf.String())
		}
	}
}

func TestUnauthorizedCarriesChallenge(t *testing.T) {
	for _, err := range []error{apperr.ErrUnauthenticated, apperr.ErrTokenExpired} {
		rec := serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { httpx.WriteError(w, r, err) }),
			httptest.NewRequest(http.MethodGet, "/", nil))
		if got := rec.Header().Get("WWW-Authenticate"); got != `Bearer realm="usi"` {
			t.Fatalf("%v: WWW-Authenticate = %q", err, got)
		}
	}
	rec := serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { httpx.WriteError(w, r, apperr.ErrPermissionDenied) }),
		httptest.NewRequest(http.MethodGet, "/", nil))
	if got := rec.Header().Get("WWW-Authenticate"); got != "" {
		t.Fatalf("403 carries WWW-Authenticate %q", got)
	}
}
