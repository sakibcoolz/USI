package health_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sakibcoolz/USI/internal/platform/health"
	"github.com/sakibcoolz/USI/internal/platform/httpx"
)

type fakeChecker struct {
	err   error
	delay time.Duration
}

func (f fakeChecker) PingContext(ctx context.Context) error {
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return f.err
}

func call(t *testing.T, h http.HandlerFunc) (int, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	httpx.WithRequestID(slog.New(slog.DiscardHandler))(h).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not JSON: %v", err)
	}
	return rec.Code, body
}

func TestLiveIgnoresDependencies(t *testing.T) {
	h, err := health.NewHandler(0, health.Check{Name: "postgres", Checker: fakeChecker{err: errors.New("down")}})
	if err != nil {
		t.Fatal(err)
	}
	status, body := call(t, h.Live)
	if status != http.StatusOK || body["data"].(map[string]any)["status"] != "ok" {
		t.Fatalf("Live = %d %v", status, body)
	}
}

func TestReady(t *testing.T) {
	tests := []struct {
		name       string
		checker    fakeChecker
		wantStatus int
	}{
		{name: "dependency up", checker: fakeChecker{}, wantStatus: http.StatusOK},
		{name: "dependency down", checker: fakeChecker{err: errors.New("dial tcp 10.0.0.5:5432: connection refused")}, wantStatus: http.StatusServiceUnavailable},
		{name: "dependency too slow", checker: fakeChecker{delay: time.Second}, wantStatus: http.StatusServiceUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, err := health.NewHandler(50*time.Millisecond, health.Check{Name: "postgres", Checker: tt.checker})
			if err != nil {
				t.Fatal(err)
			}
			status, body := call(t, h.Ready)
			if status != tt.wantStatus {
				t.Fatalf("status = %d, want %d", status, tt.wantStatus)
			}
			if tt.wantStatus == http.StatusOK {
				if body["data"].(map[string]any)["status"] != "ready" {
					t.Fatalf("body = %v", body)
				}
				return
			}
			errBody := body["error"].(map[string]any)
			if errBody["code"] != "service_unavailable" {
				t.Fatalf("code = %v", errBody["code"])
			}
			raw, _ := json.Marshal(body)
			if strings.Contains(string(raw), "10.0.0.5") || strings.Contains(string(raw), "postgres") {
				t.Fatalf("readiness response leaks dependency detail: %s", raw)
			}
		})
	}
}

func TestNewHandlerRejectsIncompleteCheck(t *testing.T) {
	if _, err := health.NewHandler(0, health.Check{Name: "postgres"}); err == nil {
		t.Fatal("NewHandler() error = nil, want error for nil checker")
	}
}
