package httpx_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sakibcoolz/USI/internal/platform/httpx"
)

func TestDecodeJSON(t *testing.T) {
	type payload struct {
		Name string `json:"name"`
	}
	tests := []struct {
		name        string
		contentType string
		body        string
		wantStatus  int // 0 means decode succeeds
		wantCode    string
	}{
		{name: "valid", contentType: "application/json", body: `{"name":"acme"}`},
		{name: "charset parameter", contentType: "application/json; charset=utf-8", body: `{"name":"acme"}`},
		{name: "missing content type", body: `{"name":"acme"}`, wantStatus: 415, wantCode: "unsupported_media_type"},
		{name: "wrong content type", contentType: "text/plain", body: `{"name":"acme"}`, wantStatus: 415, wantCode: "unsupported_media_type"},
		{name: "malformed", contentType: "application/json", body: `{"name":`, wantStatus: 400, wantCode: "invalid_json"},
		{name: "empty body", contentType: "application/json", body: ``, wantStatus: 400, wantCode: "invalid_json"},
		{name: "unknown field", contentType: "application/json", body: `{"name":"a","tenant_id":"x"}`, wantStatus: 400, wantCode: "invalid_json"},
		{name: "trailing object", contentType: "application/json", body: `{"name":"a"}{"name":"b"}`, wantStatus: 400, wantCode: "invalid_json"},
		{name: "wrong type", contentType: "application/json", body: `{"name":1}`, wantStatus: 400, wantCode: "invalid_json"},
		{name: "too large", contentType: "application/json", body: `{"name":"` + strings.Repeat("a", 100) + `"}`, wantStatus: 413, wantCode: "payload_too_large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var decodeErr error
			var got payload
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if decodeErr = httpx.DecodeJSON(w, r, &got, 64); decodeErr != nil {
					httpx.WriteError(w, r, decodeErr)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			})
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tt.body))
			if tt.contentType != "" {
				req.Header.Set("Content-Type", tt.contentType)
			}
			rec := serve(h, req)

			if tt.wantStatus == 0 {
				if decodeErr != nil || got.Name != "acme" {
					t.Fatalf("DecodeJSON() error = %v, got = %+v", decodeErr, got)
				}
				return
			}
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if code := decodeError(t, rec.Body).Error.Code; code != tt.wantCode {
				t.Fatalf("code = %q, want %q", code, tt.wantCode)
			}
		})
	}
}
