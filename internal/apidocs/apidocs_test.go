package apidocs

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sakibcoolz/USI/api"
	"github.com/sakibcoolz/USI/internal/platform/httpx"
)

func serve(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	h, err := NewHandler(api.Spec)
	if err != nil {
		t.Fatal(err)
	}
	rt := &httpx.Router{}
	h.Routes(rt)
	rec := httptest.NewRecorder()
	rt.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestServesTheEmbeddedSpecification(t *testing.T) {
	rec := serve(t, SpecPath)
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/yaml") {
		t.Fatalf("GET %s = %d %q", SpecPath, rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec.Body.String() != string(api.Spec) || !strings.HasPrefix(rec.Body.String(), "openapi: 3.1") {
		t.Fatal("served specification differs from api/openapi.yaml")
	}
}

func TestUIPageIsLockedDown(t *testing.T) {
	rec := serve(t, UIPath)
	body, csp := rec.Body.String(), rec.Header().Get("Content-Security-Policy")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("GET %s = %d", UIPath, rec.Code)
	}
	// Every external asset is pinned and integrity-checked.
	if strings.Count(body, swaggerUIBase) != 2 || strings.Count(body, `integrity="sha384-`) != 2 || strings.Contains(body, "@latest") {
		t.Fatalf("assets are not pinned with SRI:\n%s", body)
	}
	// The inline script is allowed by its exact hash, and nothing else
	// inline may run.
	sum := sha256.Sum256([]byte(initScript))
	if !strings.Contains(body, "<script>"+initScript+"</script>") || !strings.Contains(csp, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") {
		t.Fatalf("init script hash missing from CSP: %s", csp)
	}
	for _, want := range []string{"default-src 'none'", "connect-src 'self'", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP lacks %q: %s", want, csp)
		}
	}
	if strings.Contains(csp, "script-src 'unsafe-inline'") || strings.Contains(csp, "*") {
		t.Errorf("CSP is too broad: %s", csp)
	}
	if !strings.Contains(initScript, "validatorUrl: null") || !strings.Contains(initScript, `url: "/openapi.yaml"`) {
		t.Errorf("init script contacts a third party or another spec: %s", initScript)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("headers = %v", rec.Header())
	}
}

func TestNewHandlerRejectsEmptySpec(t *testing.T) {
	if _, err := NewHandler(nil); err == nil {
		t.Fatal("NewHandler(nil) = nil error")
	}
}
