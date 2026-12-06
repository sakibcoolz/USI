// Package apidocs publishes the OpenAPI contract and an interactive
// Swagger UI page from the API's own origin, so "Try it out" needs no CORS
// (ADR 0008).
//
// The page loads a pinned swagger-ui-dist release from a CDN. Subresource
// Integrity hashes bind it to exact bytes, and a strict Content Security
// Policy allows only those files, the page's own init script and requests
// to this origin. The specification itself is always available at
// /openapi.yaml, also without network access to the CDN.
package apidocs

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	"github.com/sakibcoolz/USI/internal/platform/httpx"
)

// Pinned Swagger UI release. To upgrade, change the version and recompute
// both hashes:
//
//	curl -sL https://cdn.jsdelivr.net/npm/swagger-ui-dist@VERSION/FILE | openssl dgst -sha384 -binary | base64
const (
	swaggerUIBase   = "https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.36.0/"
	swaggerUIOrigin = "https://cdn.jsdelivr.net"
	bundleSRI       = "sha384-fUpRgC19yPykTqzdrUbdAg8NTiu16NEKf9U12J+IJWCg8/1mEI8f2+PEIz60Wyd+"
	cssSRI          = "sha384-z/AtSaOHGn5MJ5auAHXUypohywlIWLBZo1jeGmhdpVIbCnFhxAH92cwdV41oyINc"
)

// SpecPath and UIPath are the published routes.
const (
	SpecPath = "/openapi.yaml"
	UIPath   = "/docs"
)

// initScript starts Swagger UI on this origin's specification. The
// validator badge is disabled so the page contacts no third party, and
// authorization is not persisted in browser storage.
const initScript = `window.ui = SwaggerUIBundle({url: "` + SpecPath + `", dom_id: "#swagger-ui", deepLinking: true, validatorUrl: null, persistAuthorization: false});`

var page = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>USI API reference</title>
<link rel="stylesheet" href="` + swaggerUIBase + `swagger-ui.css" integrity="` + cssSRI + `" crossorigin="anonymous">
</head>
<body>
<noscript>This page needs JavaScript. The specification is at <a href="` + SpecPath + `">` + SpecPath + `</a>.</noscript>
<div id="swagger-ui"></div>
<script src="` + swaggerUIBase + `swagger-ui-bundle.js" integrity="` + bundleSRI + `" crossorigin="anonymous"></script>
<script>` + initScript + `</script>
</body>
</html>
`

// contentSecurityPolicy allows the pinned assets, the inline init script
// by hash, and requests to this origin only.
func contentSecurityPolicy() string {
	sum := sha256.Sum256([]byte(initScript))
	return strings.Join([]string{
		"default-src 'none'",
		"script-src " + swaggerUIOrigin + " 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'",
		// Swagger UI sets element styles at runtime.
		"style-src " + swaggerUIOrigin + " 'unsafe-inline'",
		"img-src 'self' data:",
		"connect-src 'self'",
		"base-uri 'none'",
		"form-action 'none'",
		"frame-ancestors 'none'",
	}, "; ")
}

// Handler serves the specification and the UI page.
type Handler struct {
	spec []byte
	csp  string
}

// NewHandler returns a Handler for spec.
func NewHandler(spec []byte) (*Handler, error) {
	if len(spec) == 0 {
		return nil, errors.New("apidocs: empty specification")
	}
	return &Handler{spec: spec, csp: contentSecurityPolicy()}, nil
}

// Routes registers both public routes.
func (h *Handler) Routes(rt *httpx.Router) {
	rt.Handle(httpx.Route{Method: http.MethodGet, Path: SpecPath, Access: httpx.AccessPublic, Handler: http.HandlerFunc(h.serveSpec)})
	rt.Handle(httpx.Route{Method: http.MethodGet, Path: UIPath, Access: httpx.AccessPublic, Handler: http.HandlerFunc(h.serveUI)})
}

func (h *Handler) serveSpec(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(h.spec)
}

func (h *Handler) serveUI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", h.csp)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_, _ = w.Write([]byte(page))
}
