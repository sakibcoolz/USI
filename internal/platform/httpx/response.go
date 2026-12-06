// Package httpx holds HTTP transport primitives shared by every handler: the
// standard response envelope, the single mapping from error classes to public
// errors, JSON request decoding, middleware and the route table.
//
// It contains no business rules. Domain packages must not import it.
package httpx

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
)

// Meta is the metadata object present on every response.
type Meta struct {
	RequestID string `json:"request_id"`
}

// PageMeta is the metadata object for collection responses.
type PageMeta struct {
	RequestID  string  `json:"request_id"`
	PageSize   int     `json:"page_size"`
	NextCursor *string `json:"next_cursor"`
}

type dataEnvelope struct {
	Data any `json:"data"`
	Meta any `json:"meta"`
}

// ErrorBody is the public error object.
type ErrorBody struct {
	Code    string              `json:"code"`
	Message string              `json:"message"`
	Details []apperr.FieldError `json:"details,omitempty"`
}

type errorEnvelope struct {
	Error ErrorBody `json:"error"`
	Meta  Meta      `json:"meta"`
}

// WriteData writes {"data": data, "meta": {"request_id": ...}}.
func WriteData(w http.ResponseWriter, r *http.Request, status int, data any) {
	writeJSON(w, r, status, dataEnvelope{Data: data, Meta: Meta{RequestID: RequestID(r.Context())}})
}

// WritePage writes a collection envelope with pagination metadata.
// items must be a non-nil slice so it encodes as [] rather than null.
func WritePage(w http.ResponseWriter, r *http.Request, items any, pageSize int, nextCursor *string) {
	writeJSON(w, r, http.StatusOK, dataEnvelope{
		Data: items,
		Meta: PageMeta{RequestID: RequestID(r.Context()), PageSize: pageSize, NextCursor: nextCursor},
	})
}

// WriteError maps err to its public representation and writes it. Causes of
// unexpected failures (500) are logged here, once, and never sent to the
// client. Expected failures such as 503 from readiness are logged by the code
// that detects them.
func WriteError(w http.ResponseWriter, r *http.Request, err error) {
	pub := MapError(err)
	if pub.Status == http.StatusInternalServerError {
		Logger(r.Context()).ErrorContext(r.Context(), "request failed",
			slog.Int("status", pub.Status),
			slog.String("code", pub.Body.Code),
			slog.String("error", err.Error()),
		)
	}
	if pub.Status == http.StatusUnauthorized {
		// RFC 6750: tell the client which scheme to use.
		w.Header().Set("WWW-Authenticate", `Bearer realm="usi"`)
	}
	var rl *apperr.RateLimitedError
	if errors.As(err, &rl) {
		// Whole seconds, rounded up, never below one (RFC 9110 10.2.3).
		secs := max(int64((rl.RetryAfter+time.Second-1)/time.Second), 1)
		w.Header().Set("Retry-After", strconv.FormatInt(secs, 10))
	}
	writeJSON(w, r, pub.Status, errorEnvelope{Error: pub.Body, Meta: Meta{RequestID: RequestID(r.Context())}})
}

func writeJSON(w http.ResponseWriter, r *http.Request, status int, body any) {
	b, err := json.Marshal(body)
	if err != nil {
		Logger(r.Context()).ErrorContext(r.Context(), "encode response", slog.String("error", err.Error()))
		status = http.StatusInternalServerError
		b, _ = json.Marshal(errorEnvelope{Error: internalError, Meta: Meta{RequestID: RequestID(r.Context())}})
	}
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// Public error codes. Keep in sync with docs/error-catalog.md and
// api/openapi.yaml.
const (
	CodeInvalidJSON          = "invalid_json"
	CodeValidationFailed     = "validation_failed"
	CodeAuthRequired         = "authentication_required"
	CodeInvalidCredentials   = "invalid_credentials"
	CodeTokenExpired         = "token_expired"
	CodeSessionRevoked       = "session_revoked"
	CodePermissionDenied     = "permission_denied"
	CodeResourceNotFound     = "resource_not_found"
	CodeMethodNotAllowed     = "method_not_allowed"
	CodeConflict             = "conflict"
	CodePayloadTooLarge      = "payload_too_large"
	CodeUnsupportedMediaType = "unsupported_media_type"
	CodeInternalError        = "internal_error"
	CodeServiceUnavailable   = "service_unavailable"
	CodeRateLimited          = "rate_limited"
)

var internalError = ErrorBody{Code: CodeInternalError, Message: "An unexpected error occurred."}

// PublicError is the client-facing form of an error.
type PublicError struct {
	Status int
	Body   ErrorBody
}

// transportError is an error class that only exists at the HTTP boundary.
type transportError struct {
	status int
	body   ErrorBody
}

func (e *transportError) Error() string { return e.body.Message }

var (
	errInvalidJSON          = &transportError{http.StatusBadRequest, ErrorBody{Code: CodeInvalidJSON, Message: "The request body is not valid JSON."}}
	errPayloadTooLarge      = &transportError{http.StatusRequestEntityTooLarge, ErrorBody{Code: CodePayloadTooLarge, Message: "The request body is too large."}}
	errUnsupportedMediaType = &transportError{http.StatusUnsupportedMediaType, ErrorBody{Code: CodeUnsupportedMediaType, Message: "Content-Type must be application/json."}}
	errMethodNotAllowed     = &transportError{http.StatusMethodNotAllowed, ErrorBody{Code: CodeMethodNotAllowed, Message: "The method is not allowed for this resource."}}
)

// MapError is the single place that converts error classes into public HTTP
// errors. Unknown errors become 500 internal_error with a generic message.
func MapError(err error) PublicError {
	var te *transportError
	if errors.As(err, &te) {
		return PublicError{Status: te.status, Body: te.body}
	}

	var verr *apperr.ValidationError
	switch {
	case errors.As(err, &verr):
		return PublicError{http.StatusUnprocessableEntity, ErrorBody{
			Code: CodeValidationFailed, Message: "The request is invalid.", Details: verr.Fields,
		}}
	case errors.Is(err, apperr.ErrValidation):
		return PublicError{http.StatusUnprocessableEntity, ErrorBody{Code: CodeValidationFailed, Message: "The request is invalid."}}
	case errors.Is(err, apperr.ErrNotFound):
		return PublicError{http.StatusNotFound, ErrorBody{Code: CodeResourceNotFound, Message: "The requested resource was not found."}}
	case errors.Is(err, apperr.ErrConflict):
		return PublicError{http.StatusConflict, ErrorBody{Code: CodeConflict, Message: "The request conflicts with the current state of the resource."}}
	case errors.Is(err, apperr.ErrInvalidCredentials):
		return PublicError{http.StatusUnauthorized, ErrorBody{Code: CodeInvalidCredentials, Message: "The credentials are not valid."}}
	case errors.Is(err, apperr.ErrTokenExpired):
		return PublicError{http.StatusUnauthorized, ErrorBody{Code: CodeTokenExpired, Message: "The token has expired."}}
	case errors.Is(err, apperr.ErrSessionRevoked):
		return PublicError{http.StatusUnauthorized, ErrorBody{Code: CodeSessionRevoked, Message: "The session is no longer active."}}
	case errors.Is(err, apperr.ErrUnauthenticated):
		return PublicError{http.StatusUnauthorized, ErrorBody{Code: CodeAuthRequired, Message: "Authentication is required."}}
	case errors.Is(err, apperr.ErrPermissionDenied):
		return PublicError{http.StatusForbidden, ErrorBody{Code: CodePermissionDenied, Message: "You do not have permission to perform this action."}}
	case errors.Is(err, apperr.ErrRateLimited):
		return PublicError{http.StatusTooManyRequests, ErrorBody{Code: CodeRateLimited, Message: "Too many requests. Try again later."}}
	case errors.Is(err, apperr.ErrUnavailable):
		return PublicError{http.StatusServiceUnavailable, ErrorBody{Code: CodeServiceUnavailable, Message: "The service is temporarily unavailable."}}
	default:
		return PublicError{http.StatusInternalServerError, internalError}
	}
}
