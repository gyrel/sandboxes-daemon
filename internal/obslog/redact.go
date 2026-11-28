package obslog

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
)

var (
	bearerPattern = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}`)
)

// RedactingHandler wraps an existing slog.Handler and automatically redacts
// sensitive credentials, authorization headers, tokens, and keys from all records.
type RedactingHandler struct {
	inner slog.Handler
}

// NewRedactingHandler creates a new RedactingHandler wrapping inner.
func NewRedactingHandler(inner slog.Handler) *RedactingHandler {
	return &RedactingHandler{inner: inner}
}

// Enabled delegates the level check to the wrapped handler.
func (h *RedactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

// Handle sanitizes attributes in the record before delegating to the wrapped handler.
func (h *RedactingHandler) Handle(ctx context.Context, r slog.Record) error { //nolint:gocritic // slog.Handler interface requires by-value Record
	redactedRecord := slog.NewRecord(r.Time, r.Level, RedactString(r.Message), r.PC)
	r.Attrs(func(attr slog.Attr) bool {
		redactedRecord.AddAttrs(RedactAttr(attr))
		return true
	})
	return h.inner.Handle(ctx, redactedRecord)
}

// WithAttrs redacts attrs and returns a new handler wrapping inner.WithAttrs.
func (h *RedactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	redacted := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		redacted[i] = RedactAttr(a)
	}
	return &RedactingHandler{inner: h.inner.WithAttrs(redacted)}
}

// WithGroup delegates group creation to the wrapped handler.
func (h *RedactingHandler) WithGroup(name string) slog.Handler {
	return &RedactingHandler{inner: h.inner.WithGroup(name)}
}

// RedactAttr recursively inspects and redacts sensitive keys or values.
func RedactAttr(attr slog.Attr) slog.Attr {
	key := strings.ToLower(strings.TrimSpace(attr.Key))

	// Match sensitive key names
	switch {
	case isSensitiveKey(key):
		if attr.Value.Kind() == slog.KindString {
			val := attr.Value.String()
			if strings.HasPrefix(strings.ToLower(val), "bearer ") {
				return slog.String(attr.Key, "Bearer [REDACTED]")
			}
		}
		return slog.String(attr.Key, "[REDACTED]")

	case attr.Value.Kind() == slog.KindGroup:
		groupAttrs := attr.Value.Group()
		redactedGroup := make([]slog.Attr, len(groupAttrs))
		for i, child := range groupAttrs {
			redactedGroup[i] = RedactAttr(child)
		}
		return slog.Attr{Key: attr.Key, Value: slog.GroupValue(redactedGroup...)}

	case attr.Value.Kind() == slog.KindString:
		sanitized := RedactString(attr.Value.String())
		return slog.String(attr.Key, sanitized)

	default:
		return attr
	}
}

// RedactString scrubs embedded bearer tokens and authorization values from a string.
func RedactString(s string) string {
	if s == "" {
		return s
	}
	return bearerPattern.ReplaceAllString(s, "Bearer [REDACTED]")
}

func isSensitiveKey(key string) bool {
	switch key {
	case "authorization", "proxy-authorization", "token", "secret", "api_key", "apikey",
		"password", "passwd", "private_key", "access_token", "refresh_token", "client_secret":
		return true
	}
	return strings.Contains(key, "secret") || strings.Contains(key, "token") || strings.Contains(key, "password")
}
