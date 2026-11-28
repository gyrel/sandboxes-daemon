package obslog

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestLogging_SecretRedactionVerification(t *testing.T) {
	var buf bytes.Buffer
	jsonHandler := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	redactingHandler := NewRedactingHandler(jsonHandler)
	logger := slog.New(redactingHandler)

	const syntheticSecret = "synthetic-token-12345"
	const syntheticBearer = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test"

	logger.InfoContext(context.Background(), "user authentication event",
		slog.String("api_key", syntheticSecret),
		slog.String("authorization", syntheticBearer),
		slog.String("message_field", "contacting upstream with Bearer secret-payload-xyz"),
		slog.Group("nested_credentials",
			slog.String("password", "super-secret-password"),
			slog.String("public_field", "safe-value"),
		),
	)

	loggedOutput := buf.String()

	// Negative assertions: raw secrets must NEVER appear in the log output
	if strings.Contains(loggedOutput, syntheticSecret) {
		t.Fatalf("CRITICAL: raw secret %q leaked into log output: %s", syntheticSecret, loggedOutput)
	}
	if strings.Contains(loggedOutput, "secret-payload-xyz") {
		t.Fatalf("CRITICAL: bearer token payload leaked into log output: %s", loggedOutput)
	}
	if strings.Contains(loggedOutput, "super-secret-password") {
		t.Fatalf("CRITICAL: raw password leaked into log output: %s", loggedOutput)
	}

	// Positive assertions: verify redaction placeholders and safe values
	var record map[string]any
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		t.Fatalf("failed to parse JSON log record: %v", err)
	}

	if record["api_key"] != "[REDACTED]" {
		t.Errorf("api_key = %v, want [REDACTED]", record["api_key"])
	}
	if record["authorization"] != "Bearer [REDACTED]" {
		t.Errorf("authorization = %v, want Bearer [REDACTED]", record["authorization"])
	}

	nested, ok := record["nested_credentials"].(map[string]any)
	if !ok {
		t.Fatalf("nested_credentials is not an object: %v", record["nested_credentials"])
	}
	if nested["password"] != "[REDACTED]" {
		t.Errorf("nested.password = %v, want [REDACTED]", nested["password"])
	}
	if nested["public_field"] != "safe-value" {
		t.Errorf("nested.public_field = %v, want safe-value", nested["public_field"])
	}
}
