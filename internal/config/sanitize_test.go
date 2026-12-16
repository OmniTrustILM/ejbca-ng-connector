package config_test

import (
	"strings"
	"testing"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/config"
)

func TestSanitizeURLForLog(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "empty stays empty", raw: "", want: ""},
		{name: "plain url survives", raw: "https://otel:4318/v1/traces", want: "https://otel:4318/v1/traces"},
		{name: "userinfo removed", raw: "https://user:pass@otel:4318/v1/traces", want: "https://otel:4318/v1/traces"},
		{name: "query removed", raw: "https://otel:4318/v1/traces?token=abc", want: "https://otel:4318/v1/traces"},
		{name: "unparseable is redacted wholesale", raw: "://:::", want: "[unparseable]"},
		{name: "scheme-less host:port is redacted wholesale", raw: "localhost:4318", want: "[unparseable]"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := config.SanitizeURLForLog(tt.raw)
			if got != tt.want {
				t.Errorf("SanitizeURLForLog(%q) = %q, want %q", tt.raw, got, tt.want)
			}
			if strings.Contains(got, "pass") || strings.Contains(got, "token") {
				t.Errorf("sanitized value %q still carries a credential", got)
			}
		})
	}
}
