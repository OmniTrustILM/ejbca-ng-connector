// Package bodylog logs EJBCA request and response bodies at DEBUG, with
// passwords, keystores, private keys and authorization values removed. It is
// the only place an EJBCA body reaches a log, and only while the logger is at
// DEBUG; at any other level nothing is rendered.
//
// Redaction removes what it can recognize: the exact secret values the caller
// names (an enrollment password passed as a positional SOAP argument has no
// telling element name), XML elements and JSON fields whose name says
// password, keystore, private key, secret or token, bearer and basic
// credentials, and PEM private key blocks. Subject names and other request
// data stay readable: they are what DEBUG logging is for.
package bodylog

import (
	"context"
	"encoding/json"
	"html"
	"log/slog"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	// Redacted stands in for every removed value.
	Redacted = "***REDACTED***"

	// maxLoggedBytes caps the logged text of one body, after redaction.
	maxLoggedBytes = 8 << 10
	// maxRedactableBytes is the largest body redacted at all; a larger one is
	// reported by size only, because redaction copies the text several times.
	maxRedactableBytes = 1 << 20

	nonTextPlaceholder  = "[non-text body not logged]"
	tooLargePlaceholder = "[body too large to redact, not logged]"
)

// secretName matches the names of elements and fields that hold secrets.
const secretName = `[\w.-]*(?:password|passwd|pwd|keystore|privatekey|private_key|secret|token)[\w.-]*`

var (
	xmlSecret  = regexp.MustCompile(`(?is)(<(?:[\w.-]+:)?` + secretName + `(?:\s[^>]*)?>)(?:<!\[CDATA\[.*?\]\]>|[^<]*)`)
	jsonSecret = regexp.MustCompile(`(?i)("` + secretName + `"\s*:\s*)(?:"(?:[^"\\]|\\.)*"|[^,}\]\s]+)`)
	credential = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`)
	privateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
)

// SecretCarrier is implemented by a request that carries secrets, such as an
// enrollment password, which the body log must remove by value.
type SecretCarrier interface {
	Secrets() []string
}

// SecretsOf returns the secrets of v when it is a SecretCarrier.
func SecretsOf(v any) []string {
	if s, ok := v.(SecretCarrier); ok {
		return s.Secrets()
	}
	return nil
}

// jsonEscape returns s as the inside of a JSON string, as Go encodes it.
func jsonEscape(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return s
	}
	return string(b[1 : len(b)-1])
}

// Scrub returns body as text with every recognizable secret replaced by
// Redacted. secrets are removed by exact value, raw, XML-escaped and
// JSON-escaped.
func Scrub(body []byte, secrets ...string) string {
	text := string(body)
	for _, s := range secrets {
		if s == "" {
			continue
		}
		text = strings.ReplaceAll(text, s, Redacted)
		for _, escaped := range []string{html.EscapeString(s), jsonEscape(s)} {
			if escaped != s {
				text = strings.ReplaceAll(text, escaped, Redacted)
			}
		}
	}
	text = privateKey.ReplaceAllString(text, Redacted)
	text = xmlSecret.ReplaceAllString(text, "${1}"+Redacted)
	text = jsonSecret.ReplaceAllString(text, `${1}"`+Redacted+`"`)
	return credential.ReplaceAllString(text, "${1} "+Redacted)
}

// Log writes msg with the scrubbed body and attrs at DEBUG, and does nothing
// when log is not enabled for DEBUG.
func Log(ctx context.Context, log *slog.Logger, msg string, body []byte, secrets []string, attrs ...any) {
	if !log.Enabled(ctx, slog.LevelDebug) {
		return
	}
	log.DebugContext(ctx, msg, append(attrs, bodyAttrs(body, secrets)...)...)
}

func bodyAttrs(body []byte, secrets []string) []any {
	switch {
	case len(body) > maxRedactableBytes:
		return []any{"body", tooLargePlaceholder, "bodyBytes", len(body), "bodyTruncated", true}
	case !utf8.Valid(body):
		return []any{"body", nonTextPlaceholder, "bodyBytes", len(body), "bodyTruncated", true}
	}
	text := Scrub(body, secrets...)
	truncated := false
	if len(text) > maxLoggedBytes {
		text = strings.ToValidUTF8(text[:maxLoggedBytes], "")
		truncated = true
	}
	return []any{"body", text, "bodyBytes", len(body), "bodyTruncated", truncated}
}
