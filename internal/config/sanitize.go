package config

import "net/url"

// unparseablePlaceholder replaces a URL that cannot be parsed. Echoing the raw
// value could leak a credential embedded in malformed operator input.
const unparseablePlaceholder = "[unparseable]"

// SanitizeURLForLog reduces a URL to scheme, host and path so it can be logged.
// Userinfo and query string are dropped: an OTLP endpoint may carry a bearer
// token in either. An empty input returns empty; an unparseable input is
// redacted wholesale.
func SanitizeURLForLog(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return unparseablePlaceholder
	}
	sanitized := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
	return sanitized.String()
}
