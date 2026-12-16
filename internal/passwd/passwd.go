// Package passwd derives the EJBCA end entity username and its enrollment
// password: the username decides which end entity a request lands on, the
// password ties an enrollment to the end entity write of the same request and
// is only ever shown to EJBCA.
package passwd

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"unicode/utf8"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

const (
	maxUsernameLength = 250
	randomBytes       = 8
	dnHashChars       = 32
	passwordBytes     = 16
)

// Username derives the end entity username from the subject according to m:
// prefix + core + postfix, where the core is random, the CN, or a hash of the
// subject DN.
func Username(m attr.UsernameMethod, id request.Identity, prefix, postfix string) (string, error) {
	var core string
	switch m {
	case attr.UsernameRandom:
		b := make([]byte, randomBytes)
		if _, err := rand.Read(b); err != nil {
			return "", fmt.Errorf("generate a random username: %w", err)
		}
		core = hex.EncodeToString(b)
	case attr.UsernameCN:
		core = id.CN()
		if core == "" {
			return "", request.Invalid("the subject has no CN, which usernameGenMethod CN needs")
		}
	case attr.UsernameSubjectDNHash:
		sum := sha256.Sum256([]byte(id.DNString()))
		core = hex.EncodeToString(sum[:])[:dnHashChars]
	default:
		return "", request.Invalid(fmt.Sprintf("unknown usernameGenMethod %q", m))
	}
	name := prefix + core + postfix
	if n := utf8.RuneCountInString(name); n < 1 || n > maxUsernameLength {
		return "", request.Invalid(fmt.Sprintf("the end entity username has %d characters, which is outside 1 to %d", n, maxUsernameLength))
	}
	return name, nil
}

// Password derives the enrollment password of one request for username: the
// hex of the first 16 bytes of HMAC-SHA256 keyed with key. The nonce makes it
// differ between requests for the same end entity. It is not secret: without
// key it does not reveal the password.
func Password(key, username, nonce string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(username + "\x00" + nonce))
	return hex.EncodeToString(mac.Sum(nil)[:passwordBytes])
}
