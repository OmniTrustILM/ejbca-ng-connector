package passwd_test

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"

	"github.com/OmniTrustILM/go-sdk/connector/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/passwd"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

func TestPassword_PinnedDerivation(t *testing.T) {
	// A change here breaks the requests that wait for an approval:
	// printf 'ee-alice\0NONCE' | openssl dgst -sha256 -hmac 'enrollment-key', first 32 hex chars.
	assert.Equal(t, "5f67f9678e187b19152443ed2842318d", passwd.Password("enrollment-key", "ee-alice", "NONCE"))
}

func TestPassword_Deterministic(t *testing.T) {
	a := passwd.Password("key", "alice", "nonce")
	assert.Equal(t, a, passwd.Password("key", "alice", "nonce"))
	assert.NotEqual(t, a, passwd.Password("key", "bob", "nonce"))
	assert.NotEqual(t, a, passwd.Password("other", "alice", "nonce"))
	assert.NotEqual(t, a, passwd.Password("key", "alice", "other"))
	assert.NotEqual(t, a, passwd.Password("key", "alicen", "once"), "username and nonce do not run into each other")
	assert.Regexp(t, `^[0-9a-f]{32}$`, a)
}

func identity() request.Identity {
	return request.Identity{DN: []request.Entry{{Type: "CN", Value: "alice"}, {Type: "O", Value: "Acme"}}}
}

func TestUsername_Methods(t *testing.T) {
	random, err := passwd.Username(attr.UsernameRandom, identity(), "ee-", "-x")
	require.NoError(t, err)
	assert.Regexp(t, regexp.MustCompile(`^ee-[0-9a-f]{16}-x$`), random)
	other, err := passwd.Username(attr.UsernameRandom, identity(), "ee-", "-x")
	require.NoError(t, err)
	assert.NotEqual(t, random, other)

	cn, err := passwd.Username(attr.UsernameCN, identity(), "p-", "")
	require.NoError(t, err)
	assert.Equal(t, "p-alice", cn)

	sum := sha256.Sum256([]byte("CN=alice,O=Acme"))
	want := hex.EncodeToString(sum[:])[:32]
	hash, err := passwd.Username(attr.UsernameSubjectDNHash, identity(), "", "")
	require.NoError(t, err)
	assert.Equal(t, want, hash)
	again, err := passwd.Username(attr.UsernameSubjectDNHash, identity(), "", "")
	require.NoError(t, err)
	assert.Equal(t, hash, again)
}

func first(_ string, err error) error { return err }

func TestUsername_Errors(t *testing.T) {
	_, err := passwd.Username(attr.UsernameCN, request.Identity{DN: []request.Entry{{Type: "O", Value: "Acme"}}}, "", "")
	require.ErrorContains(t, err, "the subject has no CN, which usernameGenMethod CN needs")

	_, err = passwd.Username(attr.UsernameCN, identity(), strings.Repeat("a", 250), "")
	require.ErrorContains(t, err, "the end entity username has 255 characters, which is outside 1 to 250")

	_, err = passwd.Username(attr.UsernameCN, identity(), strings.Repeat("é", 245), "")
	require.NoError(t, err, "the limit counts characters, not bytes")

	_, err = passwd.Username(attr.UsernameRandom, identity(), strings.Repeat("a", 234), "")
	require.NoError(t, err)

	_, err = passwd.Username("NOPE", identity(), "", "")
	require.ErrorContains(t, err, `unknown usernameGenMethod "NOPE"`)

	_, err = passwd.Username(attr.UsernameCN, request.Identity{DN: []request.Entry{{Type: "CN", Value: ""}}}, "", "")
	require.Error(t, err, "an empty result is refused")

	for _, e := range []error{
		first(passwd.Username(attr.UsernameCN, request.Identity{}, "", "")),
		first(passwd.Username(attr.UsernameCN, identity(), strings.Repeat("a", 250), "")),
		first(passwd.Username("NOPE", identity(), "", "")),
	} {
		var se *shared.Error
		require.ErrorAs(t, e, &se)
		assert.Equal(t, "INVALID_REQUEST", se.ErrorCode)
	}
}
