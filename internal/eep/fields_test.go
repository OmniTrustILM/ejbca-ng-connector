package eep

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

func TestFields_EveryDNCodeHasAnOID(t *testing.T) {
	for id, d := range dnFields {
		_, ok := request.DNOID(d.code)
		assert.True(t, ok, "profile id %d code %s", id, d.code)
		assert.Empty(t, d.san)
	}
	for id, d := range sanFields {
		assert.NotEmpty(t, d.san, "profile id %d", id)
	}
}
