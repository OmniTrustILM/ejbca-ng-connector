package soap_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
)

func TestRevokeCert_Request(t *testing.T) {
	c, got := server(t, http.StatusOK, fixture(t, "revokeCert-response.xml"))

	require.NoError(t, c.Revoke(context.Background(), "CN=Management CA,O=Acme", "7F3A0B", 1))

	op := parseRequest(t, *got)
	assert.Equal(t, "revokeCert", op.XMLName.Local)
	var args [][2]string
	for _, a := range op.Args {
		args = append(args, [2]string{a.XMLName.Local, a.Value})
	}
	assert.Equal(t, [][2]string{{"arg0", "CN=Management CA,O=Acme"}, {"arg1", "7F3A0B"}, {"arg2", "1"}}, args)
}

func TestRevokeCert_Fault(t *testing.T) {
	c, _ := server(t, http.StatusInternalServerError, fixture(t, "fault-NotFoundException.xml"))
	require.ErrorIs(t, c.Revoke(context.Background(), "CN=x", "01", 0), soap.ErrNotFound)
}
