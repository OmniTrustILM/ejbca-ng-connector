package provider

import (
	"context"
	"net/http"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
)

func certificateTypesRequest(e *ejbcaEnv, t *testing.T, ra []mdl.RequestAttribute) *mdl.CertificateTypesRequestDtoV3 {
	t.Helper()
	req := mdl.NewCertificateTypesRequestDtoV3(e.attrs(t, e.serverCA))
	req.RaProfileAttributes = ra
	return req
}

func supported(types ...mdl.CertificateType) []mdl.SupportedCertificateTypeDtoV3 {
	out := []mdl.SupportedCertificateTypeDtoV3{}
	for _, ct := range types {
		out = append(out, *mdl.NewSupportedCertificateTypeDtoV3(ct))
	}
	return out
}

func TestCertificateTypes_RAProfile(t *testing.T) {
	root := issue(t, "root", nil, true).cert.Raw
	for name, tc := range map[string]struct {
		chain string
		want  []mdl.SupportedCertificateTypeDtoV3
	}{
		"X.509 CA":    {entry(root), supported(mdl.CERTIFICATETYPE_X_509)},
		"CVC CA":      {entry(cvcFixture(t, "dv.cvc-der")) + entry(cvcFixture(t, "cvca.cvc-der")), supported(mdl.CERTIFICATETYPE_CVC)},
		"empty chain": {"", supported()},
	} {
		t.Run(name, func(t *testing.T) {
			e, calls := caEnv(t, map[string]string{"getLastCAChain": soapBody("getLastCAChain", tc.chain)})
			logs := captureLogs(t)

			types, err := newProvider(t).CertificateTypes(context.Background(), certificateTypesRequest(e, t, raProfile("Some CA")))
			require.NoError(t, err)
			assert.Equal(t, tc.want, types)
			assert.Equal(t, []call{{Op: "getLastCAChain", Args: []string{"Some CA"}}}, *calls)
			assert.Contains(t, logs.String(), "certificate types listed")
		})
	}
}

func TestCertificateTypes_RAProfileWithoutCA(t *testing.T) {
	e, calls := caEnv(t, nil)
	_, err := newProvider(t).CertificateTypes(context.Background(), certificateTypesRequest(e, t,
		enrollRAProfile(attr.UsernameCN)[:2]))
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameCertificationAuthority)
	assert.Empty(t, *calls)
}

func TestCertificateTypes_Authority(t *testing.T) {
	root := issue(t, "root", nil, true).cert.Raw
	cas := `<return><id>1</id><name>CVCA</name></return><return><id>2</id><name>Root</name></return>` +
		`<return><id>3</id><name>Empty</name></return><return><id>4</id><name>Sub</name></return>`
	e, calls := caEnv(t, map[string]string{
		"getAvailableCAs":     soapBody("getAvailableCAs", cas),
		"getLastCAChain CVCA": soapBody("getLastCAChain", entry(cvcFixture(t, "cvca.cvc-der"))),
		"getLastCAChain Root": soapBody("getLastCAChain", entry(root)),
		"getLastCAChain Sub":  soapBody("getLastCAChain", entry(root)),
		"getLastCAChain":      soapBody("getLastCAChain", ""),
	})

	types, err := newProvider(t).CertificateTypes(context.Background(), certificateTypesRequest(e, t, nil))
	require.NoError(t, err)
	assert.Equal(t, supported(mdl.CERTIFICATETYPE_X_509, mdl.CERTIFICATETYPE_CVC), types, "X.509 first, each once")
	assert.Equal(t, []call{
		{Op: "getAvailableCAs"},
		{Op: "getLastCAChain", Args: []string{"CVCA"}},
		{Op: "getLastCAChain", Args: []string{"Root"}},
		{Op: "getLastCAChain", Args: []string{"Empty"}},
		{Op: "getLastCAChain", Args: []string{"Sub"}},
	}, *calls)
}

func TestCertificateTypes_Problems(t *testing.T) {
	for name, answers := range map[string]map[string]string{
		"CA list refused": {"getAvailableCAs": authzFault},
		"chain refused": {
			"getAvailableCAs": soapBody("getAvailableCAs", `<return><id>1</id><name>Root</name></return>`),
			"getLastCAChain":  authzFault,
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := caEnv(t, answers)
			_, err := newProvider(t).CertificateTypes(context.Background(), certificateTypesRequest(e, t, nil))
			se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
			assert.Contains(t, se.Detail, attr.NameClientKeystore)
		})
	}

	_, err := newProvider(t).CertificateTypes(context.Background(), mdl.NewCertificateTypesRequestDtoV3(nil))
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameEjbcaURL)
}
