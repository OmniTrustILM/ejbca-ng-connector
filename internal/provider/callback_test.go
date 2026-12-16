package provider

import (
	"context"
	"net/http"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
)

const authzFault = `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault>` +
	`<faultcode>soap:Server</faultcode><faultstring>Administrator CN=ra-admin not authorized</faultstring><detail>` +
	`<ns2:AuthorizationDeniedException xmlns:ns2="http://ws.protocol.core.ejbca.org/"><message>CN=ra-admin</message>` +
	`</ns2:AuthorizationDeniedException></detail></soap:Fault></soap:Body></soap:Envelope>`

func nameAndIDs(entries ...string) string {
	var out string
	for i := 0; i+1 < len(entries); i += 2 {
		out += `<return><id>` + entries[i] + `</id><name>` + entries[i+1] + `</name></return>`
	}
	return out
}

func callbackRequest(e *ejbcaEnv, t *testing.T, uuid, name string, current ...mdl.RequestAttribute) *mdl.AttributeCallbackRequestDto {
	t.Helper()
	return &mdl.AttributeCallbackRequestDto{
		ConnectorInterface: mdl.CONNECTORINTERFACE_AUTHORITY,
		InterfaceVersion:   shared.VersionV3,
		AttributeUuid:      uuid,
		AttributeName:      name,
		ContextAttributes: []mdl.ScopedAttributes{
			{Scope: mdl.RESOURCE_RA_PROFILES, Attributes: []mdl.RequestAttribute{attrtest.String(attr.NameEjbcaURL, "https://elsewhere.example.com")}},
			{Scope: mdl.RESOURCE_AUTHORITIES, Attributes: e.attrs(t, e.serverCA)},
		},
		CurrentAttributes: current,
	}
}

func TestCallback_EndEntityProfiles(t *testing.T) {
	e, calls := caEnv(t, map[string]string{
		"getAuthorizedEndEntityProfiles": soapBody("getAuthorizedEndEntityProfiles",
			nameAndIDs("5", "Server EEP", "1", "EMPTY", "7", "Client EEP")),
	})
	logs := captureLogs(t)
	ctx := context.Background()

	resp, err := newProvider(t).Callback(ctx,
		callbackRequest(e, t, attr.UUIDEndEntityProfile, attr.NameEndEntityProfile))
	require.NoError(t, err)

	assert.Nil(t, resp.Attributes)
	assert.Equal(t, []mdl.BaseAttributeContentDtoV3{
		attr.ProfileContent(attr.NameID{ID: 7, Name: "Client EEP"}),
		attr.ProfileContent(attr.NameID{ID: 1, Name: "EMPTY"}),
		attr.ProfileContent(attr.NameID{ID: 5, Name: "Server EEP"}),
	}, resp.Content)
	assert.Equal(t, "Client EEP", resp.Content[0].ObjectAttributeContentV3.GetReference())
	assert.Equal(t, []call{{Op: "getAuthorizedEndEntityProfiles"}}, *calls)

	assert.Contains(t, logs.String(), attr.NameEndEntityProfile)
	assert.Contains(t, logs.String(), "options=3")
	assert.NotContains(t, logs.String(), testKeystorePassword)
	assert.NotContains(t, logs.String(), e.srv.URL)
}

func TestCallback_FilteredByEndEntityProfile(t *testing.T) {
	e, calls := caEnv(t, map[string]string{
		"getAvailableCertificateProfiles": soapBody("getAvailableCertificateProfiles", nameAndIDs("9", "SERVER", "1", "ENDUSER")),
		"getAvailableCAsInProfile":        soapBody("getAvailableCAsInProfile", nameAndIDs("-1688117755", "Management CA")),
	})
	eep := attrtest.Object(attr.NameEndEntityProfile, 1234567, "Server EEP")

	resp, err := newProvider(t).Callback(context.Background(),
		callbackRequest(e, t, attr.UUIDCertificateProfile, attr.NameCertificateProfile, eep))
	require.NoError(t, err)
	assert.Equal(t, []mdl.BaseAttributeContentDtoV3{
		attr.ProfileContent(attr.NameID{ID: 1, Name: "ENDUSER"}),
		attr.ProfileContent(attr.NameID{ID: 9, Name: "SERVER"}),
	}, resp.Content)

	resp, err = newProvider(t).Callback(context.Background(),
		callbackRequest(e, t, attr.UUIDCertificationAuthority, attr.NameCertificationAuthority, eep))
	require.NoError(t, err)
	assert.Equal(t, []mdl.BaseAttributeContentDtoV3{
		attr.ProfileContent(attr.NameID{ID: -1688117755, Name: "Management CA"}),
	}, resp.Content)

	assert.Equal(t, []call{
		{Op: "getAvailableCertificateProfiles", Args: []string{"1234567"}},
		{Op: "getAvailableCAsInProfile", Args: []string{"1234567"}},
	}, *calls)
}

func TestCallback_EmptyList(t *testing.T) {
	e, _ := caEnv(t, map[string]string{
		"getAuthorizedEndEntityProfiles": soapBody("getAuthorizedEndEntityProfiles", ""),
	})
	resp, err := newProvider(t).Callback(context.Background(),
		callbackRequest(e, t, attr.UUIDEndEntityProfile, attr.NameEndEntityProfile))
	require.NoError(t, err)
	require.NotNil(t, resp.Content, "an empty list must still serialize as content: []")
	assert.Empty(t, resp.Content)
}

func TestCallback_MissingEndEntityProfile(t *testing.T) {
	e, calls := caEnv(t, nil)
	for name, current := range map[string][]mdl.RequestAttribute{
		"absent":    nil,
		"not valid": {attrtest.String(attr.NameEndEntityProfile, "Server EEP")},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newProvider(t).Callback(context.Background(),
				callbackRequest(e, t, attr.UUIDCertificateProfile, attr.NameCertificateProfile, current...))
			se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
			assert.Contains(t, se.Detail, attr.NameEndEntityProfile)
		})
	}
	assert.Empty(t, *calls)
}

func TestCallback_MissingAuthorityScope(t *testing.T) {
	e, calls := caEnv(t, nil)
	req := callbackRequest(e, t, attr.UUIDEndEntityProfile, attr.NameEndEntityProfile)
	req.ContextAttributes = req.ContextAttributes[:1]

	_, err := newProvider(t).Callback(context.Background(), req)
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, string(mdl.RESOURCE_AUTHORITIES))
	assert.Empty(t, *calls)
}

func TestCallback_UnknownAttribute(t *testing.T) {
	e, _ := caEnv(t, nil)
	_, err := newProvider(t).Callback(context.Background(),
		callbackRequest(e, t, "00000000-0000-0000-0000-000000000000", "data_unknown"))
	_ = requireProblem(t, err, http.StatusNotFound, "ATTRIBUTE_DEFINITION_NOT_FOUND")
}

func TestCallback_WrongInterface(t *testing.T) {
	e, _ := caEnv(t, nil)
	req := callbackRequest(e, t, attr.UUIDEndEntityProfile, attr.NameEndEntityProfile)
	req.ConnectorInterface = mdl.CONNECTORINTERFACE_DISCOVERY
	req.InterfaceVersion = shared.VersionV2
	_, err := newProvider(t).Callback(context.Background(), req)
	_ = requireProblem(t, err, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
}

func TestCallback_EJBCAFault(t *testing.T) {
	e, _ := caEnv(t, map[string]string{"getAuthorizedEndEntityProfiles": authzFault})
	_, err := newProvider(t).Callback(context.Background(),
		callbackRequest(e, t, attr.UUIDEndEntityProfile, attr.NameEndEntityProfile))
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameClientKeystore)
	assert.NotContains(t, se.Detail, "ra-admin")
}

func TestCallback_InvalidAuthority(t *testing.T) {
	req := &mdl.AttributeCallbackRequestDto{
		ConnectorInterface: mdl.CONNECTORINTERFACE_AUTHORITY,
		InterfaceVersion:   shared.VersionV3,
		AttributeUuid:      attr.UUIDEndEntityProfile,
		ContextAttributes:  []mdl.ScopedAttributes{{Scope: mdl.RESOURCE_AUTHORITIES}},
	}
	_, err := newProvider(t).Callback(context.Background(), req)
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameEjbcaURL)
}

func discoveryCallbackRequest(e *ejbcaEnv, t *testing.T, uuid, name string) *mdl.AttributeCallbackRequestDto {
	t.Helper()
	return &mdl.AttributeCallbackRequestDto{
		ConnectorInterface: mdl.CONNECTORINTERFACE_DISCOVERY,
		InterfaceVersion:   shared.VersionV2,
		AttributeUuid:      uuid,
		AttributeName:      name,
		CurrentAttributes: []mdl.RequestAttribute{
			attrtest.Authority("3f0e5d1c-2b4a-4c6d-8e9f-0a1b2c3d4e5f", "EJBCA", e.attrs(t, e.serverCA)...),
		},
	}
}

func TestCallback_DiscoveryCAs(t *testing.T) {
	e, calls := caEnv(t, map[string]string{
		"getAvailableCAs": soapBody("getAvailableCAs", nameAndIDs("-1688117755", "Management CA", "12", "Issuing CA")),
	})
	resp, err := newProvider(t).Callback(context.Background(),
		discoveryCallbackRequest(e, t, attr.UUIDDiscoveryCAs, attr.NameDiscoveryCAs))
	require.NoError(t, err)
	assert.Equal(t, []mdl.BaseAttributeContentDtoV3{
		attr.ProfileContent(attr.NameID{ID: 12, Name: "Issuing CA"}),
		attr.ProfileContent(attr.NameID{ID: -1688117755, Name: "Management CA"}),
	}, resp.Content)
	assert.Equal(t, []call{{Op: "getAvailableCAs"}}, *calls)
}

func TestCallback_DiscoveryEndEntityProfiles(t *testing.T) {
	e, calls := caEnv(t, map[string]string{
		"getAuthorizedEndEntityProfiles": soapBody("getAuthorizedEndEntityProfiles",
			nameAndIDs("5", "Server EEP", "1", "EMPTY")),
	})
	resp, err := newProvider(t).Callback(context.Background(),
		discoveryCallbackRequest(e, t, attr.UUIDDiscoveryEEPs, attr.NameDiscoveryEEPs))
	require.NoError(t, err)
	assert.Equal(t, []mdl.BaseAttributeContentDtoV3{
		attr.ProfileContent(attr.NameID{ID: 1, Name: "EMPTY"}),
		attr.ProfileContent(attr.NameID{ID: 5, Name: "Server EEP"}),
	}, resp.Content)
	assert.Equal(t, []call{{Op: "getAuthorizedEndEntityProfiles"}}, *calls)
}

func TestCallback_DiscoveryCertificateProfiles(t *testing.T) {
	e, calls := caEnv(t, map[string]string{
		"getAuthorizedEndEntityProfiles": soapBody("getAuthorizedEndEntityProfiles",
			nameAndIDs("5", "Server EEP", "7", "Client EEP")),
		"getAvailableCertificateProfiles 5": soapBody("getAvailableCertificateProfiles",
			nameAndIDs("9", "SERVER", "1", "ENDUSER")),
		"getAvailableCertificateProfiles 7": soapBody("getAvailableCertificateProfiles",
			nameAndIDs("1", "ENDUSER", "3", "CLIENT")),
	})
	resp, err := newProvider(t).Callback(context.Background(),
		discoveryCallbackRequest(e, t, attr.UUIDDiscoveryCPs, attr.NameDiscoveryCPs))
	require.NoError(t, err)
	assert.Equal(t, []mdl.BaseAttributeContentDtoV3{
		attr.ProfileContent(attr.NameID{ID: 3, Name: "CLIENT"}),
		attr.ProfileContent(attr.NameID{ID: 1, Name: "ENDUSER"}),
		attr.ProfileContent(attr.NameID{ID: 9, Name: "SERVER"}),
	}, resp.Content)
	assert.Equal(t, []call{
		{Op: "getAuthorizedEndEntityProfiles"},
		{Op: "getAvailableCertificateProfiles", Args: []string{"5"}},
		{Op: "getAvailableCertificateProfiles", Args: []string{"7"}},
	}, *calls)
}

func TestCallback_DiscoveryAuthorityRefused(t *testing.T) {
	e, calls := caEnv(t, nil)
	unresolved := e.attrs(t, e.serverCA)
	unresolved[1].RequestAttributeV3.Content[0].ResourceObjectContent.Data.ResourceSecretContentData.Content = nil
	for name, tc := range map[string]struct {
		current  mdl.RequestAttribute
		contains string
	}{
		"other connector": {attrtest.Authority("3f0e5d1c-2b4a-4c6d-8e9f-0a1b2c3d4e5f", "OTPKI",
			attrtest.String("data_baseUrl", "https://otpki.example.com")), "not an EJBCA authority"},
		"unresolved keystore": {attrtest.Authority("3f0e5d1c-2b4a-4c6d-8e9f-0a1b2c3d4e5f", "OTPKI", unresolved...),
			"unresolved reference"},
	} {
		t.Run(name, func(t *testing.T) {
			req := discoveryCallbackRequest(e, t, attr.UUIDDiscoveryCAs, attr.NameDiscoveryCAs)
			req.CurrentAttributes = []mdl.RequestAttribute{tc.current}
			_, err := newProvider(t).Callback(context.Background(), req)
			se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
			assert.Contains(t, se.Detail, `"OTPKI"`)
			assert.Contains(t, se.Detail, tc.contains)
		})
	}
	assert.Empty(t, *calls)
}

func TestCallback_InterfaceMismatch(t *testing.T) {
	e, calls := caEnv(t, nil)
	req := discoveryCallbackRequest(e, t, attr.UUIDDiscoveryCAs, attr.NameDiscoveryCAs)
	req.ConnectorInterface = mdl.CONNECTORINTERFACE_AUTHORITY
	req.InterfaceVersion = shared.VersionV3
	_, err := newProvider(t).Callback(context.Background(), req)
	se := requireProblem(t, err, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	assert.Contains(t, se.Detail, `"discovery"/"v2"`)
	assert.Contains(t, se.Detail, `"authority"/"v3"`)
	assert.Contains(t, se.Detail, attr.UUIDDiscoveryCAs)
	assert.Empty(t, *calls)
}
