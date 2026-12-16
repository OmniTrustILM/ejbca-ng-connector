package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/passwd"
)

func registrationRequest(e *ejbcaEnv, t *testing.T) *mdl.CertificateRegistrationRequestDtoV3 {
	t.Helper()
	req := mdl.NewCertificateRegistrationRequestDtoV3(e.attrs(t, e.serverCA), enrollRAProfile(attr.UsernameCN))
	req.RequestContent = structuredContent("alice", "a.example")
	req.Attributes = []mdl.RequestAttribute{
		attrtest.String(attr.NameEmail, "alice@example.com"),
		attrtest.Text(attr.NameExtensionData, "1.2.3.4=blue"),
	}
	return req
}

func TestRegister_CreatesEndEntity(t *testing.T) {
	e, calls := enrollEnv(t, nil, nil)
	logs := captureLogs(t)

	resp, accepted, err := enrollProvider(t).Register(context.Background(), registrationRequest(e, t))
	require.NoError(t, err)
	assert.False(t, accepted)
	assert.Nil(t, resp.CertificateData)
	assert.Equal(t, attr.CertificateMeta("ee-alice", testRA), resp.Meta)

	assert.Equal(t, []string{"getProfile", "findUser", "editUser"}, ops(*calls), "nothing is enrolled")
	password := passwd.Password(enrollmentKey, "ee-alice")
	assert.Equal(t, soap.UserData{
		Username: "ee-alice", Password: password,
		SubjectDN: "CN=alice,O=Acme", SubjectAltName: "dNSName=a.example", Email: "alice@example.com",
		ExtendedInformation:  []soap.ExtendedInformation{{Name: "1.2.3.4", Value: "blue"}},
		EndEntityProfileName: "Server EEP", CertificateProfileName: "SERVER", CAName: "Management CA",
		Status: soap.StatusNew, TokenType: soap.TokenUserGenerated, SendNotification: true,
	}, editedUser(t, *calls))

	body, err := json.Marshal(resp)
	require.NoError(t, err)
	assert.NotContains(t, string(body), password)
	assert.NotContains(t, logs.String(), password)
	assert.Contains(t, logs.String(), "end entity registered")
	assert.Contains(t, logs.String(), "username=ee-alice")
}

func TestRegister_NeedsContent(t *testing.T) {
	e, calls := enrollEnv(t, nil, nil)
	req := registrationRequest(e, t)
	req.RequestContent = nil

	_, _, err := enrollProvider(t).Register(context.Background(), req)
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Equal(t, "registration needs structured request content", se.Detail)
	assert.Empty(t, *calls)
}

func TestRegister_InvalidInput(t *testing.T) {
	for name, mutate := range map[string]func(*mdl.CertificateRegistrationRequestDtoV3){
		"bad content": func(r *mdl.CertificateRegistrationRequestDtoV3) {
			r.RequestContent.Subject = []mdl.RdnEntry{{Type: "PSEUDONYM", Value: "x"}}
		},
		"missing EEP": func(r *mdl.CertificateRegistrationRequestDtoV3) { r.RaProfileAttributes = r.RaProfileAttributes[1:] },
		"bad extensions": func(r *mdl.CertificateRegistrationRequestDtoV3) {
			r.Attributes = []mdl.RequestAttribute{attrtest.Text(attr.NameExtensionData, "x")}
		},
		"CN method no CN": func(r *mdl.CertificateRegistrationRequestDtoV3) { r.RequestContent.Subject = nil },
		"no authority":    func(r *mdl.CertificateRegistrationRequestDtoV3) { r.AuthorityAttributes = nil },
	} {
		t.Run(name, func(t *testing.T) {
			e, calls := enrollEnv(t, nil, nil)
			req := registrationRequest(e, t)
			mutate(req)
			_, _, err := enrollProvider(t).Register(context.Background(), req)
			_ = requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
			assert.Empty(t, *calls)
		})
	}
}

func TestRegister_OtherProfile_Conflict(t *testing.T) {
	e, calls := enrollEnv(t, nil, map[string]string{"findUser": foundUser(t, soap.UserData{
		Username: "ee-alice", EndEntityProfileName: "Server EEP", CAName: "Other CA",
	})})

	_, _, err := enrollProvider(t).Register(context.Background(), registrationRequest(e, t))
	se := requireProblem(t, err, http.StatusConflict, "RESOURCE_ALREADY_EXISTS")
	assert.Equal(t, conflictText, se.Detail)
	assert.Equal(t, []string{"getProfile", "findUser"}, ops(*calls), "the other end entity is left untouched")
}

func TestRegister_EditUserRefused(t *testing.T) {
	e, _ := enrollEnv(t, nil, map[string]string{"editUser": soapFault(t, "ApprovalException")})

	_, _, err := enrollProvider(t).Register(context.Background(), registrationRequest(e, t))
	_ = requireProblem(t, err, http.StatusConflict, "POLICY_VIOLATION")
}

func TestRegister_NewEndEntityEditRefused(t *testing.T) {
	e, _ := enrollEnv(t, nil, map[string]string{"editUser": authzFault})

	_, _, err := enrollProvider(t).Register(context.Background(), registrationRequest(e, t))
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, "username")
	assert.Contains(t, se.Detail, attr.NameClientKeystore)
}

func TestRegister_FoundEndEntityEditRefused(t *testing.T) {
	e, _ := enrollEnv(t, nil, map[string]string{"findUser": foundUser(t, sameProfileUser), "editUser": authzFault})

	_, _, err := enrollProvider(t).Register(context.Background(), registrationRequest(e, t))
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameClientKeystore)
	assert.NotContains(t, se.Detail, "username")
}

func TestRegister_WaitingForApproval(t *testing.T) {
	e, calls := enrollEnv(t, nil, map[string]string{"editUser": soapFault(t, "WaitingForApprovalException")})
	logs := captureLogs(t)

	resp, accepted, err := enrollProvider(t).Register(context.Background(), registrationRequest(e, t))
	requireWaiting(t, resp, accepted, err,
		append(attr.CertificateMeta("ee-alice", testRA), attr.ApprovalMeta(attr.OperationRegister, waitingID)...))
	assert.Equal(t, []string{"getProfile", "findUser", "editUser"}, ops(*calls))
	assert.Contains(t, logs.String(), "waiting for EJBCA approval")
	assert.Contains(t, logs.String(), "operation=register")
}

func TestRegisterAttributes(t *testing.T) {
	e, calls := caEnv(t, map[string]string{"getProfile": getProfileAnswer(t, "eep-email.xml")})

	got, err := newProvider(t).RegisterAttributes(context.Background(), attributeListRequest(e, t))
	require.NoError(t, err)
	assert.Equal(t, attr.IssueAttributes(true), got, "email and extension data, set on the end entity at registration")
	assert.Equal(t, []call{{Op: "getProfile", Args: []string{"5", "eep"}}}, *calls)
}
