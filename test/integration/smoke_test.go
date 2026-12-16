//go:build integration

package integration

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	discovery "github.com/OmniTrustILM/go-sdk/connector/provider/discovery/v2"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
)

const authoritiesPath = "/v3/authorityProvider/authorities"

func TestInfo(t *testing.T) {
	status, body := get(t, st.a, "/v2/info")
	if status != http.StatusOK {
		t.Fatalf("GET /v2/info: HTTP %d %s", status, body)
	}
	var info shared.V2InfoResponse
	if err := json.Unmarshal(body, &info); err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		version  string
		features int
	}{
		shared.InterfaceCodeAuthority: {authority.InterfaceVersion, 5},
		shared.InterfaceCodeDiscovery: {discovery.InterfaceVersion, 3},
	}
	for code, w := range want {
		i := slices.IndexFunc(info.Interfaces, func(i shared.InterfaceInfo) bool {
			return i.Code == code && i.Version == w.version
		})
		if i < 0 {
			t.Errorf("interface %s %s not listed: %s", code, w.version, body)
			continue
		}
		if got := len(info.Interfaces[i].Features); got != w.features {
			t.Errorf("interface %s %s lists %d features, want %d", code, w.version, got, w.features)
		}
	}
}

func checkConnection(t *testing.T, c *connector, keystore mdl.RequestAttribute) {
	t.Helper()
	status, body := post(t, c, authoritiesPath, authorityAttrs(st.ejbca, keystore))
	if status != http.StatusOK {
		t.Fatalf("connection check: HTTP %d %s", status, body)
	}
	var out mdl.AuthorityConnectionResponseDto
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	for _, m := range out.Metadata {
		v3 := m.MetadataAttributeV3
		if v3 == nil || v3.Name != attr.NameMetaEjbcaVersion || len(v3.Content) == 0 {
			continue
		}
		if s := v3.Content[0].StringAttributeContentV3; s != nil && strings.Contains(s.Data, st.ejbca.Version) {
			return
		}
	}
	t.Fatalf("connection check metadata has no %s containing %s: %s", attr.NameMetaEjbcaVersion, st.ejbca.Version, body)
}

func TestConnection(t *testing.T) {
	checkConnection(t, st.a, adminKeystore(st.ejbca))
}

func TestConnection_JKS(t *testing.T) {
	checkConnection(t, st.b, attrtest.KeystoreJKS(st.ejbca.AdminJKS, st.ejbca.AdminPass))
}

// TestBootstrap_ApprovalProfile checks that adding an end entity on the
// approval certificate profile waits for an approval that a second admin can
// give or refuse.
func TestBootstrap_ApprovalProfile(t *testing.T) {
	for _, tc := range []struct {
		name    string
		process func(*ejbcaEnv, *testing.T, int)
		want    string
	}{
		{"approve", (*ejbcaEnv).approve, "APPROVED"},
		{"reject", (*ejbcaEnv).reject, "REJECTED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := st.ejbca
			requestID := requestApproval(t, e)
			tc.process(e, t, requestID)
			if got := approvalStatus(t, e, requestID); got != tc.want {
				t.Fatalf("approval %d status %s, want %s", requestID, got, tc.want)
			}
		})
	}
}

// requestApproval adds an end entity on the approval certificate profile as
// the connector admin and returns the id of the approval request EJBCA
// answers with.
func requestApproval(t *testing.T, e *ejbcaEnv) int {
	t.Helper()
	c, err := e.adminClient()
	if err != nil {
		t.Fatal(err)
	}
	user := "it-approval-" + randomSecret()[:8]
	err = c.editUser(t.Context(), userData{
		Username:  user,
		Password:  randomSecret(),
		SubjectDN: fmt.Sprintf("CN=%s,C=CZ", user),
		CAName:    e.IssuingCA.Name,
		Status:    endEntityStatusNew,
		TokenType: "USERGENERATED",
		EEPName:   e.EEPTest.Name,
		CPName:    e.CPApproval.Name,
	})
	var fault *soapFault
	if !errors.As(err, &fault) {
		t.Fatalf("editUser on %s: want a WaitingForApprovalException fault, got %v", e.CPApproval.Name, err)
	}
	requestID, ok := fault.approvalRequestID()
	if !ok {
		t.Fatalf("editUser fault is not WaitingForApprovalException: %v %s", fault, fault.Detail.Inner)
	}
	return requestID
}

// approvalStatus reads the status of an approval request through REST
// Approval Management, else from the remaining approvals the web service
// answers: 0 once approved, -1 once rejected.
func approvalStatus(t *testing.T, e *ejbcaEnv, requestID int) string {
	t.Helper()
	c, err := e.approverClient()
	if err != nil {
		t.Fatal(err)
	}
	if !e.RESTApproval {
		var out struct {
			Return int `xml:"return"`
		}
		if err := soapCall(t.Context(), c, "getRemainingNumberOfApprovals", fmt.Sprintf("<arg0>%d</arg0>", requestID), &out); err != nil {
			t.Fatal(err)
		}
		if s, ok := map[int]string{0: "APPROVED", -1: "REJECTED"}[out.Return]; ok {
			return s
		}
		return fmt.Sprintf("%d remaining", out.Return)
	}
	status, body, err := c.rest(t.Context(), http.MethodGet, fmt.Sprintf("/v1/approval/%d/status", requestID), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Status string `json:"status"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &out) != nil {
		t.Fatalf("approval %d status: HTTP %d %s", requestID, status, body)
	}
	return out.Status
}
