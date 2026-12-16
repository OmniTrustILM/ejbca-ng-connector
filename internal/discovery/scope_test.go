package discovery

import (
	"encoding/hex"
	"net/http"
	"testing"
	"time"

	amdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	mdl "github.com/OmniTrustILM/go-sdk/connector/model/discovery/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
)

const testAuthorityUUID = "8d1f3c2e-5a6b-4c7d-9e0f-1a2b3c4d5e6f"

var certificates = []mdl.Resource{mdl.RESOURCE_CERTIFICATES}

func authorityAttr(uuid, name, url string) amdl.RequestAttribute {
	return attrtest.Authority(uuid, name,
		attrtest.String(attr.NameEjbcaURL, url),
		attrtest.Keystore([]byte("dummy keystore"), "pw"))
}

// runAttributes returns the run attributes of a run through an EJBCA
// authority with extra, in the discovery model.
func runAttributes(t *testing.T, extra ...amdl.RequestAttribute) []mdl.RequestAttribute {
	t.Helper()
	return toDiscovery(t, append([]amdl.RequestAttribute{
		authorityAttr(testAuthorityUUID, "EJBCA", "https://ejbca.example.com")}, extra...)...)
}

func toDiscovery(t *testing.T, in ...amdl.RequestAttribute) []mdl.RequestAttribute {
	t.Helper()
	out, err := convert[[]mdl.RequestAttribute](in)
	require.NoError(t, err)
	return out
}

func readFingerprint(t *testing.T, attributes []mdl.RequestAttribute) string {
	t.Helper()
	sc, err := readScope(certificates, attributes, nil)
	require.NoError(t, err)
	return sc.fingerprint
}

func TestReadScope(t *testing.T) {
	issued := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	attributes := runAttributes(t,
		attrtest.Objects(attr.NameDiscoveryCAs, attr.NameID{ID: 1, Name: "Root CA"}),
		attrtest.Strings(attr.NameDiscoveryStatuses, "ACTIVE"),
		attrtest.DateTime(attr.NameDiscoveryIssuedAfter, issued))
	sc, err := readScope(certificates, attributes, map[string][]mdl.RequestAttribute{"certificates": {}})
	require.NoError(t, err)

	assert.Equal(t, testAuthorityUUID, sc.authority.UUID)
	assert.Equal(t, "EJBCA", sc.authority.Name)
	assert.Equal(t, "https://ejbca.example.com", sc.authority.EjbcaURL)
	assert.Len(t, sc.authority.Connection, 2)
	assert.Equal(t, attr.DiscoveryFilter{CAs: []string{"Root CA"},
		Statuses: []attr.DiscoveryStatus{attr.DiscoveryActive}, IssuedAfter: issued}, sc.filter)

	assert.Len(t, sc.fingerprint, 16)
	_, err = hex.DecodeString(sc.fingerprint)
	require.NoError(t, err)
	assert.Equal(t, sc.fingerprint, readFingerprint(t, attributes))
	assert.Equal(t, fingerprint(testAuthorityUUID, "https://ejbca.example.com", sc.filter), sc.fingerprint)
}

func TestReadScope_Fingerprint(t *testing.T) {
	ca := func(names ...string) amdl.RequestAttribute {
		items := make([]attr.NameID, 0, len(names))
		for i, n := range names {
			items = append(items, attr.NameID{ID: i + 1, Name: n})
		}
		return attrtest.Objects(attr.NameDiscoveryCAs, items...)
	}
	base := readFingerprint(t, runAttributes(t, ca("A", "B")))

	same := map[string][]mdl.RequestAttribute{
		"list order":     runAttributes(t, ca("B", "A")),
		"repeats":        runAttributes(t, ca("A", "B", "A")),
		"authority name": toDiscovery(t, authorityAttr(testAuthorityUUID, "Renamed", "https://ejbca.example.com"), ca("A", "B")),
	}
	for name, attributes := range same {
		assert.Equal(t, base, readFingerprint(t, attributes), name)
	}

	issued := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	changed := map[string][]mdl.RequestAttribute{
		"authority uuid": toDiscovery(t, authorityAttr("00000000-0000-0000-0000-000000000001", "EJBCA",
			"https://ejbca.example.com"), ca("A", "B")),
		"ejbcaUrl": toDiscovery(t, authorityAttr(testAuthorityUUID, "EJBCA", "https://other.example.com"), ca("A", "B")),
		"CAs":      runAttributes(t, ca("A")),
		"EEPs": runAttributes(t, ca("A", "B"),
			attrtest.Objects(attr.NameDiscoveryEEPs, attr.NameID{ID: 1, Name: "A"})),
		"CPs": runAttributes(t, ca("A", "B"),
			attrtest.Objects(attr.NameDiscoveryCPs, attr.NameID{ID: 1, Name: "A"})),
		"statuses":    runAttributes(t, ca("A", "B"), attrtest.Strings(attr.NameDiscoveryStatuses, "REVOKED")),
		"issuedAfter": runAttributes(t, ca("A", "B"), attrtest.DateTime(attr.NameDiscoveryIssuedAfter, issued)),
	}
	seen := map[string]string{base: "base"}
	for name, attributes := range changed {
		fp := readFingerprint(t, attributes)
		assert.NotContains(t, seen, fp, "%s collides with %s", name, seen[fp])
		seen[fp] = name
	}
}

func TestReadScope_Refused(t *testing.T) {
	foreign := toDiscovery(t, attrtest.Authority(testAuthorityUUID, "OTPKI",
		attrtest.String("data_baseUrl", "https://otpki.example.com")))
	for name, tc := range map[string]struct {
		resources          []mdl.Resource
		attributes         []mdl.RequestAttribute
		resourceAttributes map[string][]mdl.RequestAttribute
		contains           string
	}{
		"no resource":       {nil, runAttributes(t), nil, "certificates"},
		"other resource":    {[]mdl.Resource{mdl.RESOURCE_KEYS}, runAttributes(t), nil, "certificates"},
		"two resources":     {[]mdl.Resource{mdl.RESOURCE_CERTIFICATES, mdl.RESOURCE_CERTIFICATES}, runAttributes(t), nil, "certificates"},
		"resource attrs":    {certificates, runAttributes(t), map[string][]mdl.RequestAttribute{"certificates": runAttributes(t)}, "certificates"},
		"foreign authority": {certificates, foreign, nil, `"OTPKI"`},
		"malformed filter": {certificates, runAttributes(t, attrtest.Strings(attr.NameDiscoveryStatuses, "EXPIRED")),
			nil, attr.NameDiscoveryStatuses},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := readScope(tc.resources, tc.attributes, tc.resourceAttributes)
			se := requireProblem(t, err, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
			assert.Contains(t, se.Detail, tc.contains)
		})
	}
}
