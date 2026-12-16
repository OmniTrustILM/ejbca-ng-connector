package discovery

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/discovery/v2"
	sdk "github.com/OmniTrustILM/go-sdk/connector/provider/discovery/v2"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
)

const testRunID = "5b7c9d1e-3f20-4a1b-8c2d-4e5f6a7b8c9d"

func testScope(t *testing.T) scope {
	t.Helper()
	sc, err := readScope(certificates, runAttributes(t), nil)
	require.NoError(t, err)
	return sc
}

func validCheckpoint(sc scope) checkpoint {
	return checkpoint{Version: checkpointVersion, RunID: testRunID, Scope: sc.fingerprint,
		Since: 1_700_000_000_000, Pin: 1_700_000_900_000, Cursor: 1_700_000_100_123,
		Seen: []string{"ab12", "cd34"}, Page: 2, Size: 100, Seq: 42, Skipped: 1, Total: 1000}
}

func TestCheckpoint_EncodeDecode(t *testing.T) {
	sc := testScope(t)
	cp := validCheckpoint(sc)
	meta := cp.encode()
	require.Len(t, meta, 1)
	v := meta[0].MetadataAttributeV3
	require.NotNil(t, v)
	assert.Equal(t, attr.UUIDMetaDiscoveryCheckpoint, v.Uuid)
	assert.Equal(t, attr.NameMetaDiscoveryCheckpoint, v.Name)
	assert.Equal(t, mdl.ATTRIBUTETYPE_META, v.Type)
	assert.Equal(t, mdl.ATTRIBUTECONTENTTYPE_STRING, v.ContentType)
	assert.Equal(t, mdl.ATTRIBUTEVERSION_V3, v.SchemaVersion)
	assert.False(t, v.Properties.Visible)
	require.Len(t, v.Content, 1)
	require.NotNil(t, v.Content[0].StringAttributeContentV3)

	// Through JSON, as Core stores and replays it.
	raw, err := json.Marshal(meta)
	require.NoError(t, err)
	var replayed []mdl.MetadataAttribute
	require.NoError(t, json.Unmarshal(raw, &replayed))

	got, err := decodeCheckpoint(replayed, testRunID, sc, sdk.ErrInvalidRequest)
	require.NoError(t, err)
	assert.Equal(t, cp, got)
}

// fingerprints returns n distinct 40-hex fingerprints.
func fingerprints(n int) []string {
	seen := make([]string, n)
	for i := range seen {
		seen[i] = fmt.Sprintf("%040x", math.MaxInt64-i)
	}
	return seen
}

func TestCheckpoint_LargestFits(t *testing.T) {
	seen := fingerprints(maxSeen)
	cp := checkpoint{Version: checkpointVersion, RunID: testRunID, Scope: "0123456789abcdef",
		Since: math.MaxInt64, Pin: math.MaxInt64, Cursor: math.MaxInt64, Seen: seen,
		Page: math.MaxInt, Size: math.MaxInt32, Seq: math.MaxInt64, Skipped: math.MaxInt64, Total: math.MaxInt64,
		Done: true}
	raw, err := json.Marshal(cp.encode())
	require.NoError(t, err)
	assert.LessOrEqual(t, len(raw), sdk.MaxCheckpointBytes)
}

func checkpointMeta(data string) []mdl.MetadataAttribute {
	cp := checkpoint{}
	meta := cp.encode()
	meta[0].MetadataAttributeV3.Content[0].StringAttributeContentV3.Data = data
	return meta
}

func TestDecodeCheckpoint_Unreadable(t *testing.T) {
	sc := testScope(t)
	mutate := func(f func(*checkpoint)) []mdl.MetadataAttribute {
		cp := validCheckpoint(sc)
		f(&cp)
		return cp.encode()
	}
	valid := validCheckpoint(sc).encode()
	wrongUUID := validCheckpoint(sc).encode()
	wrongUUID[0].MetadataAttributeV3.Uuid = "00000000-0000-0000-0000-000000000000"
	wrongName := validCheckpoint(sc).encode()
	wrongName[0].MetadataAttributeV3.Name = "checkpoint"
	notString := validCheckpoint(sc).encode()
	notString[0].MetadataAttributeV3.Content[0] = mdl.IntegerAttributeContentV3AsBaseAttributeContentDtoV3(
		mdl.NewIntegerAttributeContentV3(1, mdl.ATTRIBUTECONTENTTYPE_INTEGER))
	noContent := validCheckpoint(sc).encode()
	noContent[0].MetadataAttributeV3.Content = nil
	notV3 := []mdl.MetadataAttribute{{}}

	const (
		notOurs    = "missing or not this connector's checkpoint"
		badJSON    = "not valid JSON"
		version    = "written by another connector version"
		otherRun   = "belongs to another run"
		otherScope = "the authority or the filters changed since the run started"
		outOfRange = "a position is out of range"
	)
	for name, tc := range map[string]struct {
		meta   []mdl.MetadataAttribute
		reason string
	}{
		"missing":          {nil, notOurs},
		"two attributes":   {append(valid[:1:1], valid[0]), notOurs},
		"not v3":           {notV3, notOurs},
		"wrong UUID":       {wrongUUID, notOurs},
		"wrong name":       {wrongName, notOurs},
		"not STRING":       {notString, notOurs},
		"no content":       {noContent, notOurs},
		"tampered JSON":    {checkpointMeta(`{"v":1,"run":"` + testRunID + `"`), badJSON},
		"wrong type":       {checkpointMeta(`{"v":"one"}`), badJSON},
		"version 0":        {mutate(func(cp *checkpoint) { cp.Version = 0 }), version},
		"version 2":        {mutate(func(cp *checkpoint) { cp.Version = 2 }), version},
		"other run":        {mutate(func(cp *checkpoint) { cp.RunID = "secret-run-id" }), otherRun},
		"other scope":      {mutate(func(cp *checkpoint) { cp.Scope = "ffffffffffffffff" }), otherScope},
		"pin zero":         {mutate(func(cp *checkpoint) { cp.Pin = 0 }), outOfRange},
		"pin not second":   {mutate(func(cp *checkpoint) { cp.Pin++ }), outOfRange},
		"since not second": {mutate(func(cp *checkpoint) { cp.Since++ }), outOfRange},
		"since negative":   {mutate(func(cp *checkpoint) { cp.Since = -1000 }), outOfRange},
		"since > cursor":   {mutate(func(cp *checkpoint) { cp.Since = 1_700_000_200_000 }), outOfRange},
		"cursor > pin":     {mutate(func(cp *checkpoint) { cp.Cursor = cp.Pin + 1 }), outOfRange},
		"page zero":        {mutate(func(cp *checkpoint) { cp.Page = 0 }), outOfRange},
		"size zero":        {mutate(func(cp *checkpoint) { cp.Size = 0 }), outOfRange},
		"size too large":   {mutate(func(cp *checkpoint) { cp.Size = math.MaxInt32 + 1 }), outOfRange},
		"clamp negative":   {mutate(func(cp *checkpoint) { cp.Clamp = -1 }), outOfRange},
		"clamp too large":  {mutate(func(cp *checkpoint) { cp.Clamp = math.MaxInt32 + 1 }), outOfRange},
		"seq negative":     {mutate(func(cp *checkpoint) { cp.Seq = -1 }), outOfRange},
		"skipped negative": {mutate(func(cp *checkpoint) { cp.Skipped = -1 }), outOfRange},
		"total negative":   {mutate(func(cp *checkpoint) { cp.Total = -1 }), outOfRange},
		"seen too many":    {mutate(func(cp *checkpoint) { cp.Seen = fingerprints(maxSeen + 1) }), outOfRange},
		"seen empty":       {mutate(func(cp *checkpoint) { cp.Seen = []string{""} }), outOfRange},
		"seen not hex":     {mutate(func(cp *checkpoint) { cp.Seen = []string{"zz-secret"} }), outOfRange},
		"seen too long":    {mutate(func(cp *checkpoint) { cp.Seen = []string{strings.Repeat("a", 129)} }), outOfRange},
	} {
		t.Run(name, func(t *testing.T) {
			for _, unreadable := range []*shared.Error{sdk.ErrInvalidRequest, sdk.ErrCheckpointLost} {
				var got checkpoint
				var err error
				require.NotPanics(t, func() { got, err = decodeCheckpoint(tc.meta, testRunID, sc, unreadable) })
				se := requireProblem(t, err, unreadable.Status, unreadable.ErrorCode)
				assert.Equal(t, "the discovery checkpoint cannot be read: "+tc.reason+"; start a new discovery", se.Detail)
				assert.NotContains(t, se.Detail, "secret")
				assert.Equal(t, checkpoint{}, got)
				assert.NotEqual(t, unreadable.Detail, se.Detail, "the shared error must not be changed")
			}
		})
	}
}
