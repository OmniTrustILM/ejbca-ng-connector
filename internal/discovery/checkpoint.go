package discovery

import (
	"encoding/json"
	"math"
	"slices"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/discovery/v2"
	sdk "github.com/OmniTrustILM/go-sdk/connector/provider/discovery/v2"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
)

const (
	// checkpointVersion is the layout version of checkpoint. A run started by
	// a connector writing another layout is unreadable here rather than misread.
	checkpointVersion = 1
	// maxCheckpointBytes is the most a checkpoint may take serialized: the
	// contract's limit, less room for the attribute around it.
	maxCheckpointBytes = sdk.MaxCheckpointBytes - 512
	// maxSeen is the most fingerprints sharing one update time a checkpoint
	// holds.
	maxSeen = 1400
	// maxFingerprint is the longest certificate fingerprint, in hex characters.
	maxFingerprint = 128
)

// checkpoint is a run's position, which Core stores between calls as a v3
// metadata attribute holding this struct as JSON; any connector instance can
// serve the next call from it.
//
// Times are epoch milliseconds. Since is set on incremental runs only. Pin is
// when the run started: rows updated later are left for the next run. Cursor
// is the update time of the last row taken, Seen the fingerprints taken at
// exactly Cursor, Page the 1-based page of the query from Cursor and Size the
// page size Page counts in. Clamp is the page size EJBCA served when it served
// fewer rows than asked, zero until then. PrevFull says the page before Page came back full,
// so a row stood at its last offset. Seq counts items delivered, Skipped rows
// that did not decode, Total the count probe.
type checkpoint struct {
	Version int      `json:"v"`
	RunID   string   `json:"run"`
	Scope   string   `json:"scope"`
	Since   int64    `json:"since,omitempty"`
	Pin     int64    `json:"pin"`
	Cursor  int64    `json:"cursor"`
	Seen    []string `json:"seen,omitempty"`
	Page    int      `json:"page"`
	Size    int      `json:"size"`
	Clamp   int      `json:"clamp,omitempty"`
	// PrevFull is omitted when false, so checkpoints without it read the same.
	PrevFull bool  `json:"prevFull,omitempty"`
	Seq      int64 `json:"seq"`
	Skipped  int64 `json:"skipped,omitempty"`
	Total    int64 `json:"total"`
	Done     bool  `json:"done,omitempty"`
}

// encode writes cp as the run's checkpoint. Schema v2 attribute content
// carries no type of its own and does not decode when Core replays it, so it
// is v3.
func (cp checkpoint) encode() []mdl.MetadataAttribute {
	data, _ := json.Marshal(cp) // a struct of strings and numbers cannot fail
	v := mdl.NewMetadataAttributeV3(attr.UUIDMetaDiscoveryCheckpoint, attr.NameMetaDiscoveryCheckpoint, 3,
		mdl.ATTRIBUTETYPE_META, mdl.ATTRIBUTECONTENTTYPE_STRING,
		*mdl.NewMetadataAttributeProperties("EJBCA discovery checkpoint", false), mdl.ATTRIBUTEVERSION_V3)
	v.Content = []mdl.BaseAttributeContentDtoV3{mdl.StringAttributeContentV3AsBaseAttributeContentDtoV3(
		mdl.NewStringAttributeContentV3(string(data), mdl.ATTRIBUTECONTENTTYPE_STRING))}
	return []mdl.MetadataAttribute{mdl.MetadataAttributeV3AsMetadataAttribute(v)}
}

// size is how many bytes cp takes serialized as its attribute.
func (cp checkpoint) size() int {
	data, _ := json.Marshal(cp.encode()) // see encode
	return len(data)
}

// inBounds reports whether the position the checkpoint names can exist.
func (cp checkpoint) inBounds() bool {
	return cp.Pin > 0 && cp.Pin%1000 == 0 && cp.Since%1000 == 0 &&
		0 <= cp.Since && cp.Since <= cp.Cursor && cp.Cursor <= cp.Pin &&
		cp.Page >= 1 && cp.Size >= 1 && cp.Size <= math.MaxInt32 &&
		cp.Clamp >= 0 && cp.Clamp <= math.MaxInt32 &&
		cp.Seq >= 0 && cp.Skipped >= 0 && cp.Total >= 0 &&
		len(cp.Seen) <= maxSeen && !slices.ContainsFunc(cp.Seen, func(f string) bool { return !isFingerprint(f) })
}

func isFingerprint(s string) bool {
	if s == "" || len(s) > maxFingerprint {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// decodeCheckpoint reads the checkpoint this connector minted for runID in
// sc. Anything else is answered with a copy of unreadable (ErrInvalidRequest,
// or ErrCheckpointLost for Resume) whose detail says why, without echoing the
// checkpoint.
func decodeCheckpoint(replayed []mdl.MetadataAttribute, runID string, sc scope, unreadable *shared.Error) (checkpoint, error) {
	fail := func(reason string) (checkpoint, error) {
		e := *unreadable
		e.Detail = "the discovery checkpoint cannot be read: " + reason + "; start a new discovery"
		return checkpoint{}, &e
	}
	if len(replayed) != 1 {
		return fail("missing or not this connector's checkpoint")
	}
	v := replayed[0].MetadataAttributeV3
	if v == nil || v.Uuid != attr.UUIDMetaDiscoveryCheckpoint || v.Name != attr.NameMetaDiscoveryCheckpoint ||
		len(v.Content) != 1 || v.Content[0].StringAttributeContentV3 == nil {
		return fail("missing or not this connector's checkpoint")
	}
	var cp checkpoint
	if err := json.Unmarshal([]byte(v.Content[0].StringAttributeContentV3.Data), &cp); err != nil {
		return fail("not valid JSON")
	}
	switch {
	case cp.Version != checkpointVersion:
		return fail("written by another connector version")
	case cp.RunID != runID:
		return fail("belongs to another run")
	case cp.Scope != sc.fingerprint:
		return fail("the authority or the filters changed since the run started")
	case !cp.inBounds():
		return fail("a position is out of range")
	}
	return cp, nil
}
