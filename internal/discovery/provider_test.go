package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"testing"
	"time"

	amdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	mdl "github.com/OmniTrustILM/go-sdk/connector/model/discovery/v2"
	sdk "github.com/OmniTrustILM/go-sdk/connector/provider/discovery/v2"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/config"
)

func requireProblem(t *testing.T, err error, status int, code string) *shared.Error {
	t.Helper()
	var se *shared.Error
	require.True(t, errors.As(err, &se), "want *shared.Error, got %v", err)
	assert.Equal(t, status, se.Status)
	assert.Equal(t, code, se.ErrorCode)
	return se
}

// captureWarnings sends the default logger's WARN and above to a buffer for
// the test.
func captureWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &logs
}

var checkpointedOffer = []string{string(mdl.DISCOVERYDELIVERYMODE_CHECKPOINTED)}

func initiateRequest(t *testing.T, extra ...amdl.RequestAttribute) *mdl.DiscoveryInitiateRequestDto {
	t.Helper()
	return &mdl.DiscoveryInitiateRequestDto{RunId: testRunID, Resources: certificates,
		Attributes: runAttributes(t, extra...), DeliveryModes: checkpointedOffer}
}

func runRequest(t *testing.T, cp checkpoint) *mdl.DiscoveryRunRequestDto {
	t.Helper()
	return &mdl.DiscoveryRunRequestDto{RunId: testRunID, Resources: certificates, Checkpoint: cp.encode(),
		Attributes: runAttributes(t), DeliveryModes: checkpointedOffer}
}

func requireAccepted(t *testing.T, resp *mdl.DiscoveryInitiateResponseDto) {
	t.Helper()
	require.NotNil(t, resp.DeliveryMode)
	assert.Equal(t, mdl.DISCOVERYDELIVERYMODE_CHECKPOINTED, *resp.DeliveryMode)
	require.NotNil(t, resp.Stoppable)
	assert.True(t, *resp.Stoppable)
}

func TestRunAttributes(t *testing.T) {
	got, err := New(nil, config.Config{}).RunAttributes(context.Background())
	require.NoError(t, err)
	gotJSON, err := json.Marshal(got)
	require.NoError(t, err)
	wantJSON, err := json.Marshal(attr.DiscoveryAttributes())
	require.NoError(t, err)
	assert.JSONEq(t, string(wantJSON), string(gotJSON))
}

func TestSupportedResources(t *testing.T) {
	got, err := New(nil, config.Config{}).SupportedResources(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []mdl.DiscoverySupportedResourceDto{{Resource: mdl.RESOURCE_CERTIFICATES}}, got)
}

func TestResourceAttributes(t *testing.T) {
	p := New(nil, config.Config{})
	got, err := p.ResourceAttributes(context.Background(), mdl.RESOURCE_CERTIFICATES)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Empty(t, got)

	_, err = p.ResourceAttributes(context.Background(), mdl.RESOURCE_KEYS)
	_ = requireProblem(t, err, http.StatusNotFound, "RESOURCE_NOT_FOUND")
}

func TestInitiate_Full(t *testing.T) {
	issued := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	p, calls := searchServer(t, rowsAt(t0+1, t0+2, t0+3))
	req := initiateRequest(t,
		attrtest.Objects(attr.NameDiscoveryCAs, attr.NameID{ID: 1, Name: "B CA"}, attr.NameID{ID: 2, Name: "A CA"}),
		attrtest.Objects(attr.NameDiscoveryEEPs, attr.NameID{ID: 3, Name: "Server"}),
		attrtest.Objects(attr.NameDiscoveryCPs, attr.NameID{ID: 4, Name: "TLS"}),
		attrtest.Strings(attr.NameDiscoveryStatuses, "REVOKED", "ACTIVE"),
		attrtest.DateTime(attr.NameDiscoveryIssuedAfter, issued))

	resp, err := p.Initiate(context.Background(), req)
	require.NoError(t, err)

	requireAccepted(t, resp)
	sc, err := readScope(req.Resources, req.Attributes, nil)
	require.NoError(t, err)
	cp, err := decodeCheckpoint(resp.Checkpoint, testRunID, sc, sdk.ErrInvalidRequest)
	require.NoError(t, err)
	assert.Equal(t, checkpoint{Version: 1, RunID: testRunID, Scope: sc.fingerprint, Pin: testPin,
		Page: 1, Size: 3, Total: 3}, cp)

	require.Len(t, *calls, 1)
	assert.True(t, (*calls)[0].count())
	assert.Equal(t, []criterion{
		{"CA", "A CA", "EQUAL"}, {"CA", "B CA", "EQUAL"},
		{"END_ENTITY_PROFILE", "Server", "EQUAL"},
		{"CERTIFICATE_PROFILE", "TLS", "EQUAL"},
		{"STATUS", "CERT_ACTIVE", "EQUAL"}, {"STATUS", "CERT_REVOKED", "EQUAL"},
		{"ISSUED_DATE", "2026-01-02T03:04:05Z", "AFTER"},
		{"UPDATE_TIME", "2023-11-14T22:30:00Z", "BEFORE"},
	}, (*calls)[0].Criteria)
}

func TestInitiate_Incremental(t *testing.T) {
	issued := attrtest.DateTime(attr.NameDiscoveryIssuedAfter, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))

	t.Run("since", func(t *testing.T) {
		p, calls := searchServer(t, nil)
		req := initiateRequest(t, issued)
		since := testNow.Add(-time.Hour)
		req.DiscoverSince = &since

		resp, err := p.Initiate(context.Background(), req)
		require.NoError(t, err)

		sc, err := readScope(req.Resources, req.Attributes, nil)
		require.NoError(t, err)
		cp, err := decodeCheckpoint(resp.Checkpoint, testRunID, sc, sdk.ErrInvalidRequest)
		require.NoError(t, err)
		want := testPin - (time.Hour + sinceMargin).Milliseconds()
		assert.Equal(t, want, cp.Since)
		assert.Equal(t, want, cp.Cursor)
		assert.Equal(t, []criterion{
			{"UPDATE_TIME", "2023-11-14T21:14:59Z", "AFTER"},
			{"UPDATE_TIME", "2023-11-14T22:30:00Z", "BEFORE"},
		}, (*calls)[0].Criteria, "no ISSUED_DATE on an incremental run")
	})
	t.Run("since after now", func(t *testing.T) {
		logs := captureWarnings(t)
		p, _ := searchServer(t, nil)
		req := initiateRequest(t)
		since := testNow.Add(time.Hour)
		req.DiscoverSince = &since

		resp, err := p.Initiate(context.Background(), req)
		require.NoError(t, err)

		cp, err := decodeCheckpoint(resp.Checkpoint, testRunID, testScope(t), sdk.ErrInvalidRequest)
		require.NoError(t, err)
		assert.Equal(t, testPin, cp.Since)
		assert.Equal(t, testPin, cp.Cursor)
		assert.Contains(t, logs.String(), "clock")
	})
}

func TestInitiate_CountProbeErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		answer   serverOption
		want     int
		code     string
		contains string
	}{
		"filters":     {failOn(1, http.StatusBadRequest), http.StatusUnprocessableEntity, "VALIDATION_FAILED", "search filters"},
		"protocol":    {failOn(1, http.StatusForbidden), http.StatusUnprocessableEntity, "VALIDATION_FAILED", `"REST Certificate Management V2"`},
		"too large":   {oversizedOn(1), http.StatusUnprocessableEntity, "VALIDATION_FAILED", "16 MiB"},
		"unavailable": {failOn(1, http.StatusServiceUnavailable), http.StatusServiceUnavailable, "CONNECTION_FAILED", "unavailable"},
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := searchServer(t, nil, tc.answer)
			_, err := p.Initiate(context.Background(), initiateRequest(t))
			se := requireProblem(t, err, tc.want, tc.code)
			assert.Contains(t, se.Detail, tc.contains)
			assert.NotContains(t, se.Detail, "secret")
		})
	}
}

func TestInitiate_Refused(t *testing.T) {
	unresolved := attrtest.Keystore([]byte("ks"), "pw")
	unresolved.RequestAttributeV3.Content[0].ResourceObjectContent.Data.ResourceSecretContentData.Content = nil
	withCheckpoint := initiateRequest(t)
	withCheckpoint.Checkpoint = fullRun(testScope(t)).encode()
	buffered := initiateRequest(t)
	buffered.DeliveryModes = []string{string(mdl.DISCOVERYDELIVERYMODE_BUFFERED)}
	foreign := initiateRequest(t)
	foreign.Attributes = toDiscovery(t, attrtest.Authority(testAuthorityUUID, "OTPKI",
		attrtest.String("data_baseUrl", "https://otpki.example.com")))
	unresolvedKS := initiateRequest(t)
	unresolvedKS.Attributes = toDiscovery(t, attrtest.Authority(testAuthorityUUID, "EJBCA",
		attrtest.String(attr.NameEjbcaURL, "https://ejbca.example.com"), unresolved))
	keys := initiateRequest(t)
	keys.Resources = []mdl.Resource{mdl.RESOURCE_KEYS}

	for name, tc := range map[string]struct {
		req      *mdl.DiscoveryInitiateRequestDto
		contains string
	}{
		"checkpoint":          {withCheckpoint, "checkpoint"},
		"buffered only":       {buffered, "2.21.0"},
		"foreign authority":   {foreign, `"OTPKI"`},
		"unresolved keystore": {unresolvedKS, "unresolved reference"},
		"wrong resources":     {keys, "certificates"},
	} {
		t.Run(name, func(t *testing.T) {
			p, calls := searchServer(t, nil)
			_, err := p.Initiate(context.Background(), tc.req)
			se := requireProblem(t, err, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
			assert.Contains(t, se.Detail, tc.contains)
			assert.Empty(t, *calls)
		})
	}
	t.Run("bad keystore bytes", func(t *testing.T) {
		p := New(nil, config.Config{HTTPTimeout: time.Second, SearchPageSize: 3})
		_, err := p.Initiate(context.Background(), initiateRequest(t))
		se := requireProblem(t, err, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
		assert.Contains(t, se.Detail, attr.NameClientKeystore)
	})
}

func TestResults_Contract(t *testing.T) {
	sc := testScope(t)
	p, calls := searchServer(t, rowsAt(t0+1))
	ctx := context.Background()

	cp := fullRun(sc)
	cp.Seq = 5
	req := drainRequest(t, cp, wide)
	other := int64(4)
	req.AfterSequence = &other
	_, err := p.Results(ctx, req)
	_ = requireProblem(t, err, http.StatusNotFound, "OPERATION_NOT_TRACKED")

	req = drainRequest(t, cp, wide)
	req.DeliveryModes = nil
	_, err = p.Results(ctx, req)
	_ = requireProblem(t, err, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE")

	req = drainRequest(t, cp, wide)
	req.Checkpoint = checkpointMeta("{")
	_, err = p.Results(ctx, req)
	se := requireProblem(t, err, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	assert.Contains(t, se.Detail, "checkpoint")

	cp.Done = true
	resp, err := p.Results(ctx, drainRequest(t, cp, wide))
	require.NoError(t, err)
	assert.NotNil(t, resp.Items)
	assert.Empty(t, resp.Items)
	assert.False(t, resp.More)
	assert.Equal(t, int64(5), resp.HighestSequence)
	assert.Empty(t, *calls)
}

func TestStatus_FromCheckpoint(t *testing.T) {
	p, calls := searchServer(t, nil)
	cp := fullRun(testScope(t))
	cp.Seq, cp.Total, cp.Skipped = 40, 100, 2

	for name, tc := range map[string]struct {
		done  bool
		state mdl.DiscoveryRunState
		phase string
	}{
		"running": {false, mdl.DISCOVERYRUNSTATE_RUNNING,
			"delivered 40 of about 100 certificates EJBCA held when the run started (2 could not be read)"},
		"completed": {true, mdl.DISCOVERYRUNSTATE_COMPLETED, "completed"},
	} {
		t.Run(name, func(t *testing.T) {
			cp.Done = tc.done
			resp, err := p.Status(context.Background(), runRequest(t, cp))
			require.NoError(t, err)
			assert.Equal(t, tc.state, resp.State)
			assert.Equal(t, int64(40), resp.HighestSequence)
			require.NotNil(t, resp.Progress)
			require.NotNil(t, resp.Progress.Phase)
			assert.Equal(t, tc.phase, *resp.Progress.Phase)
			got := resp.Progress.ByResource[string(mdl.RESOURCE_CERTIFICATES)]
			require.NotNil(t, got.Produced)
			require.NotNil(t, got.TotalEstimate)
			assert.Equal(t, int64(40), *got.Produced)
			assert.Equal(t, int64(100), *got.TotalEstimate)
		})
	}
	req := runRequest(t, cp)
	req.Checkpoint = nil
	_, err := p.Status(context.Background(), req)
	_ = requireProblem(t, err, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	assert.Empty(t, *calls)
}

func TestStop(t *testing.T) {
	p, calls := searchServer(t, nil)
	cp := fullRun(testScope(t))

	resp, err := p.Stop(context.Background(), runRequest(t, cp))
	require.NoError(t, err)
	assert.Equal(t, &mdl.DiscoveryStopResponseDto{}, resp)

	cp.Done = true
	_, err = p.Stop(context.Background(), runRequest(t, cp))
	_ = requireProblem(t, err, http.StatusUnprocessableEntity, "OPERATION_PAST_POINT_OF_NO_RETURN")
	assert.Empty(t, *calls)
}

func TestResume(t *testing.T) {
	p, calls := searchServer(t, nil)
	cp := fullRun(testScope(t))
	ctx := context.Background()

	resp, err := p.Resume(ctx, runRequest(t, cp))
	require.NoError(t, err)
	requireAccepted(t, resp)
	assert.Empty(t, resp.Checkpoint)

	req := runRequest(t, cp)
	req.Checkpoint = checkpointMeta("{")
	_, err = p.Resume(ctx, req)
	se := requireProblem(t, err, http.StatusGone, "CHECKPOINT_LOST")
	assert.Contains(t, se.Detail, "checkpoint")

	req = runRequest(t, cp)
	req.DeliveryModes = []string{string(mdl.DISCOVERYDELIVERYMODE_BUFFERED)}
	_, err = p.Resume(ctx, req)
	se = requireProblem(t, err, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	assert.Contains(t, se.Detail, "2.21.0")

	cp.Done = true
	_, err = p.Resume(ctx, runRequest(t, cp))
	se = requireProblem(t, err, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	assert.Equal(t, "the discovery has already completed", se.Detail)
	assert.Empty(t, *calls)
}

func TestCancel(t *testing.T) {
	p, calls := searchServer(t, nil)
	ctx := context.Background()

	for _, meta := range [][]mdl.MetadataAttribute{nil, checkpointMeta("{"), fullRun(testScope(t)).encode()} {
		req := runRequest(t, checkpoint{})
		req.Checkpoint = meta
		require.NoError(t, p.Cancel(ctx, req))
	}
	req := runRequest(t, checkpoint{})
	req.Resources = []mdl.Resource{mdl.RESOURCE_KEYS}
	err := p.Cancel(ctx, req)
	_ = requireProblem(t, err, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	assert.Empty(t, *calls)
}
