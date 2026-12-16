package soap_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pkcs10Request carries the enrollment password as a positional argument, so
// only its Secrets method tells the body log what to remove.
type pkcs10Request struct {
	Username string `xml:"arg0"`
	Password string `xml:"arg1"`
	PKCS10   string `xml:"arg2"`
}

func (r *pkcs10Request) Secrets() []string { return []string{r.Password} }

const keystoreResponse = `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>
<ns2:pkcs10RequestResponse xmlns:ns2="http://ws.protocol.core.ejbca.org/"><return><keystoreData>S0VZU1RPUkUtQllURVM=</keystoreData></return></ns2:pkcs10RequestResponse>
</soap:Body></soap:Envelope>`

func TestDebugBodyLog_ScrubsSecrets(t *testing.T) {
	const password = "Enr0ll-p4ss!"
	run := func(level slog.Level) string {
		var logs bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: level})))
		t.Cleanup(func() { slog.SetDefault(prev) })

		c, _ := server(t, http.StatusOK, []byte(keystoreResponse))
		var resp struct{}
		req := &pkcs10Request{Username: "alice", Password: password, PKCS10: "MIIBCSR"}
		require.NoError(t, c.Call(context.Background(), "pkcs10Request", req, &resp))
		return logs.String()
	}

	debug := run(slog.LevelDebug)
	assert.Contains(t, debug, "pkcs10Request", "request body is logged at DEBUG")
	assert.Contains(t, debug, "alice")
	assert.NotContains(t, debug, password)
	assert.NotContains(t, debug, "S0VZU1RPUkUtQllURVM=")
	assert.Contains(t, debug, "REDACTED")

	info := run(slog.LevelInfo)
	assert.NotContains(t, info, "alice")
	assert.NotContains(t, info, password)
}

func TestDebugBodyLog_ScrubsSecretsInFaultText(t *testing.T) {
	const password = "Enr0ll-p4ss!"
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	fault := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault>` +
		`<faultcode>soap:Server</faultcode><faultstring>Wrong password ` + password + ` for alice</faultstring>` +
		`</soap:Fault></soap:Body></soap:Envelope>`
	c, _ := server(t, http.StatusInternalServerError, []byte(fault))
	req := &pkcs10Request{Username: "alice", Password: password}
	require.Error(t, c.Call(context.Background(), "pkcs10Request", req, nil))
	assert.Contains(t, logs.String(), "EJBCA SOAP fault")
	assert.NotContains(t, logs.String(), password)
}
