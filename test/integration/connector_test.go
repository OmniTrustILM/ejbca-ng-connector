//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
)

// connector is one running process of the connector binary.
type connector struct {
	URL, logPath string
	cmd          *exec.Cmd
	logFile      *os.File
}

// buildConnector builds the connector binary into dir.
func buildConnector(dir string) (string, error) {
	bin := filepath.Join(dir, "ejbca-ng-connector")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/ejbca-ng-connector")
	cmd.Dir = filepath.Join("..", "..")
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("go build: %w: %s", err, out)
	}
	return bin, nil
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// startConnector starts bin on a free port, logging to dir/<name>.log, and
// waits until it is live.
func startConnector(ctx context.Context, bin, dir, name, enrollmentKey string) (*connector, error) {
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	c := &connector{URL: "http://127.0.0.1:" + strconv.Itoa(port), logPath: filepath.Join(dir, name+".log")}
	if c.logFile, err = os.Create(c.logPath); err != nil {
		return nil, err
	}
	c.cmd = exec.Command(bin)
	c.cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"PORT=" + strconv.Itoa(port),
		"LOG_LEVEL=DEBUG",
		"EJBCA_ENROLLMENT_PASSWORD_KEY=" + enrollmentKey,
		"EJBCA_SEARCH_PAGE_SIZE=3",
	}
	c.cmd.Stdout, c.cmd.Stderr = c.logFile, c.logFile
	if err := c.cmd.Start(); err != nil {
		_ = c.logFile.Close()
		return nil, err
	}
	return c, c.waitLive(ctx)
}

func (c *connector) waitLive(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	probe := &http.Client{Timeout: 2 * time.Second}
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL+"/v2/health/liveness", nil)
		if err != nil {
			return err
		}
		if res, err := probe.Do(req); err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return nil
			}
		}
		if sleep(ctx, 200*time.Millisecond) != nil {
			return errors.New("connector " + c.URL + " not live within 30s")
		}
	}
}

func (c *connector) stop() {
	if c == nil || c.cmd == nil || c.cmd.Process == nil {
		return
	}
	_ = c.cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() { _ = c.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = c.cmd.Process.Kill()
		<-done
	}
	_ = c.logFile.Close()
}

func (c *connector) logTail(n int) string {
	raw, err := os.ReadFile(c.logPath)
	if err != nil {
		return "log unavailable: " + err.Error()
	}
	return tail(string(raw), n)
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

var httpClient = &http.Client{Timeout: 3 * time.Minute}

func call(t *testing.T, method, url string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, out
}

func post(t *testing.T, c *connector, path string, body any) (int, []byte) {
	t.Helper()
	return call(t, http.MethodPost, c.URL+path, body)
}

func get(t *testing.T, c *connector, path string) (int, []byte) {
	t.Helper()
	return call(t, http.MethodGet, c.URL+path, nil)
}

// authorityAttrs returns the authority attributes Core sends for e with the
// client keystore attribute keystore.
func authorityAttrs(e *ejbcaEnv, keystore mdl.RequestAttribute) []mdl.RequestAttribute {
	return []mdl.RequestAttribute{
		attrtest.String(attr.NameEjbcaURL, e.URL),
		keystore,
		attrtest.Certificates(base64.StdEncoding.EncodeToString(e.TrustDER)),
	}
}

// adminKeystore is the connector admin's PKCS12 keystore attribute.
func adminKeystore(e *ejbcaEnv) mdl.RequestAttribute {
	return attrtest.Keystore(e.AdminP12, e.AdminPass)
}

// raProfileAttrs returns the RA profile attributes Core sends for an RA
// profile on eep with cp and ca, username method method and username prefix
// prefix.
func raProfileAttrs(eep, cp, ca nameID, method, prefix string) []mdl.RequestAttribute {
	return []mdl.RequestAttribute{
		attrtest.Object(attr.NameEndEntityProfile, eep.ID, eep.Name),
		attrtest.Object(attr.NameCertificateProfile, cp.ID, cp.Name),
		attrtest.Object(attr.NameCertificationAuthority, ca.ID, ca.Name),
		attrtest.String(attr.NameUsernameGenMethod, method),
		attrtest.String(attr.NameUsernamePrefix, prefix),
		attrtest.String(attr.NameUsernamePostfix, ""),
		attrtest.Bool(attr.NameSendNotifications, false),
	}
}

const certificatesPath = "/v3/authorityProvider/certificates"

// flow sends the requests of one test to processes A and B in turn, with the
// authority and RA profile attributes of the test.
type flow struct {
	t    *testing.T
	auth []mdl.RequestAttribute
	ra   []mdl.RequestAttribute
	n    int
}

// newCNFlow returns a flow on the issuing CA whose RA profile takes the
// username from the common name.
func newCNFlow(t *testing.T, cp nameID) *flow {
	e := st.ejbca
	return &flow{t: t, auth: authorityAttrs(e, adminKeystore(e)), ra: raProfileAttrs(e.EEPTest, cp, e.IssuingCA, string(attr.UsernameCN), "")}
}

// requireRevoked checks through the raw client that EJBCA holds cert as
// revoked for key compromise.
func requireRevoked(t *testing.T, issuerDN string, cert *x509.Certificate) {
	t.Helper()
	c, err := st.ejbca.approverClient()
	if err != nil {
		t.Fatal(err)
	}
	reason, found, err := c.revocationStatus(t.Context(), issuerDN, fmt.Sprintf("%X", cert.SerialNumber))
	if err != nil || !found || reason != 1 {
		t.Fatalf("revocation status of %X: reason %d, found %t, %v", cert.SerialNumber, reason, found, err)
	}
}

// newFlow returns a flow through an RA profile on cp and ca whose usernames
// are random with prefix: every test owns the end entities it creates.
func newFlow(t *testing.T, cp, ca nameID, prefix string) *flow {
	return newFlowOn(t, st.ejbca.EEPTest, cp, ca, prefix)
}

// newFlowOn is newFlow on the end entity profile eep.
func newFlowOn(t *testing.T, eep, cp, ca nameID, prefix string) *flow {
	return &flow{t: t, auth: authorityAttrs(st.ejbca, adminKeystore(st.ejbca)),
		ra: raProfileAttrs(eep, cp, ca, string(attr.UsernameRandom), prefix)}
}

// next returns the process the next request goes to.
func (f *flow) next() *connector {
	f.n++
	if f.n%2 == 1 {
		return st.a
	}
	return st.b
}

func (f *flow) post(path string, body any) (int, []byte) {
	f.t.Helper()
	return post(f.t, f.next(), path, body)
}

// signRequest returns an issue request for the Base64 request csr in format.
func (f *flow) signRequest(csr string, format mdl.CertificateRequestFormat) *mdl.CertificateSignRequestDtoV3 {
	req := mdl.NewCertificateSignRequestDtoV3(f.auth, f.ra, csr)
	req.SetFormat(format)
	return req
}

// issue posts req and returns the answer, which must have status want.
func (f *flow) issue(req *mdl.CertificateSignRequestDtoV3, want int) mdl.CertificateDataResponseDtoV3 {
	f.t.Helper()
	status, body := f.post(certificatesPath+"/issue", req)
	if status != want {
		f.t.Fatalf("issue: HTTP %d, want %d: %s", status, want, body)
	}
	return decode[mdl.CertificateDataResponseDtoV3](f.t, body)
}

// revoke revokes the certificate der and returns the answer.
func (f *flow) revoke(der []byte, meta []mdl.MetadataAttribute) (int, []byte) {
	f.t.Helper()
	req := mdl.NewCertificateRevocationRequestDtoV3(f.auth, f.ra, base64.StdEncoding.EncodeToString(der),
		mdl.CERTIFICATEREVOCATIONREASON_KEY_COMPROMISE)
	req.Meta = meta
	return f.post(certificatesPath+"/revoke", req)
}

// status polls the status endpoint of family ("issue", "revoke" or
// "register") with meta.
func (f *flow) status(family string, meta []mdl.MetadataAttribute) mdl.CertificateOperationStatusResponseDtoV3 {
	f.t.Helper()
	req := mdl.NewCertificateOperationStatusRequestDtoV3(f.auth, f.ra)
	req.Meta = meta
	status, body := f.post(certificatesPath+"/"+family+"/status", req)
	if status != http.StatusOK {
		f.t.Fatalf("%s status: HTTP %d %s", family, status, body)
	}
	return decode[mdl.CertificateOperationStatusResponseDtoV3](f.t, body)
}

func decode[T any](t *testing.T, body []byte) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode %T: %v: %s", out, err, body)
	}
	return out
}

// certificate parses the Base64 DER certificate b64.
func certificate(t *testing.T, b64 *string) *x509.Certificate {
	t.Helper()
	if b64 == nil {
		t.Fatal("no certificate data")
	}
	der, err := base64.StdEncoding.DecodeString(*b64)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// metaValue returns the metadata value name, failing the test without it.
func metaValue(t *testing.T, meta []mdl.MetadataAttribute, name string) string {
	t.Helper()
	v, ok := attr.MetaValue(meta, name)
	if !ok {
		t.Fatalf("no %s metadata", name)
	}
	return v
}

// problemBody is the part of a problem answer the suite checks.
type problemBody struct {
	Status    int    `json:"status"`
	ErrorCode string `json:"errorCode"`
	Detail    string `json:"detail"`
}

// requireProblem checks that status and body are a problem with HTTP status
// want and error code code whose detail contains each of has and no EJBCA
// text. It returns the detail.
func requireProblem(t *testing.T, status int, body []byte, want int, code string, has ...string) string {
	t.Helper()
	p := decode[problemBody](t, body)
	if status != want || p.Status != want || p.ErrorCode != code {
		t.Fatalf("want HTTP %d %s, got HTTP %d: %s", want, code, status, body)
	}
	for _, s := range has {
		if !strings.Contains(p.Detail, s) {
			t.Errorf("detail %q does not contain %q", p.Detail, s)
		}
	}
	requireNoEJBCAText(t, p.Detail)
	return p.Detail
}

// ejbcaMarkers are fragments of EJBCA's own error texts.
var ejbcaMarkers = []string{"Exception", "org.ejbca", "org.cesecore", "not authorized to", "Administrator ", "CN="}

// requireNoEJBCAText checks that detail carries none of the SOAP fault texts
// the connectors logged and none of EJBCA's usual phrases.
func requireNoEJBCAText(t *testing.T, detail string) {
	t.Helper()
	for _, m := range ejbcaMarkers {
		if strings.Contains(detail, m) {
			t.Errorf("detail %q contains EJBCA text %q", detail, m)
		}
	}
	faults := loggedFaultStrings(t)
	if len(faults) == 0 {
		t.Log("no SOAP fault text logged yet to compare the detail against")
	}
	for _, f := range faults {
		if strings.Contains(detail, f) {
			t.Errorf("detail %q contains the EJBCA fault text %q", detail, f)
		}
	}
}

// loggedFaultStrings returns the faultstring values the connectors logged at
// DEBUG.
func loggedFaultStrings(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, c := range []*connector{st.a, st.b} {
		raw, err := os.ReadFile(c.logPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if !strings.Contains(line, "faultstring") {
				continue
			}
			var entry any
			if json.Unmarshal([]byte(line), &entry) == nil {
				out = append(out, findKey(entry, "faultstring")...)
			}
		}
	}
	return out
}

// findKey returns the string values of key anywhere in the decoded JSON v.
func findKey(v any, key string) []string {
	var out []string
	switch v := v.(type) {
	case map[string]any:
		for k, e := range v {
			if s, ok := e.(string); ok && k == key && s != "" {
				out = append(out, s)
			}
			out = append(out, findKey(e, key)...)
		}
	case []any:
		for _, e := range v {
			out = append(out, findKey(e, key)...)
		}
	}
	return out
}
