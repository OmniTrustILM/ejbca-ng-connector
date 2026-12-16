//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	defaultImage = "keyfactor/ejbca-ce:9.6.3"
	ejbcaCLI     = "/opt/keyfactor/bin/ejbca.sh"
	outDir       = "/opt/keyfactor/tmp/out"
	readyMarker  = "Health check now reports application status"
	licenseFile  = "/mnt/license/ejbca-license"

	issuingCAName = "ILMIssuingCA"
	issuingCADN   = "CN=ILM Integration CA,O=Integration Test"
	dcCAName      = "ILMDcCA"
	dcCADN        = "CN=ILM DC CA,DC=example,DC=com,E=ca@example.com"

	adminUser    = "connector-admin"
	adminJKSUser = "connector-admin-jks"
	approverUser = "approver-admin"

	connectorRole = "ILM Connector"
	superRole     = "Super Administrator Role"

	protoRESTv1       = "REST Certificate Management"
	protoRESTv2       = "REST Certificate Management V2"
	protoRESTApproval = "REST Approval Management"
)

// ejbcaEnv is the bootstrapped EJBCA CE container.
type ejbcaEnv struct {
	ctr                             testcontainers.Container
	URL                             string // https://localhost:<mapped 8443>, no path
	Version                         string // from getEjbcaVersion, e.g. "9.6.3" or "8.0"
	TrustDER                        []byte // ManagementCA certificate
	AdminP12, AdminJKS, ApproverP12 []byte
	AdminP12EJBCA                   []byte // AdminP12 as EJBCA wrote it, before any re-encoding
	AdminPass, ApproverPass         string
	IssuingCA, DCCA                 nameID
	CPTest, CPApproval, CPDiscovery nameID
	EEPTest                         nameID
	ApprovalProfileID               int
	RESTApproval                    bool // "REST Approval Management" exists (9.4+)
	Enterprise                      bool // getEjbcaVersion names EJBCA Enterprise
	CVC                             *cvcEnv
	CVCErr                          error // the CVC bootstrap error, if any

	// secrets are redacted from CLI output.
	secrets []string
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func randomSecret() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// startEJBCA starts the container and waits until EJBCA serves and its
// ManagementCA exists.
func startEJBCA(ctx context.Context) (*ejbcaEnv, error) {
	req := testcontainers.ContainerRequest{
		Image:        envOr("EJBCA_IMAGE", defaultImage),
		Env:          map[string]string{"TLS_SETUP_ENABLED": "true"},
		ExposedPorts: []string{"8443/tcp"},
		ConfigModifier: func(c *container.Config) {
			c.Hostname = "localhost"
		},
		WaitingFor: wait.ForLog(readyMarker).WithStartupTimeout(5 * time.Minute),
	}
	// Optional licence file for EJBCA Enterprise.
	if lic := os.Getenv("EJBCA_LICENSE_FILE"); lic != "" {
		req.Files = []testcontainers.ContainerFile{{HostFilePath: lic, ContainerFilePath: licenseFile, FileMode: 0o444}}
	}
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	e := &ejbcaEnv{ctr: ctr}
	if err != nil {
		return e, err
	}
	port, err := ctr.MappedPort(ctx, "8443/tcp")
	if err != nil {
		return e, err
	}
	e.URL = "https://localhost:" + port.Port()
	return e, e.waitForManagementCA(ctx)
}

func (e *ejbcaEnv) waitForManagementCA(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	for {
		out, err := e.cli(ctx, "ca", "listcas")
		if err == nil && strings.Contains(out, "ManagementCA") {
			log.Printf("EJBCA ready at %s", e.URL)
			return nil
		}
		if err := sleep(ctx, 5*time.Second); err != nil {
			return errors.New("ManagementCA not created in time")
		}
	}
}

// sleep waits for d or until ctx is done, whichever comes first.
func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// cli runs ejbca.sh with args and returns its combined output, with every
// secret the suite created redacted. The args are never logged.
func (e *ejbcaEnv) cli(ctx context.Context, args ...string) (string, error) {
	code, rd, err := e.ctr.Exec(ctx, append([]string{ejbcaCLI}, args...), tcexec.Multiplexed())
	if err != nil {
		return "", fmt.Errorf("exec %s: %w", args[0], err)
	}
	raw, err := io.ReadAll(rd)
	out := e.redact(string(raw))
	if err != nil {
		return out, err
	}
	if code != 0 {
		return out, fmt.Errorf("ejbca.sh %s exited %d: %s", strings.Join(args[:min(2, len(args))], " "), code, out)
	}
	return out, nil
}

func (e *ejbcaEnv) redact(s string) string {
	for _, sec := range e.secrets {
		s = strings.ReplaceAll(s, sec, "<redacted>")
	}
	return s
}

func (e *ejbcaEnv) newSecret() string {
	s := randomSecret()
	e.secrets = append(e.secrets, s)
	return s
}

// copyOut reads a file from the container.
func (e *ejbcaEnv) copyOut(ctx context.Context, path string) ([]byte, error) {
	rc, err := e.ctr.CopyFileFromContainer(ctx, path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(rc)
}

// setupProtocols enables the REST protocols the connector and the suite use.
// "REST Approval Management" only exists from EJBCA 9.4.
func (e *ejbcaEnv) setupProtocols(ctx context.Context) error {
	status, err := e.cli(ctx, "config", "protocols", "status")
	if err != nil {
		return err
	}
	e.RESTApproval = strings.Contains(status, protoRESTApproval+":")
	names := []string{protoRESTv1, protoRESTv2}
	if e.RESTApproval {
		names = append(names, protoRESTApproval)
	}
	for _, n := range names {
		if _, err := e.cli(ctx, "config", "protocols", "enable", "--name", n); err != nil {
			return err
		}
	}
	return nil
}

// setProtocol enables or disables an EJBCA protocol by name and waits until
// EJBCA serves the change: the server reads its protocol configuration from
// a cache.
func (e *ejbcaEnv) setProtocol(t *testing.T, name string, enabled bool) {
	t.Helper()
	action := "disable"
	if enabled {
		action = "enable"
	}
	// It also runs from t.Cleanup, after the test's context is done.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := e.cli(ctx, "config", "protocols", action, "--name", name); err != nil {
		t.Fatalf("%s protocol %q: %v", action, name, err)
	}
	probe, ok := protocolProbes[name]
	if !ok {
		t.Fatalf("no probe for protocol %q", name)
	}
	c, err := e.approverClient()
	if err != nil {
		t.Fatal(err)
	}
	for {
		status, _, err := c.rest(ctx, http.MethodGet, probe, nil)
		if err == nil && (status == http.StatusForbidden) != enabled {
			return
		}
		if sleep(ctx, time.Second) != nil {
			t.Fatalf("protocol %q not %sd within 2 minutes: last HTTP %d, %v", name, action, status, err)
		}
	}
}

// protocolProbes are the REST paths whose answer is 403 while their
// protocol is disabled.
var protocolProbes = map[string]string{
	protoRESTv1: "/v1/certificate/status",
	protoRESTv2: "/v2/certificate/status",
}

var caIDPattern = regexp.MustCompile(`CAId for created CA: (-?\d+)`)

func (e *ejbcaEnv) createCAs(ctx context.Context) error {
	var err error
	if e.IssuingCA, err = e.createCA(ctx, issuingCAName, issuingCADN, "x509"); err != nil {
		return err
	}
	e.DCCA, err = e.createCA(ctx, dcCAName, dcCADN, "x509")
	return err
}

// createCA creates a self-signed CA of caType ("x509" or "cvc").
func (e *ejbcaEnv) createCA(ctx context.Context, name, dn, caType string) (nameID, error) {
	out, err := e.cli(ctx, "ca", "init", "--caname", name, "--dn", dn,
		"--tokenType", "soft", "--tokenPass", e.newSecret(),
		"--keytype", "ECDSA", "--keyspec", "P-256", "-v", "3650", "--policy", "null",
		"-s", "SHA256WithECDSA", "-type", caType)
	if err != nil {
		return nameID{}, err
	}
	m := caIDPattern.FindStringSubmatch(out)
	if m == nil {
		return nameID{}, fmt.Errorf("no CA id in the output of ca init %s", name)
	}
	id, err := strconv.Atoi(m[1])
	return nameID{ID: id, Name: name}, err
}

// adminClient returns a raw client authenticating as connector-admin.
func (e *ejbcaEnv) adminClient() (*rawClient, error) {
	return newRawClient(e.URL, e.AdminP12, e.AdminPass, e.TrustDER)
}

// approverClient returns a raw client authenticating as approver-admin
// (Super Administrator Role).
func (e *ejbcaEnv) approverClient() (*rawClient, error) {
	return newRawClient(e.URL, e.ApproverP12, e.ApproverPass, e.TrustDER)
}

// EJBCA 8.0.0 answers "EJBCA 8.0 Community (...)", without the patch number.
var versionPattern = regexp.MustCompile(`EJBCA (\d+\.\d+(?:\.\d+)?)`)

// readVersion reads the EJBCA version through the web service as the
// connector admin, waiting for the HTTPS listener to accept the new client
// certificate.
func (e *ejbcaEnv) readVersion(ctx context.Context) error {
	c, err := e.adminClient()
	if err != nil {
		return err
	}
	deadline := time.Now().Add(time.Minute)
	for {
		raw, err := c.ejbcaVersion(ctx)
		if err == nil {
			m := versionPattern.FindStringSubmatch(raw)
			if m == nil {
				return fmt.Errorf("unexpected getEjbcaVersion answer %q", raw)
			}
			e.Version = m[1]
			e.Enterprise = strings.Contains(raw, "Enterprise")
			log.Printf("getEjbcaVersion: %s", raw)
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		time.Sleep(3 * time.Second)
	}
}

// containerLogs returns the last n lines of the EJBCA container log.
func (e *ejbcaEnv) containerLogs(ctx context.Context, n int) string {
	rc, err := e.ctr.Logs(ctx)
	if err != nil {
		return "container logs unavailable: " + err.Error()
	}
	defer func() { _ = rc.Close() }()
	raw, err := io.ReadAll(rc)
	if err != nil {
		return "container logs unavailable: " + err.Error()
	}
	return e.redact(tail(string(raw), n))
}
