//go:build integration

// Package integration runs the connector binary against a real EJBCA CE
// container. Run with: go test -tags integration ./test/integration/
// Environment: EJBCA_IMAGE (default keyfactor/ejbca-ce:9.6.3); EJBCA_KEEP=1
// (with TESTCONTAINERS_RYUK_DISABLED=true) leaves EJBCA running and writes
// its connection material to test/integration/.ejbca/.
package integration

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stack is the environment every test runs against.
type stack struct {
	ejbca *ejbcaEnv
	a, b  *connector // two processes of the same binary
}

var st *stack

const (
	keepDir  = ".ejbca"
	logLines = 200
)

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	ctx := context.Background()
	start := time.Now()
	keep := os.Getenv("EJBCA_KEEP") == "1"
	st = &stack{}

	e, err := startEJBCA(ctx)
	st.ejbca = e
	// A container is kept only with its connection material written.
	kept := false
	defer func() {
		if kept {
			log.Printf("EJBCA kept running at %s", e.URL)
			return
		}
		if e.ctr != nil {
			if err := e.ctr.Terminate(context.Background()); err != nil {
				log.Printf("terminate EJBCA: %v", err)
			}
		}
	}()
	if err != nil {
		log.Printf("bootstrap failed at start EJBCA: %v", err)
		return 1
	}
	if err := bootstrap(ctx, e); err != nil {
		log.Printf("bootstrap failed at %v", err)
		log.Printf("EJBCA log (last %d lines):\n%s", logLines, e.containerLogs(ctx, logLines))
		return 1
	}
	log.Printf("EJBCA %s bootstrapped in %s", e.Version, time.Since(start).Round(time.Second))

	dir, err := os.MkdirTemp("", "ejbca-ng-connector-it-")
	if err != nil {
		log.Printf("bootstrap failed at temp dir: %v", err)
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	enrollmentKey := randomSecret()
	secrets := knownSecrets(e, enrollmentKey)
	if err := startConnectors(ctx, dir, enrollmentKey); err != nil {
		log.Printf("bootstrap failed at connectors: %v", err)
		st.a.stop()
		st.b.stop()
		dumpConnectorLogs(secrets)
		return 1
	}

	code := m.Run()
	st.a.stop()
	st.b.stop()
	leaks := leakCheck(secrets, st.a, st.b)
	if len(leaks) > 0 {
		log.Printf("secret leak check failed: %s", strings.Join(leaks, "; "))
		code = 1
	}
	if code != 0 {
		// A log that leaked is not printed, not even redacted.
		if len(leaks) == 0 {
			dumpConnectorLogs(secrets)
		}
		log.Printf("EJBCA log (last %d lines):\n%s", logLines, e.containerLogs(ctx, logLines))
	}
	if keep {
		if err := writeKeepDir(e); err != nil {
			log.Printf("write %s: %v", keepDir, err)
			code = 1
		} else {
			kept = true
		}
	}
	log.Printf("integration run took %s", time.Since(start).Round(time.Second))
	return code
}

// step wraps err with the bootstrap step name.
func step(name string, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// bootstrap configures EJBCA for the suite. The approval profile comes
// before the certificate profiles, which embed its id; the role comes after
// the end entity profile, which its rules name.
func bootstrap(ctx context.Context, e *ejbcaEnv) error {
	steps := []struct {
		name string
		fn   func(context.Context) error
	}{
		{"protocols", e.setupProtocols},
		{"CAs", e.createCAs},
		{"admins", e.createAdmins},
		{"approval profile", e.createApprovalProfile},
		{"profiles", e.importProfiles},
		{"roles", e.setupRoles},
		{"version", e.readVersion},
		{"profile check", e.checkProfiles},
		{"CVC", e.setupCVCRecorded},
	}
	for _, s := range steps {
		t := time.Now()
		if err := step(s.name, s.fn(ctx)); err != nil {
			return err
		}
		log.Printf("bootstrap %s done in %s", s.name, time.Since(t).Round(time.Millisecond))
	}
	return nil
}

func startConnectors(ctx context.Context, dir, enrollmentKey string) error {
	bin, err := buildConnector(dir)
	if err != nil {
		return err
	}
	if st.a, err = startConnector(ctx, bin, dir, "connector-a", enrollmentKey); err != nil {
		return err
	}
	st.b, err = startConnector(ctx, bin, dir, "connector-b", enrollmentKey)
	return err
}

// dumpConnectorLogs prints the tail of each connector log with secrets
// redacted.
func dumpConnectorLogs(secrets map[string]string) {
	for _, c := range []*connector{st.a, st.b} {
		if c != nil {
			log.Printf("%s (last %d lines):\n%s", filepath.Base(c.logPath), logLines,
				redactSecrets(c.logTail(logLines), secrets))
		}
	}
}

// knownSecrets names the values no connector log may contain: the
// passwords, the enrollment key and the start of each keystore.
func knownSecrets(e *ejbcaEnv, enrollmentKey string) map[string]string {
	secrets := map[string]string{
		"admin keystore password":    e.AdminPass,
		"approver keystore password": e.ApproverPass,
		"enrollment password key":    enrollmentKey,
	}
	for name, ks := range map[string][]byte{
		"admin PKCS12 keystore":    e.AdminP12,
		"admin PKCS12 as written":  e.AdminP12EJBCA,
		"admin JKS keystore":       e.AdminJKS,
		"approver PKCS12 keystore": e.ApproverP12,
	} {
		b64 := base64.StdEncoding.EncodeToString(ks)
		secrets[name] = b64[:min(32, len(b64))]
	}
	return secrets
}

// redactSecrets replaces every non-empty secret value in s.
func redactSecrets(s string, secrets map[string]string) string {
	for _, v := range secrets {
		if v != "" {
			s = strings.ReplaceAll(s, v, "<redacted>")
		}
	}
	return s
}

// leakCheck scans the connector logs for secrets. It names what leaked,
// never the value.
func leakCheck(secrets map[string]string, conns ...*connector) []string {
	var leaks []string
	for _, c := range conns {
		raw, err := os.ReadFile(c.logPath)
		if err != nil {
			leaks = append(leaks, filepath.Base(c.logPath)+" unreadable")
			continue
		}
		for name, v := range secrets {
			if v != "" && strings.Contains(string(raw), v) {
				leaks = append(leaks, name+" in "+filepath.Base(c.logPath))
			}
		}
	}
	return leaks
}

// writeKeepDir writes the material for manual use of a kept EJBCA.
func writeKeepDir(e *ejbcaEnv) error {
	if err := os.MkdirAll(keepDir, 0o700); err != nil {
		return err
	}
	b64 := base64.StdEncoding.EncodeToString
	pemCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.TrustDER})
	ids := fmt.Sprintf("ISSUING_CA_ID=%d\nISSUING_CA_NAME=%s\nDC_CA_ID=%d\nDC_CA_NAME=%s\n"+
		"CP_TEST_ID=%d\nCP_APPROVAL_ID=%d\nCP_DISCOVERY_ID=%d\nEEP_TEST_ID=%d\nAPPROVAL_PROFILE_ID=%d\n",
		e.IssuingCA.ID, e.IssuingCA.Name, e.DCCA.ID, e.DCCA.Name,
		e.CPTest.ID, e.CPApproval.ID, e.CPDiscovery.ID, e.EEPTest.ID, e.ApprovalProfileID)
	files := map[string][]byte{
		"ejbca-url":               []byte(e.URL + "\n"),
		"managementca.pem":        pemCA,
		"managementca.der.b64":    []byte(b64(e.TrustDER) + "\n"),
		"connector-admin.p12":     e.AdminP12,
		"connector-admin.p12.b64": []byte(b64(e.AdminP12) + "\n"),
		"connector-admin.jks":     e.AdminJKS,
		"approver-admin.p12":      e.ApproverP12,
		"passwords.env":           []byte("ADMIN_PASSWORD=" + e.AdminPass + "\nAPPROVER_PASSWORD=" + e.ApproverPass + "\n"),
		"ids.env":                 []byte(ids),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(keepDir, name), data, 0o600); err != nil {
			return err
		}
	}
	abs, _ := filepath.Abs(keepDir)
	log.Printf("EJBCA connection material written to %s", abs)
	return nil
}
