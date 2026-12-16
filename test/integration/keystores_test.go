//go:build integration

package integration

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"

	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"software.sslmate.com/src/go-pkcs12"
)

// createAdmins issues the admin keystores and reads the ManagementCA
// certificate.
func (e *ejbcaEnv) createAdmins(ctx context.Context) error {
	e.AdminPass, e.ApproverPass = e.newSecret(), e.newSecret()
	var err error
	if e.AdminP12, e.AdminP12EJBCA, err = e.issueKeystore(ctx, adminUser, "P12", e.AdminPass); err != nil {
		return err
	}
	if e.AdminJKS, _, err = e.issueKeystore(ctx, adminJKSUser, "JKS", e.AdminPass); err != nil {
		return err
	}
	if e.ApproverP12, _, err = e.issueKeystore(ctx, approverUser, "P12", e.ApproverPass); err != nil {
		return err
	}
	// The approver also configures EJBCA through the admin web and reads the
	// fixed profiles.
	if err := e.addRoleMember(ctx, superRole, approverUser); err != nil {
		return err
	}
	if _, err := e.cli(ctx, "ca", "getcacert", "--caname", "ManagementCA", "-f", outDir+"/managementca.pem"); err != nil {
		return err
	}
	raw, err := e.copyOut(ctx, outDir+"/managementca.pem")
	if err != nil {
		return err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return errors.New("ManagementCA certificate is not PEM")
	}
	e.TrustDER = block.Bytes
	return nil
}

// issueKeystore creates the end entity user (CN=user) on ManagementCA and
// has EJBCA generate its keystore of token type P12 or JKS. It returns the
// keystore Go can read and the file EJBCA wrote; they differ only for a
// PKCS12 that is not DER-encoded.
func (e *ejbcaEnv) issueKeystore(ctx context.Context, user, token, password string) (usable, written []byte, err error) {
	if _, err := e.cli(ctx, "ra", "addendentity", "--username", user, "--dn", "CN="+user+",O=Integration Test",
		"--caname", "ManagementCA", "--type", "1", "--token", token, "--password", password,
		"--certprofile", "ENDUSER"); err != nil {
		return nil, nil, err
	}
	if _, err := e.cli(ctx, "ra", "setclearpwd", "--username", user, "--password", password); err != nil {
		return nil, nil, err
	}
	if _, err := e.cli(ctx, "batch", "--username", user, "--keyalg", "RSA", "--keyspec", "2048", "-dir", outDir); err != nil {
		return nil, nil, err
	}
	path := outDir + "/" + user + "." + strings.ToLower(token)
	raw, err := e.copyOut(ctx, path)
	if err != nil || token != "P12" {
		return raw, raw, err
	}
	if _, _, _, err := pkcs12.DecodeChain(raw, password); err == nil {
		return raw, raw, nil
	}
	// EJBCA before 9.4 writes BER-encoded PKCS12, which Go's decoder refuses;
	// keytool re-encodes it as DER.
	log.Printf("%s keystore is not DER-encoded PKCS12: re-encoded with keytool", user)
	der := path + ".der"
	code, rd, err := e.ctr.Exec(ctx, []string{"keytool", "-importkeystore", "-noprompt",
		"-srckeystore", path, "-srcstoretype", "PKCS12", "-srcstorepass", password,
		"-destkeystore", der, "-deststoretype", "PKCS12", "-deststorepass", password}, tcexec.Multiplexed())
	if err != nil {
		return nil, nil, err
	}
	if code != 0 {
		out, _ := io.ReadAll(rd)
		return nil, nil, fmt.Errorf("keytool exited %d: %s", code, e.redact(string(out)))
	}
	usable, err = e.copyOut(ctx, der)
	return usable, raw, err
}
