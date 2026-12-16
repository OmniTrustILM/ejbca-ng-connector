//go:build integration

package integration

import (
	"context"
	"log"
	"regexp"
	"slices"
)

// connectorRules are the access rules of the connector's role.
func connectorRules(eep string) []string {
	return []string{
		"/administrator/",
		"/ca/" + issuingCAName + "/",
		"/ca/" + dcCAName + "/",
		"/ca_functionality/create_certificate/",
		"/ca_functionality/view_certificate/",
		"/ca_functionality/view_certificate_profiles/",
		"/ra_functionality/create_end_entity/",
		"/ra_functionality/edit_end_entity/",
		"/ra_functionality/view_end_entity/",
		"/ra_functionality/revoke_end_entity/",
		"/ra_functionality/view_approvals/",
		"/ra_functionality/view_end_entity_profiles/",
		"/endentityprofilesrules/" + eep + "/create_end_entity/",
		"/endentityprofilesrules/" + eep + "/edit_end_entity/",
		"/endentityprofilesrules/" + eep + "/view_end_entity/",
		"/endentityprofilesrules/" + eep + "/revoke_end_entity/",
	}
}

var rulePattern = regexp.MustCompile(`(?m)^\s+(/\S*)\s*$`)

// setupRoles puts both connector admins into a role holding only
// connectorRules. Rules the image does not offer are skipped and logged. It
// runs after the profile import: end entity profile rules name an existing
// profile.
func (e *ejbcaEnv) setupRoles(ctx context.Context) error {
	if _, err := e.cli(ctx, "roles", "addrole", "--role", connectorRole); err != nil {
		return err
	}
	if err := e.acceptRules(ctx, connectorRules(e.EEPTest.Name)); err != nil {
		return err
	}
	for _, user := range []string{adminUser, adminJKSUser} {
		if err := e.addRoleMember(ctx, connectorRole, user); err != nil {
			return err
		}
	}
	return nil
}

func (e *ejbcaEnv) addRoleMember(ctx context.Context, role, user string) error {
	_, err := e.cli(ctx, "roles", "addrolemember", "--role", role, "--caname", "ManagementCA",
		"--with", "CertificateAuthenticationToken:WITH_COMMONNAME", "--value", user)
	return err
}

// acceptRules grants the connector's role rules. Rules the image does not
// offer are skipped and logged.
func (e *ejbcaEnv) acceptRules(ctx context.Context, rules []string) error {
	help, err := e.cli(ctx, "roles", "changerule", "--help")
	if err != nil {
		return err
	}
	var offered []string
	for _, m := range rulePattern.FindAllStringSubmatch(help, -1) {
		offered = append(offered, m[1])
	}
	for _, rule := range rules {
		if !slices.Contains(offered, rule) {
			log.Printf("access rule %s not offered by this EJBCA: skipped", rule)
			continue
		}
		if _, err := e.cli(ctx, "roles", "changerule", "--name", connectorRole, "--rule", rule, "--state", "ACCEPT"); err != nil {
			return err
		}
	}
	return nil
}
