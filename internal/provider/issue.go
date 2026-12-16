package provider

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/cvc"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/eep"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/passwd"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/problem"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

var _ authority.IssueAttributeProvider = (*Provider)(nil)

const (
	detailOtherEndEntity = "An EJBCA end entity with the derived username already exists under another end " +
		"entity profile or CA: change the username method, prefix or postfix of the RA profile"
	// detailHiddenEndEntity names the username of a refused end entity write
	// for which findUser found nothing: EJBCA hides an end entity of a profile
	// outside the client certificate's role from findUser and refuses to
	// change it, so either cause is possible.
	detailHiddenEndEntity = "EJBCA refused to write the end entity with username %q: an end entity with this " +
		"username may exist under an end entity profile the client certificate in " + attr.NameClientKeystore +
		" has no access to, or the client certificate lacks the access rules for the end entity profile or CA " +
		"of the RA profile"
	detailCRMFApproval = "EJBCA needs an approval for this end entity, and approvals are supported only for " +
		"PKCS#10 and CVC requests: EJBCA has queued an approval request for the end entity, which an EJBCA administrator " +
		"must reject (or which must expire) before the request is submitted again as PKCS#10"
	detailCVCNotAuthenticated = "EJBCA refused the authenticated CVC request: neither an earlier certificate of " +
		"the end entity nor a CA certificate verifies its outer signature, its public key is the key of an " +
		"earlier certificate of the end entity, or the client certificate in " + attr.NameClientKeystore +
		" lacks the access rule /ca_functionality/create_certificate/"
)

// IssueAttributes answers the issue attributes; the email address only when
// the RA profile's end entity profile uses one.
func (p *Provider) IssueAttributes(ctx context.Context, req *mdl.CertificateAttributeListRequestDtoV3) ([]mdl.BaseAttributeDto, error) {
	profile, err := p.raEndEntityProfile(ctx, req)
	if err != nil {
		return nil, err
	}
	if profile.Email == nil {
		return attr.IssueAttributes(nil), nil
	}
	return attr.IssueAttributes(&attr.Email{Required: profile.EmailRequired(), Domains: eep.DomainDescription(*profile.Email)}), nil
}

// Issue enrolls the request for an EJBCA end entity. A request bound to a
// registration (its meta names the end entity) enrolls for the registered end
// entity. Otherwise the identity, from the structured request content when
// present or else from the request, is checked against the end entity
// profile and written to the end entity of the username derived from it as
// the RA profile says. The request itself goes to EJBCA unchanged. An end
// entity of that name under another end entity profile or CA is refused and
// left untouched.
func (p *Provider) Issue(ctx context.Context, req *mdl.CertificateSignRequestDtoV3) (*mdl.CertificateDataResponseDtoV3, bool, error) {
	format := requestFormat(req.Format)
	ra, err := attr.ParseRAProfile(req.RaProfileAttributes)
	if err != nil {
		return nil, false, err
	}
	in, err := attr.ParseIssue(req.Attributes)
	if err != nil {
		return nil, false, err
	}
	override, err := requestContentIdentity(ctx, req.RequestContent, format)
	if err != nil {
		return nil, false, err
	}
	registered, bound := attr.MetaValue(req.Meta, attr.NameMetaEjbcaUsername)
	der, id, err := decodeRequest(req.Request, format, override, bound)
	if err != nil {
		return nil, false, err
	}
	a, clients, err := p.connect(req.AuthorityAttributes)
	if err != nil {
		return nil, false, err
	}
	defer clients.Close()
	var user soap.UserData
	found := true
	if bound {
		if in.Email != "" || len(in.ExtensionData) > 0 {
			shared.LoggerFromContext(ctx).DebugContext(ctx, "issue attributes ignored for a registered end entity")
		}
		user, err = p.existingEndEntity(ctx, clients, ra, registered, id, "The registered EJBCA end entity no longer exists")
	} else {
		user, found, err = p.newEndEntity(ctx, clients, ra, in, *id)
	}
	if err != nil {
		return nil, false, err
	}
	resp, accepted, err := p.enroll(ctx, clients, user, !found, certRequest{format, der}, ra, attr.OperationIssue)
	if err != nil {
		return nil, false, err
	}
	logEnrollment(ctx, "certificate issued", a, user, format, resp, accepted)
	return resp, accepted, nil
}

// newEndEntity derives the username of id as the RA profile says, checks id
// against the RA profile's end entity profile and returns the end entity that
// carries it, without a password, and whether findUser found an end entity of
// that name. One under another end entity profile or CA is a conflict.
func (p *Provider) newEndEntity(ctx context.Context, clients *ejbca.Clients, ra attr.RAProfile, in attr.Issue,
	id request.Identity) (soap.UserData, bool, error) {
	username, err := passwd.Username(ra.UsernameMethod, id, ra.Prefix, ra.Postfix)
	if err != nil {
		return soap.UserData{}, false, err
	}
	if err := validateAgainstProfile(ctx, clients, ra, id); err != nil {
		return soap.UserData{}, false, err
	}
	existing, err := findEndEntity(ctx, clients, username, ra)
	if err != nil {
		return soap.UserData{}, false, err
	}
	return soap.UserData{
		Username:               username,
		SubjectDN:              id.DNString(),
		SubjectAltName:         id.SANString(),
		Email:                  in.Email,
		ExtendedInformation:    extendedInformation(in.ExtensionData),
		EndEntityProfileName:   ra.EEP.Name,
		CertificateProfileName: ra.CP.Name,
		CAName:                 ra.CA.Name,
		Status:                 soap.StatusNew,
		TokenType:              soap.TokenUserGenerated,
		SendNotification:       ra.SendNotifications,
	}, existing != nil, nil
}

// existingEndEntity returns the end entity username set back to NEW with the
// certificate profile of the RA profile, without a password. It keeps its
// subject and SANs unless override, checked against the end entity profile,
// replaces them. gone is the detail when EJBCA no longer has it.
func (p *Provider) existingEndEntity(ctx context.Context, clients *ejbca.Clients, ra attr.RAProfile, username string,
	override *request.Identity, gone string) (soap.UserData, error) {
	if override != nil {
		if err := validateAgainstProfile(ctx, clients, ra, *override); err != nil {
			return soap.UserData{}, err
		}
	}
	found, err := findEndEntity(ctx, clients, username, ra)
	if err != nil {
		return soap.UserData{}, err
	}
	if found == nil {
		return soap.UserData{}, shared.NotFound("RESOURCE_NOT_FOUND", "%s", gone)
	}
	user := *found
	user.Status = soap.StatusNew
	user.CertificateProfileName = ra.CP.Name
	if override != nil {
		user.SubjectDN = override.DNString()
		user.SubjectAltName = override.SANString()
	}
	return user, nil
}

// decodeRequest decodes the certificate request and returns the identity to
// write: content's when set, nil when the end entity keeps its own (keep),
// else the request's. Only in that last case is the request's subject read,
// so one the connector cannot map does not matter when it is not used.
func decodeRequest(b64 string, format mdl.CertificateRequestFormat, content *request.Identity,
	keep bool) ([]byte, *request.Identity, error) {
	if content != nil || keep {
		der, err := request.Decode(b64, format)
		return der, content, err
	}
	r, err := request.Parse(b64, format)
	if err != nil {
		return nil, nil, err
	}
	return r.DER, &r.Identity, nil
}

// validateAgainstProfile reads the RA profile's end entity profile and
// checks id against it.
func validateAgainstProfile(ctx context.Context, clients *ejbca.Clients, ra attr.RAProfile, id request.Identity) error {
	profile, err := endEntityProfile(ctx, clients, ra)
	if err != nil {
		return err
	}
	return validateIdentity(profile, id)
}

// contentIdentity returns the identity of structured request content, or nil
// when the request has none.
func contentIdentity(ctx context.Context, c *mdl.X509RequestContent) (*request.Identity, error) {
	if c == nil {
		return nil, nil
	}
	id, err := request.FromContent(c)
	if err != nil {
		return nil, err
	}
	if len(c.KeyUsage) > 0 || len(c.ExtendedKeyUsage) > 0 || len(c.Extensions) > 0 {
		shared.LoggerFromContext(ctx).DebugContext(ctx,
			"key usage, extended key usage and extensions of the request content are ignored: "+
				"the EJBCA certificate profile decides them")
	}
	return &id, nil
}

// requestContentIdentity returns the identity of the structured content of a
// request in format, or nil when it has none. Content describes an X.509
// certificate: it is refused for a CVC request before it is read.
func requestContentIdentity(ctx context.Context, c *mdl.X509RequestContent,
	format mdl.CertificateRequestFormat) (*request.Identity, error) {
	if c != nil && format == mdl.CERTIFICATEREQUESTFORMAT_CVC {
		return nil, request.Invalid("structured request content applies to X.509 requests only")
	}
	return contentIdentity(ctx, c)
}

// requestFormat returns the request format; an absent format is PKCS#10.
func requestFormat(f *mdl.CertificateRequestFormat) mdl.CertificateRequestFormat {
	if f == nil {
		return mdl.CERTIFICATEREQUESTFORMAT_PKCS10
	}
	return *f
}

func extendedInformation(exts []attr.Extension) []soap.ExtendedInformation {
	var out []soap.ExtendedInformation
	for _, e := range exts {
		out = append(out, soap.ExtendedInformation{Name: e.OID, Value: e.Value})
	}
	return out
}

// findEndEntity returns the end entity username, or nil when EJBCA has none.
// One under another end entity profile or CA than the RA profile's belongs
// to someone else: it is a conflict.
func findEndEntity(ctx context.Context, clients *ejbca.Clients, username string, ra attr.RAProfile) (*soap.UserData, error) {
	u, err := clients.SOAP.FindUser(ctx, username)
	if err != nil {
		return nil, problem.FromEJBCA(err)
	}
	if u != nil && (u.EndEntityProfileName != ra.EEP.Name || u.CAName != ra.CA.Name) {
		return nil, shared.Conflict("RESOURCE_ALREADY_EXISTS", detailOtherEndEntity)
	}
	return u, nil
}

// certRequest is a certificate request in DER and its format.
type certRequest struct {
	format mdl.CertificateRequestFormat
	der    []byte
}

// enroll writes the end entity user with an enrollment password of this call
// alone and enrolls req for it, answering the issued certificate with its
// metadata. When another call writes the end entity in between, EJBCA refuses
// the password instead of issuing for the other call's subject and profile.
// An authenticated CVC request is the exception: EJBCA sets the password of
// the end entity to the one sent once the outer signature verifies.
//
// A PKCS#10 or CVC request is kept in the end entity so EJBCA can issue from
// it once a queued write is approved: the answer is then accepted with the
// approval metadata. A CRMF request cannot wait for an approval and
// drops an older kept request. notFound says findUser found no end entity, so
// a refused write may be one EJBCA hides from the client certificate.
func (p *Provider) enroll(ctx context.Context, clients *ejbca.Clients, user soap.UserData, notFound bool, req certRequest,
	ra attr.RAProfile, op attr.Operation) (*mdl.CertificateDataResponseDtoV3, bool, error) {
	format, der := req.format, req.der
	nonce := rand.Text()
	user.Password = passwd.Password(p.cfg.EnrollmentPasswordKey, user.Username, nonce)
	kept := format != mdl.CERTIFICATEREQUESTFORMAT_CRMF
	user.ExtendedInformation = withoutCertificateRequest(user.ExtendedInformation)
	if kept {
		user.ExtendedInformation = append(user.ExtendedInformation, soap.ExtendedInformation{
			Name: soap.ExtCertificateRequest, Value: base64.StdEncoding.EncodeToString(der)})
	}
	if err := clients.SOAP.EditUser(ctx, user); err != nil {
		id, waiting := approvalRequest(err)
		switch {
		case !waiting:
			return nil, false, editUserError(err, user.Username, notFound)
		case !kept:
			return nil, false, shared.Invalid("POLICY_VIOLATION", detailCRMFApproval)
		}
		return waitingResponse(attr.CertificateMeta(user.Username, ra), attr.ApprovalMeta(op, id),
			attr.EnrollmentMeta(nonce)), true, nil
	}
	submit, certType := clients.SOAP.PKCS10Request, mdl.CERTIFICATETYPE_X_509
	switch format {
	case mdl.CERTIFICATEREQUESTFORMAT_CRMF:
		submit = clients.SOAP.CRMFRequest
	case mdl.CERTIFICATEREQUESTFORMAT_CVC:
		submit, certType = clients.SOAP.CVCRequest, mdl.CERTIFICATETYPE_CVC
	}
	cert, err := submit(ctx, user.Username, user.Password, der)
	if err != nil {
		return nil, false, submitError(err, req)
	}
	resp := mdl.NewCertificateDataResponseDtoV3()
	resp.SetCertificateData(base64.StdEncoding.EncodeToString(cert))
	resp.SetCertificateType(certType)
	resp.Meta = attr.CertificateMeta(user.Username, ra)
	return resp, false, nil
}

// editUserError maps a refused end entity write. notFound says that findUser
// found no end entity of username.
func editUserError(err error, username string, notFound bool) error {
	if notFound && errors.Is(err, soap.ErrAuthorizationDenied) {
		return problem.Invalid(fmt.Sprintf(detailHiddenEndEntity, username))
	}
	return problem.FromEJBCA(err)
}

// submitError maps a refused enrollment call. EJBCA refuses an authenticated
// CVC request whose outer signature it cannot verify, or whose key an earlier
// certificate of the end entity holds, as an authorization failure, the same
// failure as a missing access rule to create certificates, which the end
// entity write before it does not need.
func submitError(err error, req certRequest) error {
	if req.format == mdl.CERTIFICATEREQUESTFORMAT_CVC && errors.Is(err, soap.ErrAuthorizationDenied) {
		if r, perr := cvc.ParseRequest(req.der); perr == nil && r.Authenticated {
			return problem.Invalid(detailCVCNotAuthenticated)
		}
	}
	return problem.FromEJBCA(err)
}

// withoutCertificateRequest returns a copy of info without its certificate
// request entries, with room for one more.
func withoutCertificateRequest(info []soap.ExtendedInformation) []soap.ExtendedInformation {
	out := make([]soap.ExtendedInformation, 0, len(info)+1)
	for _, e := range info {
		if e.Name != soap.ExtCertificateRequest {
			out = append(out, e)
		}
	}
	return out
}

// approvalRequest returns the id of the approval request EJBCA queued the
// change for, when err reports one.
func approvalRequest(err error) (int, bool) {
	var wait *soap.ErrWaitingForApproval
	if errors.As(err, &wait) {
		return wait.RequestID, true
	}
	return 0, false
}

// waitingResponse answers a request that waits for an approval: meta only.
func waitingResponse(meta ...[]mdl.MetadataAttribute) *mdl.CertificateDataResponseDtoV3 {
	resp := mdl.NewCertificateDataResponseDtoV3()
	resp.Meta = slices.Concat(meta...)
	return resp
}

// logWaiting logs that the request of meta waits for an EJBCA approval.
func logWaiting(ctx context.Context, a attr.Authority, meta []mdl.MetadataAttribute, args ...any) {
	op, id, _ := attr.ParseApproval(meta)
	shared.LoggerFromContext(ctx).InfoContext(ctx, "waiting for EJBCA approval",
		append([]any{"host", a.BaseURL.Host, "operation", op, "approvalRequestId", id}, args...)...)
}

// logEnrollment logs an enrollment, or that it waits for an approval, without
// its password, request or certificate.
func logEnrollment(ctx context.Context, msg string, a attr.Authority, user soap.UserData, format mdl.CertificateRequestFormat,
	resp *mdl.CertificateDataResponseDtoV3, accepted bool) {
	if accepted {
		logWaiting(ctx, a, resp.Meta, "username", user.Username, "format", format)
		return
	}
	shared.LoggerFromContext(ctx).InfoContext(ctx, msg,
		"host", a.BaseURL.Host, "username", user.Username, "endEntityProfile", user.EndEntityProfileName,
		"certificateProfile", user.CertificateProfileName, "ca", user.CAName, "format", format)
}
