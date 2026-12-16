package provider

import (
	"context"
	"fmt"
	"sort"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/problem"
)

// callbackList lists the options of one attribute. eepID is the selected end
// entity profile, zero for a list that does not depend on it.
type callbackList func(ctx context.Context, c *soap.Client, eepID int) ([]soap.NameAndID, error)

// callbackHandler lists the options of an attribute of interface iface,
// version version.
type callbackHandler struct {
	iface    mdl.ConnectorInterface
	version  string
	needsEEP bool
	list     callbackList
}

func endEntityProfiles(ctx context.Context, c *soap.Client, _ int) ([]soap.NameAndID, error) {
	return c.EndEntityProfiles(ctx)
}

func certificateProfiles(ctx context.Context, c *soap.Client, eepID int) ([]soap.NameAndID, error) {
	return c.CertificateProfiles(ctx, eepID)
}

func casInProfile(ctx context.Context, c *soap.Client, eepID int) ([]soap.NameAndID, error) {
	return c.CAsInProfile(ctx, eepID)
}

func everyCA(ctx context.Context, c *soap.Client, _ int) ([]soap.NameAndID, error) {
	return c.CAs(ctx)
}

// allCertificateProfiles lists the certificate profiles of every authorized
// end entity profile, each once.
func allCertificateProfiles(ctx context.Context, c *soap.Client, _ int) ([]soap.NameAndID, error) {
	eeps, err := c.EndEntityProfiles(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	var out []soap.NameAndID
	for _, eep := range eeps {
		cps, err := c.CertificateProfiles(ctx, eep.ID)
		if err != nil {
			return nil, err
		}
		for _, cp := range cps {
			if !seen[cp.ID] {
				seen[cp.ID] = true
				out = append(out, cp)
			}
		}
	}
	return out, nil
}

const (
	authorityInterface = mdl.CONNECTORINTERFACE_AUTHORITY
	discoveryInterface = mdl.CONNECTORINTERFACE_DISCOVERY
)

// callbacks maps the UUID of each attribute with a callback to its handler.
var callbacks = map[string]callbackHandler{
	attr.UUIDEndEntityProfile: {iface: authorityInterface, version: shared.VersionV3, list: endEntityProfiles},
	attr.UUIDCertificateProfile: {iface: authorityInterface, version: shared.VersionV3, needsEEP: true,
		list: certificateProfiles},
	attr.UUIDCertificationAuthority: {iface: authorityInterface, version: shared.VersionV3, needsEEP: true,
		list: casInProfile},
	attr.UUIDDiscoveryCAs:  {iface: discoveryInterface, version: shared.VersionV2, list: everyCA},
	attr.UUIDDiscoveryEEPs: {iface: discoveryInterface, version: shared.VersionV2, list: endEntityProfiles},
	attr.UUIDDiscoveryCPs:  {iface: discoveryInterface, version: shared.VersionV2, list: allCertificateProfiles},
}

// Callback answers the options of an attribute, sorted by name: for an RA
// profile the EJBCA end entity profiles, or the certificate profiles and CAs
// the selected end entity profile allows; for a discovery the CAs, end entity
// profiles and certificate profiles of the picked authority.
func (p *Provider) Callback(ctx context.Context, req *mdl.AttributeCallbackRequestDto) (*mdl.AttributeCallbackResponseDto, error) {
	h, ok := callbacks[req.AttributeUuid]
	if !ok {
		return nil, authority.ErrDefinitionNotFound.WithProperty("attributeUuid", req.AttributeUuid)
	}
	if req.ConnectorInterface != h.iface || req.InterfaceVersion != h.version {
		return nil, shared.Invalid("VALIDATION_FAILED", "callback of attribute %s must target %q/%q, got %q/%q",
			req.AttributeUuid, h.iface, h.version, req.ConnectorInterface, req.InterfaceVersion)
	}
	var eep attr.NameID
	if h.needsEEP {
		var err error
		if eep, err = attr.ParseNameID(req.CurrentAttributes, attr.NameEndEntityProfile); err != nil {
			return nil, err
		}
	}
	connection, err := h.connection(req)
	if err != nil {
		return nil, err
	}
	_, clients, err := p.connect(connection)
	if err != nil {
		return nil, err
	}
	defer clients.Close()
	items, err := h.list(ctx, clients.SOAP, eep.ID)
	if err != nil {
		return nil, problem.FromEJBCA(err)
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	content := make([]mdl.BaseAttributeContentDtoV3, 0, len(items))
	for _, it := range items {
		content = append(content, attr.ProfileContent(attr.NameID{ID: it.ID, Name: it.Name}))
	}
	shared.LoggerFromContext(ctx).DebugContext(ctx, "attribute callback resolved",
		"attribute", req.AttributeName, "options", len(content))
	resp := mdl.NewAttributeCallbackResponseDto()
	resp.Content = content
	return resp, nil
}

// connection returns the authority attributes the callback reaches EJBCA
// with: the authority scope of an RA profile form, the picked authority of a
// discovery form.
func (h callbackHandler) connection(req *mdl.AttributeCallbackRequestDto) ([]mdl.RequestAttribute, error) {
	if h.iface == authorityInterface {
		return authorityScope(req.ContextAttributes)
	}
	picked, err := attr.ParseDiscoveryAuthority(req.CurrentAttributes)
	if err != nil {
		return nil, err
	}
	if _, err := picked.Authority(); err != nil {
		return nil, err
	}
	return picked.Connection, nil
}

// authorityScope returns the authority attributes from the single
// authorities scope of the callback context.
func authorityScope(scopes []mdl.ScopedAttributes) ([]mdl.RequestAttribute, error) {
	var found []mdl.ScopedAttributes
	for _, s := range scopes {
		if s.Scope == mdl.RESOURCE_AUTHORITIES {
			found = append(found, s)
		}
	}
	if len(found) != 1 {
		return nil, problem.Invalid(fmt.Sprintf("contextAttributes must carry exactly one %s scope", mdl.RESOURCE_AUTHORITIES))
	}
	return found[0].Attributes, nil
}
