package soap

import (
	"context"
	"encoding/base64"
	"fmt"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/certdata"
)

// NameAndID is one EJBCA end entity profile, certificate profile or CA.
type NameAndID struct {
	ID   int    `xml:"id"`
	Name string `xml:"name"`
}

type nameAndIDResponse struct {
	Return []NameAndID `xml:"return"`
}

type profileRequest struct {
	EEPID int `xml:"arg0"`
}

// EndEntityProfiles returns the end entity profiles the client certificate
// may use.
func (c *Client) EndEntityProfiles(ctx context.Context) ([]NameAndID, error) {
	return c.nameAndIDs(ctx, "getAuthorizedEndEntityProfiles", nil)
}

// CertificateProfiles returns the certificate profiles the end entity profile
// eepID allows.
func (c *Client) CertificateProfiles(ctx context.Context, eepID int) ([]NameAndID, error) {
	return c.nameAndIDs(ctx, "getAvailableCertificateProfiles", &profileRequest{EEPID: eepID})
}

// CAsInProfile returns the CAs the end entity profile eepID allows.
func (c *Client) CAsInProfile(ctx context.Context, eepID int) ([]NameAndID, error) {
	return c.nameAndIDs(ctx, "getAvailableCAsInProfile", &profileRequest{EEPID: eepID})
}

func (c *Client) nameAndIDs(ctx context.Context, op string, req any) ([]NameAndID, error) {
	var resp nameAndIDResponse
	if err := c.Call(ctx, op, req, &resp); err != nil {
		return nil, err
	}
	if resp.Return == nil {
		return []NameAndID{}, nil
	}
	return resp.Return, nil
}

type getProfileRequest struct {
	ID   int    `xml:"arg0"`
	Kind string `xml:"arg1"`
}

type getProfileResponse struct {
	Return string `xml:"return"`
}

// Profile returns the XML export of the profile id of kind: "eep" for an end
// entity profile, "cp" for a certificate profile.
func (c *Client) Profile(ctx context.Context, id int, kind string) ([]byte, error) {
	var resp getProfileResponse
	if err := c.Call(ctx, "getProfile", &getProfileRequest{ID: id, Kind: kind}, &resp); err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(certdata.StripSpace(resp.Return))
	if err != nil {
		return nil, fmt.Errorf("%w: getProfile answer is not base64", ErrUnknown)
	}
	return b, nil
}
