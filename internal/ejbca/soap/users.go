package soap

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/certdata"
)

const (
	// StatusNew is the EJBCA end entity status that allows one enrollment.
	StatusNew = 10
	// TokenUserGenerated is the token type of a certificate whose key the
	// requester generated.
	TokenUserGenerated = "USERGENERATED"
	// ExtCertificateRequest is the name of the extended information entry
	// that holds the DER PKCS#10 request EJBCA issues from after an approval.
	ExtCertificateRequest = "CERTIFICATE_REQUEST"

	matchWithUsername = 0
	matchTypeEquals   = 0
	responseType      = "CERTIFICATE"
)

// ExtendedInformation is one name and value of an end entity's extension data.
type ExtendedInformation struct {
	Name  string `xml:"name"`
	Value string `xml:"value"`
}

// UserData is an EJBCA end entity (UserDataVOWS). The fields are in WSDL
// order, which EJBCA requires. editUser replaces the whole end entity, so
// every field findUser answers is kept here for the write back.
type UserData struct {
	CAName                 string                `xml:"caName"`
	CardNumber             string                `xml:"cardNumber,omitempty"`
	CertificateProfileName string                `xml:"certificateProfileName"`
	ClearPwd               bool                  `xml:"clearPwd"`
	Email                  string                `xml:"email,omitempty"`
	EndEntityProfileName   string                `xml:"endEntityProfileName"`
	ExtendedInformation    []ExtendedInformation `xml:"extendedInformation"`
	KeyRecoverable         bool                  `xml:"keyRecoverable"`
	Password               string                `xml:"password,omitempty"`
	SendNotification       bool                  `xml:"sendNotification"`
	Status                 int                   `xml:"status"`
	SubjectAltName         string                `xml:"subjectAltName,omitempty"`
	SubjectDN              string                `xml:"subjectDN"`
	TokenType              string                `xml:"tokenType"`
	Username               string                `xml:"username"`
}

// Secrets returns the enrollment password, for the body log to remove.
func (u UserData) Secrets() []string { return nonEmpty(u.Password) }

type userMatch struct {
	MatchWith  int    `xml:"matchwith"`
	MatchType  int    `xml:"matchtype"`
	MatchValue string `xml:"matchvalue"`
}

type findUserRequest struct {
	Match userMatch `xml:"arg0"`
}

type findUserResponse struct {
	Return []UserData `xml:"return"`
}

type editUserRequest struct {
	User UserData `xml:"arg0"`
}

func (r *editUserRequest) Secrets() []string { return r.User.Secrets() }

// enrollRequest is the argument list of pkcs10Request and crmfRequest. The
// hard token serial number is left out, as it is for a software token.
type enrollRequest struct {
	Username     string `xml:"arg0"`
	Password     string `xml:"arg1"`
	Request      string `xml:"arg2"`
	HardTokenSN  string `xml:"arg3,omitempty"`
	ResponseType string `xml:"arg4"`
}

func (r *enrollRequest) Secrets() []string { return nonEmpty(r.Password) }

type enrollResponse struct {
	Return struct {
		Data string `xml:"data"`
	} `xml:"return"`
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// FindUser returns the end entity with exactly this username, or nil when
// EJBCA has none.
func (c *Client) FindUser(ctx context.Context, username string) (*UserData, error) {
	req := findUserRequest{Match: userMatch{MatchWith: matchWithUsername, MatchType: matchTypeEquals, MatchValue: username}}
	var resp findUserResponse
	if err := c.Call(ctx, "findUser", &req, &resp); err != nil {
		return nil, err
	}
	if len(resp.Return) == 0 {
		return nil, nil
	}
	return &resp.Return[0], nil
}

// EditUser creates the end entity u, or replaces the end entity of the same
// username.
func (c *Client) EditUser(ctx context.Context, u UserData) error {
	return c.Call(ctx, "editUser", &editUserRequest{User: u}, nil)
}

// PKCS10Request enrolls the end entity username with a PKCS#10 request and
// returns the DER of the issued certificate.
func (c *Client) PKCS10Request(ctx context.Context, username, password string, der []byte) ([]byte, error) {
	return c.enroll(ctx, "pkcs10Request", username, password, der)
}

// CRMFRequest enrolls the end entity username with a CRMF request and returns
// the DER of the issued certificate.
func (c *Client) CRMFRequest(ctx context.Context, username, password string, der []byte) ([]byte, error) {
	return c.enroll(ctx, "crmfRequest", username, password, der)
}

func (c *Client) enroll(ctx context.Context, op, username, password string, der []byte) ([]byte, error) {
	req := enrollRequest{
		Username: username, Password: password,
		Request: base64.StdEncoding.EncodeToString(der), ResponseType: responseType,
	}
	var resp enrollResponse
	if err := c.Call(ctx, op, &req, &resp); err != nil {
		return nil, err
	}
	cert, err := certdata.DER(resp.Return.Data)
	if err != nil {
		return nil, fmt.Errorf("%w: %s answer: %w", ErrUnknown, op, err)
	}
	if _, err := x509.ParseCertificate(cert); err != nil {
		return nil, fmt.Errorf("%w: %s answer is not an X.509 certificate", ErrUnknown, op)
	}
	return cert, nil
}
