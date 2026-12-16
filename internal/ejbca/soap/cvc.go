package soap

import (
	"context"
	"encoding/base64"
	"fmt"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/cvc"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/certdata"
)

type cvcRequestRequest struct {
	Username string `xml:"arg0"`
	Password string `xml:"arg1"`
	Request  string `xml:"arg2"`
}

func (r *cvcRequestRequest) Secrets() []string { return nonEmpty(r.Password) }

// CVCRequest enrolls the end entity username with a CVC request and returns
// the DER of the issued card verifiable certificate.
func (c *Client) CVCRequest(ctx context.Context, username, password string, der []byte) ([]byte, error) {
	req := cvcRequestRequest{Username: username, Password: password, Request: base64.StdEncoding.EncodeToString(der)}
	var resp getLastCAChainResponse
	if err := c.Call(ctx, "cvcRequest", &req, &resp); err != nil {
		return nil, err
	}
	if len(resp.Return) == 0 {
		return nil, fmt.Errorf("%w: cvcRequest answer holds no certificate", ErrUnknown)
	}
	cert, err := certdata.DER(resp.Return[0].CertificateData)
	if err != nil {
		return nil, fmt.Errorf("%w: cvcRequest answer: %w", ErrUnknown, err)
	}
	if !cvc.IsCertificate(cert) {
		return nil, fmt.Errorf("%w: cvcRequest answer is not an issued CVC", ErrUnknown)
	}
	return cert, nil
}

// CAs returns every CA the client certificate may use.
func (c *Client) CAs(ctx context.Context) ([]NameAndID, error) {
	return c.nameAndIDs(ctx, "getAvailableCAs", nil)
}
