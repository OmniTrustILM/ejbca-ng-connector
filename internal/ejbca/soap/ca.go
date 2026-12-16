package soap

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/certdata"
)

type getLastCAChainRequest struct {
	CAName string `xml:"arg0"`
}

// getLastCAChainResponse is the answer of getLastCAChain and of cvcRequest: a
// list of certificates (for cvcRequest the issued one first, then its chain).
type getLastCAChainResponse struct {
	Return []struct {
		CertificateData string `xml:"certificateData"`
	} `xml:"return"`
}

type getLatestCRLRequest struct {
	CAName string `xml:"arg0"`
	Delta  bool   `xml:"arg1"`
}

type getLatestCRLResponse struct {
	Return string `xml:"return"`
}

// CAChain returns the DER certificates of the CA chain of caName, in the
// order EJBCA returns them: the CA's own certificate first, the root last.
func (c *Client) CAChain(ctx context.Context, caName string) ([][]byte, error) {
	var resp getLastCAChainResponse
	if err := c.Call(ctx, "getLastCAChain", &getLastCAChainRequest{CAName: caName}, &resp); err != nil {
		return nil, err
	}
	chain := make([][]byte, 0, len(resp.Return))
	for i, r := range resp.Return {
		der, err := certdata.DER(r.CertificateData)
		if err != nil {
			return nil, fmt.Errorf("%w: getLastCAChain certificate %d: %w", ErrUnknown, i, err)
		}
		chain = append(chain, der)
	}
	return chain, nil
}

// LatestCRL returns the DER of the latest CRL of caName, or the delta CRL
// when delta is set. It is empty when EJBCA holds no such CRL.
func (c *Client) LatestCRL(ctx context.Context, caName string, delta bool) ([]byte, error) {
	var resp getLatestCRLResponse
	if err := c.Call(ctx, "getLatestCRL", &getLatestCRLRequest{CAName: caName, Delta: delta}, &resp); err != nil {
		return nil, err
	}
	der, err := base64.StdEncoding.DecodeString(certdata.StripSpace(resp.Return))
	if err != nil {
		return nil, fmt.Errorf("%w: getLatestCRL answer is not base64", ErrUnknown)
	}
	if len(der) > 0 {
		if _, err := x509.ParseRevocationList(der); err != nil {
			return nil, fmt.Errorf("%w: getLatestCRL answer is not a CRL", ErrUnknown)
		}
	}
	return der, nil
}
