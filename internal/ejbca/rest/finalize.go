package rest

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/cvc"
)

type finalizeRequest struct {
	Password       string `json:"password"`
	ResponseFormat string `json:"response_format"`
}

// Secrets lists the values DEBUG body logs must scrub.
func (r finalizeRequest) Secrets() []string { return []string{r.Password} }

type finalizeResponse struct {
	Certificate string `json:"certificate"`
}

// Finalize asks EJBCA to issue the certificate of the approved request
// requestID for the end entity with password. It returns the DER certificate,
// (X.509 or CVC), or pending when the approval request still waits for a decision.
func (c *Client) Finalize(ctx context.Context, requestID int, password string) (der []byte, pending bool, err error) {
	path := fmt.Sprintf("/v1/certificate/%d/finalize", requestID)
	status, raw, err := c.send(ctx, http.MethodPost, path, finalizeRequest{Password: password, ResponseFormat: "DER"})
	if err != nil {
		return nil, false, err
	}
	if status == http.StatusAccepted {
		return nil, true, nil
	}
	var resp finalizeResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, false, ErrMalformedResponse
	}
	der, err = base64.StdEncoding.DecodeString(resp.Certificate)
	if err != nil {
		return nil, false, ErrMalformedResponse
	}
	if _, err := x509.ParseCertificate(der); err != nil && !cvc.IsCertificate(der) {
		return nil, false, ErrMalformedResponse
	}
	return der, false, nil
}
