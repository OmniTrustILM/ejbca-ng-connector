package soap

import "context"

// revokeCertRequest is the argument list of revokeCert.
type revokeCertRequest struct {
	IssuerDN  string `xml:"arg0"`
	SerialHex string `xml:"arg1"`
	Reason    int    `xml:"arg2"`
}

// Revoke revokes the certificate of issuerDN and serialHex with the RFC 5280
// reason code. A certificate EJBCA already revoked is ErrAlreadyRevoked.
func (c *Client) Revoke(ctx context.Context, issuerDN, serialHex string, reason int) error {
	return c.Call(ctx, "revokeCert", &revokeCertRequest{IssuerDN: issuerDN, SerialHex: serialHex, Reason: reason}, nil)
}
