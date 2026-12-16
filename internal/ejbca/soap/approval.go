package soap

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// NotRevoked is the reason of a certificate EJBCA has not revoked.
const NotRevoked = -1

type remainingApprovalsRequest struct {
	RequestID int `xml:"arg0"`
}

type remainingApprovalsResponse struct {
	Remaining string `xml:"return"`
}

// RemainingApprovals returns the number of approvals the request still
// needs: 0 once it is fully approved, -1 or -2 when it was rejected.
func (c *Client) RemainingApprovals(ctx context.Context, requestID int) (int, error) {
	var resp remainingApprovalsResponse
	if err := c.Call(ctx, "getRemainingNumberOfApprovals", &remainingApprovalsRequest{RequestID: requestID}, &resp); err != nil {
		return 0, err
	}
	return number("getRemainingNumberOfApprovals", resp.Remaining)
}

type revocationStatusRequest struct {
	IssuerDN  string `xml:"arg0"`
	SerialHex string `xml:"arg1"`
}

// RevokeStatus is the revocation state of a certificate.
type RevokeStatus struct {
	Reason int
}

type revocationStatusResponse struct {
	Status *struct {
		Reason string `xml:"reason"`
	} `xml:"return"`
}

// RevocationStatus returns the revocation state of the certificate of
// issuerDN and serialHex, or nil when EJBCA does not know the certificate.
func (c *Client) RevocationStatus(ctx context.Context, issuerDN, serialHex string) (*RevokeStatus, error) {
	var resp revocationStatusResponse
	if err := c.Call(ctx, "checkRevokationStatus", &revocationStatusRequest{IssuerDN: issuerDN, SerialHex: serialHex}, &resp); err != nil {
		return nil, err
	}
	if resp.Status == nil {
		return nil, nil
	}
	reason, err := number("checkRevokationStatus", resp.Status.Reason)
	if err != nil {
		return nil, err
	}
	return &RevokeStatus{Reason: reason}, nil
}

// number parses the number op answered. It is decoded as text because
// encoding/xml reads a missing or empty number as 0, a valid answer here.
func number(op, text string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(text))
	if err != nil {
		return 0, fmt.Errorf("%w: %s answer holds no number", ErrUnknown, op)
	}
	return n, nil
}
