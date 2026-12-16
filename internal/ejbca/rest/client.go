// Package rest is the client for the EJBCA REST API.
package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/bodylog"
)

// MaxResponseBytes bounds one response body.
const MaxResponseBytes = 16 << 20

// ErrResponseTooLarge reports a response body longer than MaxResponseBytes.
var ErrResponseTooLarge = errors.New("EJBCA REST response is larger than the connector accepts")

// serviceDisabled is the text of EJBCA's 403 answer for a protocol disabled in
// its System Configuration.
var serviceDisabled = []byte("This service has been disabled")

// Refusal is why EJBCA refused to enroll an end entity.
type Refusal int

// The refusals told apart. RefusalOther is every other answer, such as a
// missing access rule or an answer that is not EJBCA's.
const (
	RefusalOther Refusal = iota
	// RefusalPassword is a wrong end entity password.
	RefusalPassword
	// RefusalStatus is an end entity status that allows no enrollment.
	RefusalStatus
	// RefusalFinalized is an end entity that a certificate was already issued for.
	RefusalFinalized
)

// refusals are the starts of EJBCA's error messages for each refusal; EJBCA
// answers no error code that tells them apart. The text for a wrong password
// depends on the EJBCA version.
var refusals = []struct {
	status  int
	prefix  string
	refusal Refusal
}{
	{http.StatusForbidden, "Got request for user with invalid password", RefusalPassword},
	{http.StatusForbidden, "Wrong username or password", RefusalPassword},
	{http.StatusForbidden, "Got request with status ", RefusalStatus},
	{http.StatusBadRequest, "Enrollment with Id ", RefusalFinalized},
}

// refusalOf reads the refusal from the error message of an EJBCA error answer.
func refusalOf(status int, raw []byte) Refusal {
	var body struct {
		Message string `json:"error_message"`
	}
	if json.Unmarshal(raw, &body) != nil {
		return RefusalOther
	}
	for _, r := range refusals {
		if r.status == status && strings.HasPrefix(body.Message, r.prefix) {
			return r.refusal
		}
	}
	return RefusalOther
}

// ErrMalformedResponse reports a success response whose body cannot be decoded.
var ErrMalformedResponse = errors.New("EJBCA REST response cannot be read")

// StatusError reports a non-success HTTP status. EJBCA's error message stays
// in a DEBUG log: it can name end entities and CAs.
type StatusError struct {
	Status int
	// ServiceDisabled reports EJBCA's answer for a protocol that is disabled
	// in its System Configuration.
	ServiceDisabled bool
	// Refusal tells why EJBCA refused to enroll the end entity.
	Refusal Refusal
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("EJBCA REST API answered HTTP %d", e.Status)
}

// Client calls the EJBCA REST API under one base path.
type Client struct {
	http *http.Client
	base string
}

// New returns a Client sending requests to base + path with hc.
func New(hc *http.Client, base string) *Client {
	return &Client{http: hc, base: base}
}

// Do sends in as JSON (nil for no body) to the base path plus path and decodes
// a success response into out (nil to discard it).
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	_, raw, err := c.send(ctx, method, path, in)
	if err != nil || out == nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return ErrMalformedResponse
	}
	return nil
}

// send performs the request and returns the status and body of a 2xx answer.
func (c *Client) send(ctx context.Context, method, path string, in any) (int, []byte, error) {
	log := shared.LoggerFromContext(ctx)
	var payload []byte
	var secrets []string
	if in != nil {
		var err error
		if payload, err = json.Marshal(in); err != nil {
			return 0, nil, fmt.Errorf("encode %s %s request: %w", method, path, err)
		}
		secrets = bodylog.SecretsOf(in)
		bodylog.Log(ctx, log, "EJBCA REST request", payload, secrets, "method", method, "path", path)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, fmt.Errorf("build %s %s request: %w", method, path, err)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")

	res, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, MaxResponseBytes+1))
	if err != nil {
		return 0, nil, err
	}
	if len(raw) > MaxResponseBytes {
		return 0, nil, ErrResponseTooLarge
	}
	bodylog.Log(ctx, log, "EJBCA REST response", raw, secrets, "method", method, "path", path, "status", res.StatusCode)

	if res.StatusCode < 200 || res.StatusCode > 299 {
		return 0, nil, &StatusError{Status: res.StatusCode,
			ServiceDisabled: res.StatusCode == http.StatusForbidden && bytes.Contains(raw, serviceDisabled),
			Refusal:         refusalOf(res.StatusCode, raw)}
	}
	return res.StatusCode, raw, nil
}
