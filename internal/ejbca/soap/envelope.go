// Package soap is a hand-written client for the EJBCA web service (ejbcaws):
// SOAP 1.1 envelopes over encoding/xml, with EJBCA faults mapped to typed
// errors.
package soap

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/bodylog"
)

// Namespace is the EJBCA web service namespace of every operation element.
const Namespace = "http://ws.protocol.core.ejbca.org/"

const (
	envelopeNamespace = "http://schemas.xmlsoap.org/soap/envelope/"
	envelopeOpen      = `<?xml version="1.0" encoding="UTF-8"?>` +
		`<soapenv:Envelope xmlns:soapenv="` + envelopeNamespace + `" xmlns:ws="` + Namespace + `"><soapenv:Body>`
	envelopeClose = `</soapenv:Body></soapenv:Envelope>`

	// maxResponseBytes bounds one response; a CRL is the largest EJBCA answer.
	maxResponseBytes = 64 << 20

	// opaqueAnswerOp answers a base64 profile export, which can hold a preset
	// enrollment password the scrubber cannot see: its body is never logged.
	opaqueAnswerOp = "getProfile"
)

// Client calls one EJBCA web service endpoint.
type Client struct {
	http     *http.Client
	endpoint string
}

// New returns a Client posting to endpoint with hc.
func New(hc *http.Client, endpoint string) *Client {
	return &Client{http: hc, endpoint: endpoint}
}

// Call invokes op with req as its argument element content (nil for none) and
// decodes the response element into resp (nil for an operation that returns
// nothing). An answer without that element is ErrUnknown. A SOAP fault is returned as one of
// the package's typed errors; a transport failure is returned as the HTTP
// client reported it.
func (c *Client) Call(ctx context.Context, op string, req, resp any) error {
	log := shared.LoggerFromContext(ctx)
	payload, err := encodeEnvelope(op, req)
	if err != nil {
		return fmt.Errorf("encode %s request: %w", op, err)
	}
	secrets := bodylog.SecretsOf(req)
	bodylog.Log(ctx, log, "EJBCA SOAP request", payload, secrets, "op", op)

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build %s request: %w", op, err)
	}
	httpReq.Header.Set("Content-Type", "text/xml; charset=utf-8")
	httpReq.Header.Set("SOAPAction", `""`)

	res, err := c.http.Do(httpReq)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes))
	if err != nil {
		return err
	}
	if op == opaqueAnswerOp {
		log.DebugContext(ctx, "EJBCA SOAP response", "op", op, "status", res.StatusCode)
	} else {
		bodylog.Log(ctx, log, "EJBCA SOAP response", raw, secrets, "op", op, "status", res.StatusCode)
	}

	return decodeEnvelope(ctx, op, res.StatusCode, raw, resp, secrets)
}

func encodeEnvelope(op string, req any) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(envelopeOpen)
	enc := xml.NewEncoder(&buf)
	// The ws prefix is declared on the envelope; arguments stay unqualified,
	// as the EJBCA WSDL requires.
	start := xml.StartElement{Name: xml.Name{Local: "ws:" + op}}
	var err error
	if req == nil {
		if err = enc.EncodeToken(start); err == nil {
			err = enc.EncodeToken(start.End())
		}
	} else {
		err = enc.EncodeElement(req, start)
	}
	if err == nil {
		err = enc.Flush()
	}
	if err != nil {
		return nil, err
	}
	buf.WriteString(envelopeClose)
	return buf.Bytes(), nil
}

type responseEnvelope struct {
	XMLName xml.Name `xml:"http://schemas.xmlsoap.org/soap/envelope/ Envelope"`
	Body    struct {
		Fault    *fault `xml:"http://schemas.xmlsoap.org/soap/envelope/ Fault"`
		Elements []struct {
			XMLName xml.Name
		} `xml:",any"`
		Content []byte `xml:",innerxml"`
	} `xml:"http://schemas.xmlsoap.org/soap/envelope/ Body"`
}

type fault struct {
	Code   string `xml:"faultcode"`
	String string `xml:"faultstring"`
	Detail struct {
		Content []byte `xml:",innerxml"`
	} `xml:"detail"`
}

func decodeEnvelope(ctx context.Context, op string, status int, raw []byte, resp any, secrets []string) error {
	var env responseEnvelope
	if err := xml.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("%w: %s answered HTTP %d without a SOAP envelope", ErrUnknown, op, status)
	}
	if env.Body.Fault != nil {
		return faultError(ctx, op, env.Body.Fault, secrets)
	}
	if status != http.StatusOK {
		return fmt.Errorf("%w: %s answered HTTP %d without a SOAP fault", ErrUnknown, op, status)
	}
	want := xml.Name{Space: Namespace, Local: op + "Response"}
	if len(env.Body.Elements) != 1 || env.Body.Elements[0].XMLName != want {
		return fmt.Errorf("%w: %s answered without its response element", ErrUnknown, op)
	}
	if resp == nil {
		return nil
	}
	if err := xml.Unmarshal(env.Body.Content, resp); err != nil {
		return fmt.Errorf("%w: %s response cannot be read", ErrUnknown, op)
	}
	return nil
}

// faultError maps a SOAP fault to a typed error. EJBCA's own text stays in a
// DEBUG log: it can name end entities, CAs and administrators.
func faultError(ctx context.Context, op string, f *fault, secrets []string) error {
	name, d := faultDetail(f.Detail.Content)
	shared.LoggerFromContext(ctx).DebugContext(ctx, "EJBCA SOAP fault",
		"op", op, "faultcode", f.Code, "fault", name, "errorCode", d.ErrorCode.Internal,
		"faultstring", bodylog.Scrub([]byte(f.String), secrets...))
	if name == "WaitingForApprovalException" {
		id, err := number(op, d.RequestID)
		if err != nil {
			return err
		}
		return &ErrWaitingForApproval{RequestID: id}
	}
	kind := faultKind(name, d.ErrorCode.Internal)
	if name == "" {
		return fmt.Errorf("%s: %w", op, kind)
	}
	return fmt.Errorf("%s: %s: %w", op, name, kind)
}

type detail struct {
	RequestID string `xml:"requestId"`
	ErrorCode struct {
		Internal string `xml:"internalErrorCode"`
	} `xml:"errorCode"`
}

// faultDetail returns the local name of the first element in a fault detail
// and its decoded fields; an unreadable detail yields an empty name.
func faultDetail(content []byte) (string, detail) {
	dec := xml.NewDecoder(bytes.NewReader(content))
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", detail{}
		}
		if start, ok := tok.(xml.StartElement); ok {
			var d detail
			if err := dec.DecodeElement(&d, &start); err != nil {
				return "", detail{}
			}
			return start.Name.Local, d
		}
	}
}

// Fault errors. Each wraps no EJBCA text; callers map them with errors.Is.
// ErrApprovalExists is EJBCA's ApprovalException, which means two things: on a
// write, an approval request for the same change already waits for a
// decision; on getRemainingNumberOfApprovals, no approval request has that id.
var (
	ErrNotFound            = errors.New("EJBCA reported that the object does not exist")
	ErrAlreadyExists       = errors.New("EJBCA reported that the object already exists")
	ErrAlreadyRevoked      = errors.New("EJBCA reported that the certificate is already revoked")
	ErrApprovalDenied      = errors.New("EJBCA reported that the approval was denied or has expired")
	ErrApprovalExists      = errors.New("EJBCA reported that an approval request for this change already exists")
	ErrApprovalExpired     = errors.New("EJBCA reported that the approval request has expired")
	ErrAuthorizationDenied = errors.New("EJBCA denied the request to the client certificate")
	ErrProfileViolation    = errors.New("EJBCA reported that the request does not satisfy the end entity profile")
	ErrCAOffline           = errors.New("EJBCA reported that the CA is offline")
	ErrExtensionRefused    = errors.New("EJBCA reported that the certificate profile does not allow a requested extension")
	ErrBadRequestSignature = errors.New("EJBCA reported that the signature of the certificate request is invalid")
	ErrSubjectDNNotUnique  = errors.New("EJBCA reported that another end entity already holds a certificate with this subject DN")
	ErrPublicKeyNotUnique  = errors.New("EJBCA reported that another end entity already holds a certificate for this public key")
	ErrLoginRefused        = errors.New("EJBCA refused the password or the status of the end entity")
	ErrUnknown             = errors.New("EJBCA returned an unexpected answer")
)

// ErrWaitingForApproval reports that EJBCA queued the request for approval.
type ErrWaitingForApproval struct {
	RequestID int
}

func (e *ErrWaitingForApproval) Error() string {
	return fmt.Sprintf("EJBCA is waiting for approval of request %d", e.RequestID)
}

var faultsByName = map[string]error{
	"NotFoundException":                  ErrNotFound,
	"CADoesntExistsException":            ErrNotFound,
	"EndEntityProfileNotFoundException":  ErrNotFound,
	"AlreadyRevokedException":            ErrAlreadyRevoked,
	"ApprovalException":                  ErrApprovalExists,
	"ApprovalRequestExpiredException":    ErrApprovalExpired,
	"ApprovalRequestExecutionException":  ErrApprovalDenied,
	"AuthorizationDeniedException":       ErrAuthorizationDenied,
	"UserDoesntFullfillEndEntityProfile": ErrProfileViolation,
	"CAOfflineException":                 ErrCAOffline,
}

// faultsByErrorCode maps the internalErrorCode of an EjbcaException.
var faultsByErrorCode = map[string]error{
	"USER_NOT_FOUND":          ErrNotFound,
	"CA_NOT_EXISTS":           ErrNotFound,
	"EE_PROFILE_NOT_EXISTS":   ErrNotFound,
	"CERT_PROFILE_NOT_EXISTS": ErrNotFound,
	"USER_ALREADY_EXISTS":     ErrAlreadyExists,
	"NOT_AUTHORIZED":          ErrAuthorizationDenied,
	"FIELD_VALUE_NOT_VALID":   ErrProfileViolation,
	"CA_OFFLINE":              ErrCAOffline,
	"LOGIN_ERROR":             ErrLoginRefused,
	"USER_WRONG_STATUS":       ErrLoginRefused,

	"CUSTOM_CERTIFICATE_EXTENSION_ERROR": ErrExtensionRefused,
	"BAD_REQUEST_SIGNATURE":              ErrBadRequestSignature,

	"CERTIFICATE_WITH_THIS_SUBJECTDN_ALREADY_EXISTS_FOR_ANOTHER_USER": ErrSubjectDNNotUnique,
	"CERTIFICATE_FOR_THIS_KEY_ALREADY_EXISTS_FOR_ANOTHER_USER":        ErrPublicKeyNotUnique,
}

func faultKind(name, errorCode string) error {
	if err, ok := faultsByName[name]; ok {
		return err
	}
	if err, ok := faultsByErrorCode[errorCode]; ok && name == "EjbcaException" {
		return err
	}
	return ErrUnknown
}
