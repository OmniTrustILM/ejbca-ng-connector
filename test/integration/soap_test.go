//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"regexp"
	"strconv"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

const (
	soapPath = "/ejbca/ejbcaws/ejbcaws"
	restPath = "/ejbca/ejbca-rest-api"

	soapOpen = `<?xml version="1.0" encoding="UTF-8"?>` +
		`<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" ` +
		`xmlns:ws="http://ws.protocol.core.ejbca.org/"><soapenv:Body>`
	soapClose = `</soapenv:Body></soapenv:Envelope>`

	maxBody = 16 << 20
)

// nameID is an EJBCA object as the web service lists it.
type nameID struct {
	ID   int    `xml:"id"`
	Name string `xml:"name"`
}

// rawClient talks to EJBCA directly with an admin keystore, independent of
// the connector's own clients.
type rawClient struct {
	hc   *http.Client
	base string
}

// newRawClient returns a client authenticating with the PKCS12 keystore p12
// and trusting only the CA certificate trustDER. It keeps cookies, which the
// admin web needs.
func newRawClient(base string, p12 []byte, password string, trustDER []byte) (*rawClient, error) {
	key, leaf, chain, err := pkcs12.DecodeChain(p12, password)
	if err != nil {
		return nil, fmt.Errorf("decode admin keystore: %w", err)
	}
	ca, err := x509.ParseCertificate(trustDER)
	if err != nil {
		return nil, fmt.Errorf("parse trusted certificate: %w", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	cert := tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
	for _, c := range chain {
		cert.Certificate = append(cert.Certificate, c.Raw)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &rawClient{
		hc: &http.Client{
			Timeout: 2 * time.Minute,
			Jar:     jar,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				RootCAs:      roots,
				Certificates: []tls.Certificate{cert},
			}},
		},
		base: base,
	}, nil
}

func (c *rawClient) do(req *http.Request) (int, []byte, error) {
	res, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	return res.StatusCode, body, err
}

// get fetches path below the EJBCA base URL.
func (c *rawClient) get(ctx context.Context, path string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return 0, nil, err
	}
	return c.do(req)
}

// postForm posts an url-encoded form to path below the EJBCA base URL.
func (c *rawClient) postForm(ctx context.Context, path, form string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, strings.NewReader(form))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return c.do(req)
}

// rest calls the EJBCA REST API at path (below /ejbca/ejbca-rest-api) with
// body as JSON, or no body when nil.
func (c *rawClient) rest(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+restPath+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.do(req)
}

// soapFault is an EJBCA web service fault; Detail is the raw detail element
// content.
type soapFault struct {
	Code   string `xml:"faultcode"`
	String string `xml:"faultstring"`
	Detail struct {
		Inner string `xml:",innerxml"`
	} `xml:"detail"`
}

func (f *soapFault) Error() string { return "SOAP fault " + f.Code + ": " + f.String }

var requestIDPattern = regexp.MustCompile(`<requestId[^>]*>(-?\d+)</requestId>`)

// approvalRequestID returns the requestId of a WaitingForApprovalException
// fault.
func (f *soapFault) approvalRequestID() (int, bool) {
	if !strings.Contains(f.Detail.Inner, "WaitingForApprovalException") {
		return 0, false
	}
	m := requestIDPattern.FindStringSubmatch(f.Detail.Inner)
	if m == nil {
		return 0, false
	}
	id, err := strconv.Atoi(m[1])
	return id, err == nil
}

// soapRaw posts op with args (the operation element's content, ws: prefix
// in scope) and returns EJBCA's answer as it came.
func soapRaw(ctx context.Context, c *rawClient, op, args string) (int, []byte, error) {
	payload := soapOpen + "<ws:" + op + ">" + args + "</ws:" + op + ">" + soapClose
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+soapPath, strings.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", `""`)
	return c.do(req)
}

// soapCall posts op with args and decodes the response element into out. A
// fault is returned as *soapFault.
func soapCall(ctx context.Context, c *rawClient, op, args string, out any) error {
	status, body, err := soapRaw(ctx, c, op, args)
	if err != nil {
		return err
	}
	return decodeSOAP(op, status, body, out)
}

// decodeSOAP decodes the answer body of op into out; a fault is returned as
// *soapFault.
func decodeSOAP(op string, status int, body []byte, out any) error {
	var env struct {
		Body struct {
			Fault *soapFault `xml:"Fault"`
			Inner []byte     `xml:",innerxml"`
		} `xml:"Body"`
	}
	if err := xml.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("%s: HTTP %d, not a SOAP envelope", op, status)
	}
	if env.Body.Fault != nil {
		return env.Body.Fault
	}
	if status != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", op, status)
	}
	if out == nil {
		return nil
	}
	return xml.Unmarshal(env.Body.Inner, out)
}

func (c *rawClient) ejbcaVersion(ctx context.Context) (string, error) {
	var out struct {
		Return string `xml:"return"`
	}
	err := soapCall(ctx, c, "getEjbcaVersion", "", &out)
	return out.Return, err
}

// profile returns the XML export of the profile id of kind "cp" or "eep".
func (c *rawClient) profile(ctx context.Context, id int, kind string) ([]byte, error) {
	var out struct {
		Return string `xml:"return"`
	}
	args := fmt.Sprintf("<arg0>%d</arg0><arg1>%s</arg1>", id, kind)
	if err := soapCall(ctx, c, "getProfile", args, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(strings.TrimSpace(out.Return))
}

func (c *rawClient) authorizedEEPs(ctx context.Context) ([]nameID, error) {
	var out struct {
		Return []nameID `xml:"return"`
	}
	err := soapCall(ctx, c, "getAuthorizedEndEntityProfiles", "", &out)
	return out.Return, err
}

func (c *rawClient) availableCPs(ctx context.Context, eepID int) ([]nameID, error) {
	var out struct {
		Return []nameID `xml:"return"`
	}
	err := soapCall(ctx, c, "getAvailableCertificateProfiles", fmt.Sprintf("<arg0>%d</arg0>", eepID), &out)
	return out.Return, err
}

// extInfo is one ExtendedInformationWS entry.
type extInfo struct {
	Name  string `xml:"name"`
	Value string `xml:"value"`
}

// userData is the part of UserDataVOWS the suite reads and sets, in WSDL
// order.
type userData struct {
	CAName           string    `xml:"caName"`
	CardNumber       string    `xml:"cardNumber,omitempty"`
	CPName           string    `xml:"certificateProfileName"`
	ClearPwd         bool      `xml:"clearPwd"`
	Email            string    `xml:"email,omitempty"`
	EEPName          string    `xml:"endEntityProfileName"`
	EndTime          string    `xml:"endTime,omitempty"`
	ExtendedInfo     []extInfo `xml:"extendedInformation,omitempty"`
	KeyRecoverable   bool      `xml:"keyRecoverable"`
	Password         string    `xml:"password,omitempty"`
	SendNotification bool      `xml:"sendNotification"`
	StartTime        string    `xml:"startTime,omitempty"`
	Status           int       `xml:"status"`
	SubjectAltName   string    `xml:"subjectAltName,omitempty"`
	SubjectDN        string    `xml:"subjectDN"`
	TokenType        string    `xml:"tokenType"`
	Username         string    `xml:"username"`
}

// endEntityStatusNew is EJBCA's EndEntityConstants.STATUS_NEW.
const endEntityStatusNew = 10

func editUserArgs(u userData) (string, error) {
	args, err := xml.Marshal(struct {
		XMLName xml.Name `xml:"arg0"`
		userData
	}{userData: u})
	return string(args), err
}

func (c *rawClient) editUser(ctx context.Context, u userData) error {
	args, err := editUserArgs(u)
	if err != nil {
		return err
	}
	return soapCall(ctx, c, "editUser", args, nil)
}

func findUserArgs(username string) string {
	return "<arg0><matchwith>0</matchwith><matchtype>0</matchtype><matchvalue>" + xmlEscape(username) +
		"</matchvalue></arg0>"
}

// findUser returns the end entity username, or nil when the admin sees none.
func (c *rawClient) findUser(ctx context.Context, username string) (*userData, error) {
	var out struct {
		Return []userData `xml:"return"`
	}
	if err := soapCall(ctx, c, "findUser", findUserArgs(username), &out); err != nil {
		return nil, err
	}
	if len(out.Return) == 0 {
		return nil, nil
	}
	return &out.Return[0], nil
}

func pkcs10Args(username, password, csrB64 string) string {
	return "<arg0>" + xmlEscape(username) + "</arg0><arg1>" + xmlEscape(password) + "</arg1><arg2>" + csrB64 +
		"</arg2><arg4>CERTIFICATE</arg4>"
}

func revokeArgs(issuerDN, serialHex string, reason int) string {
	return fmt.Sprintf("<arg0>%s</arg0><arg1>%s</arg1><arg2>%d</arg2>", xmlEscape(issuerDN), serialHex, reason)
}

func revocationStatusArgs(issuerDN, serialHex string) string {
	return fmt.Sprintf("<arg0>%s</arg0><arg1>%s</arg1>", xmlEscape(issuerDN), serialHex)
}

// revocationStatus returns the revocation reason of the certificate, -1 when
// it is not revoked; found is false when EJBCA does not know it.
func (c *rawClient) revocationStatus(ctx context.Context, issuerDN, serialHex string) (reason int, found bool, err error) {
	var out struct {
		Return *struct {
			Reason int `xml:"reason"`
		} `xml:"return"`
	}
	if err := soapCall(ctx, c, "checkRevokationStatus", revocationStatusArgs(issuerDN, serialHex), &out); err != nil {
		return 0, false, err
	}
	if out.Return == nil {
		return 0, false, nil
	}
	return out.Return.Reason, true, nil
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
