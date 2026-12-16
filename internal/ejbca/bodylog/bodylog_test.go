package bodylog_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/bodylog"
)

func TestScrub(t *testing.T) {
	for name, tc := range map[string]struct {
		in, secret, gone string
	}{
		"xml password element":      {in: `<user><password>hunter2</password></user>`, gone: "hunter2"},
		"xml prefixed element":      {in: `<ns:keystorePwd a="b">hunter2</ns:keystorePwd>`, gone: "hunter2"},
		"xml keystore data":         {in: `<keystoreData>TUlJS2V5c3RvcmU=</keystoreData>`, gone: "TUlJS2V5c3RvcmU="},
		"xml cdata":                 {in: `<password><![CDATA[a<b]]></password>`, gone: "a<b"},
		"json password":             {in: `{"password":"hunter2","x":1}`, gone: "hunter2"},
		"json escaped quote":        {in: `{"keystore_password": "hun\"ter2"}`, gone: `ter2`},
		"bearer token":              {in: `Authorization: Bearer abc.def.ghi`, gone: "abc.def.ghi"},
		"private key pem":           {in: "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----", gone: "MIIB"},
		"exact secret value":        {in: `<arg1>s3cr&amp;t</arg1>`, secret: "s3cr&t", gone: "s3cr"},
		"exact secret JSON escaped": {in: `{"arg":"s3\u003ccr\"et"}`, secret: `s3<cr"et`, gone: "cr"},
		"exact secret raw value":    {in: `{"arg":"p4ss"}`, secret: "p4ss", gone: "p4ss"},
	} {
		t.Run(name, func(t *testing.T) {
			var secrets []string
			if tc.secret != "" {
				secrets = append(secrets, tc.secret)
			}
			out := bodylog.Scrub([]byte(tc.in), secrets...)
			assert.NotContains(t, out, tc.gone)
			assert.Contains(t, out, bodylog.Redacted)
		})
	}
}

func TestScrub_KeepsOrdinaryText(t *testing.T) {
	in := `<return>EJBCA 9.1.1 Community</return>`
	assert.Equal(t, in, bodylog.Scrub([]byte(in), ""))
}

func TestLog_OnlyAtDebug(t *testing.T) {
	var buf bytes.Buffer
	info := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	bodylog.Log(context.Background(), info, "EJBCA SOAP request", []byte("<a/>"), nil)
	assert.Empty(t, buf.String())

	debug := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	bodylog.Log(context.Background(), debug, "EJBCA SOAP request", []byte("<a/>"), nil, "op", "x")
	assert.Contains(t, buf.String(), "EJBCA SOAP request")
	assert.Contains(t, buf.String(), "op=x")
}

func TestLog_CapsAndRejectsBinary(t *testing.T) {
	var buf bytes.Buffer
	debug := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	bodylog.Log(context.Background(), debug, "big", []byte(strings.Repeat("a", 64<<10)), nil)
	assert.Contains(t, buf.String(), `"bodyTruncated":true`)
	assert.Less(t, buf.Len(), 16<<10)

	buf.Reset()
	bodylog.Log(context.Background(), debug, "bin", []byte{0xff, 0xfe, 0x00}, nil)
	assert.Contains(t, buf.String(), "non-text body")
}

type carrier struct{ pw string }

func (c carrier) Secrets() []string { return []string{c.pw} }

func TestSecretsOf(t *testing.T) {
	assert.Equal(t, []string{"pw"}, bodylog.SecretsOf(carrier{pw: "pw"}))
	assert.Nil(t, bodylog.SecretsOf(struct{}{}))
	assert.Nil(t, bodylog.SecretsOf(nil))
}
