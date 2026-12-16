package cvc_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/cvc"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	der, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	return der
}

func TestParseRequest(t *testing.T) {
	for name, tc := range map[string]struct {
		file          string
		holder        string
		authenticated bool
	}{
		"plain":         {"request-00001.cvreq", "SEILMTERM00001", false},
		"authenticated": {"request-authenticated-00004.cvreq", "SEILMTERM00004", true},
		"p384":          {"request-p384-00005.cvreq", "SEILMTERM00005", false},
	} {
		t.Run(name, func(t *testing.T) {
			req, err := cvc.ParseRequest(fixture(t, tc.file))
			require.NoError(t, err)
			assert.Equal(t, tc.holder, req.HolderReference)
			assert.Equal(t, tc.authenticated, req.Authenticated)
		})
	}
}

func TestParseRequest_Refuses(t *testing.T) {
	plain := fixture(t, "request-00001.cvreq")
	for name, der := range map[string][]byte{
		"empty":                         {},
		"wrong tag":                     {0x30, 0x03, 0x02, 0x01, 0x01},
		"truncated":                     plain[:100],
		"trailing bytes":                append(append([]byte{}, plain...), 0x00),
		"no body":                       {0x7F, 0x21, 0x00},
		"no holder reference":           {0x7F, 0x21, 0x06, 0x7F, 0x4E, 0x03, 0x42, 0x01, 0x41},
		"truncated tag":                 {0x7F},
		"truncated length":              {0x7F, 0x21},
		"huge length":                   {0x7F, 0x21, 0x82, 0xFF, 0xFF, 0x00},
		"unsupported length":            {0x7F, 0x21, 0x83, 0x00, 0x00, 0x00},
		"authenticated without request": {0x67, 0x03, 0x42, 0x01, 0x41},
		"broken body":                   {0x7F, 0x21, 0x05, 0x7F, 0x4E, 0x02, 0x5F, 0x20},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := cvc.ParseRequest(der)
			require.Error(t, err)
		})
	}
}

func TestIsCVC(t *testing.T) {
	for _, name := range []string{"cvca.cvc-der", "dv.cvc-der", "terminal-00001.cvc-der", "request-00001.cvreq", "request-p384-00005.cvreq"} {
		assert.True(t, cvc.IsCVC(fixture(t, name)), name)
	}
	for name, der := range map[string][]byte{
		"empty":         nil,
		"garbage":       []byte("hello"),
		"authenticated": fixture(t, "request-authenticated-00004.cvreq"),
		"truncated":     fixture(t, "cvca.cvc-der")[:50],
		"x509":          []byte{0x30, 0x03, 0x02, 0x01, 0x01},
	} {
		assert.False(t, cvc.IsCVC(der), name)
	}
}

func TestIsCertificate(t *testing.T) {
	for _, name := range []string{"cvca.cvc-der", "dv.cvc-der", "terminal-00001.cvc-der"} {
		assert.True(t, cvc.IsCertificate(fixture(t, name)), name)
	}
	for name, der := range map[string][]byte{
		"request":       fixture(t, "request-00001.cvreq"),
		"p384 request":  fixture(t, "request-p384-00005.cvreq"),
		"authenticated": fixture(t, "request-authenticated-00004.cvreq"),
		"garbage":       []byte("hello"),
		"truncated":     fixture(t, "terminal-00001.cvc-der")[:50],
	} {
		assert.False(t, cvc.IsCertificate(der), name)
	}
}

func TestHolderReference(t *testing.T) {
	chr, err := cvc.HolderReference(fixture(t, "terminal-00001.cvc-der"))
	require.NoError(t, err)
	assert.Equal(t, "SEILMTERM00001", chr)

	for name, der := range map[string][]byte{
		"request":   fixture(t, "request-00001.cvreq"),
		"garbage":   []byte("hello"),
		"truncated": fixture(t, "terminal-00001.cvc-der")[:50],
	} {
		_, err := cvc.HolderReference(der)
		assert.Error(t, err, name)
	}
}

func TestSplitIssuedHolderReference(t *testing.T) {
	for chr, want := range map[string][3]string{
		"SEILMTERM00001":   {"SE", "ILMTERM", "00001"},
		"CZMÜLLER00007":    {"CZ", "MÜLLER", "00007"},
		"CZÆØÅÆØÅÆØÅ00001": {"CZ", "ÆØÅÆØÅÆØÅ", "00001"},
		"CZA00001":         {"CZ", "A", "00001"},
		`CZPA\+B 0000Ü`:    {"CZ", `PA\+B `, "0000Ü"},
	} {
		country, mnemonic, sequence, err := cvc.SplitIssuedHolderReference(chr)
		require.NoError(t, err, chr)
		assert.Equal(t, want, [3]string{country, mnemonic, sequence}, chr)
	}
	for name, chr := range map[string]string{
		"empty":                  "",
		"no mnemonic":            "CZ00001",
		"mnemonic over 9":        "CZÆØÅÆØÅÆØÅÆ00001",
		"lowercase country":      "czMÜLLER00001",
		"numeric country":        "12MÜLLER00001",
		"non-ASCII country":      "ÜZMÜLLER00001",
		"control character":      "CZMÜ\x01LER00001",
		"invalid UTF-8 country":  "C\xffMULLER00001",
		"invalid UTF-8 mnemonic": "CZM\xffLLER00001",
		"invalid UTF-8 sequence": "CZMULLER0000\xff",
	} {
		_, _, _, err := cvc.SplitIssuedHolderReference(chr)
		assert.Error(t, err, name)
	}
}

func TestSplitHolderReference(t *testing.T) {
	country, mnemonic, sequence, err := cvc.SplitHolderReference("SEILMTERM00001")
	require.NoError(t, err)
	assert.Equal(t, "SE", country)
	assert.Equal(t, "ILMTERM", mnemonic)
	assert.Equal(t, "00001", sequence)

	_, mnemonic, _, err = cvc.SplitHolderReference("SEA00001")
	require.NoError(t, err)
	assert.Equal(t, "A", mnemonic)
	_, mnemonic, _, err = cvc.SplitHolderReference("SEABCDEFGHI00001")
	require.NoError(t, err)
	assert.Equal(t, "ABCDEFGHI", mnemonic)

	for name, chr := range map[string]string{
		"empty":             "",
		"too short":         "SE00001",
		"too long":          "SEABCDEFGHIJ00001",
		"lowercase country": "seILMTERM00001",
		"digit country":     "S1ILMTERM00001",
		"control byte":      "SEILM\x01ERM00001",
		"non ASCII byte":    "SEILMTERM0000\xe9",
		"non ASCII country": "ÄÖILMTERM00001",
	} {
		t.Run(name, func(t *testing.T) {
			_, _, _, err := cvc.SplitHolderReference(chr)
			require.Error(t, err)
		})
	}
}
