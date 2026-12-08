package redact

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestIsSensitiveHeader covers every credential header, and headers that are not credentials
func TestIsSensitiveHeader(t *testing.T) {

	// check asks about one header name
	check := func(name string, expected bool) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			require.Equal(t, expected, IsSensitiveHeader(name), "header %q", name)
		})
	}

	// Credentials
	check("Api-Key", true)
	check("Apikey", true)
	check("Authorization", true)
	check("Cookie", true)
	check("Proxy-Authorization", true)
	check("Set-Cookie", true)
	check("Signature", true)
	check("X-Api-Key", true)
	check("X-Auth-Token", true)
	check("X-Csrf-Token", true)

	// Any letter case
	check("authorization", true)
	check("AUTHORIZATION", true)
	check("set-cookie", true)
	check("x-csrf-token", true)

	// Not credentials
	check("Accept", false)
	check("Content-Type", false)
	check("User-Agent", false)
	check("Signature-Input", false)
	check("Digest", false)
	check("WWW-Authenticate", false)
	check("", false)
}

// TestIsSensitiveHeader_MatchesTheList confirms every entry is stored in canonical form
func TestIsSensitiveHeader_MatchesTheList(t *testing.T) {

	// A key that is not canonical can never match, because every lookup canonicalizes first
	for name := range sensitiveHeaders {
		require.True(t, IsSensitiveHeader(name), "header %q is not stored in canonical form", name)
	}
}

// TestHeader confirms credentials are replaced, and every other header is kept
func TestHeader(t *testing.T) {

	header := http.Header{}
	header.Set("Authorization", "Bearer SECRET")
	header.Add("Cookie", "session=SECRET")
	header.Add("Cookie", "theme=SECRET")
	header.Set("X-Csrf-Token", "SECRET")
	header.Set("Accept", "application/json")
	header.Add("Via", "1.1 first")
	header.Add("Via", "1.1 second")

	result := Header(header)

	require.Equal(t, http.Header{
		"Authorization": {Placeholder},
		"Cookie":        {Placeholder},
		"X-Csrf-Token":  {Placeholder},
		"Accept":        {"application/json"},
		"Via":           {"1.1 first", "1.1 second"},
	}, result)
}

// TestHeader_HandBuiltKey confirms a key that is not in canonical form is still redacted
func TestHeader_HandBuiltKey(t *testing.T) {

	header := http.Header{"authorization": {"Bearer SECRET"}}

	require.Equal(t, http.Header{"authorization": {Placeholder}}, Header(header))
}

// TestHeader_DoesNotChangeItsArgument confirms the caller's headers are unchanged
func TestHeader_DoesNotChangeItsArgument(t *testing.T) {

	request := httptest.NewRequest(http.MethodGet, "https://example.com/api", nil)
	request.Header.Set("Authorization", "Bearer still-needed")

	_ = Header(request.Header)

	require.Equal(t, "Bearer still-needed", request.Header.Get("Authorization"))
}

// TestHeader_AbsentHeadersAreNotInvented confirms redaction adds no header that was not sent
func TestHeader_AbsentHeadersAreNotInvented(t *testing.T) {

	header := http.Header{"Accept": {"text/html"}}

	require.Equal(t, http.Header{"Accept": {"text/html"}}, Header(header))
}

// TestHeader_NilAndEmpty confirms a nil header stays nil, and an empty one stays empty
func TestHeader_NilAndEmpty(t *testing.T) {

	require.NotPanics(t, func() {
		require.Nil(t, Header(nil))
	})

	result := Header(http.Header{})
	require.NotNil(t, result)
	require.Empty(t, result)
}

// FuzzHeader confirms a credential's value never survives, and any other value is kept
func FuzzHeader(f *testing.F) {

	f.Add("Authorization", "Bearer SECRET")
	f.Add("authorization", "Bearer SECRET")
	f.Add("Accept", "application/json")
	f.Add("", "")
	f.Add("X-Csrf-Token\x00", "SECRET")

	f.Fuzz(func(t *testing.T, name string, value string) {

		header := http.Header{name: {value}}
		result := Header(header)

		// The caller's header is unchanged
		require.Equal(t, http.Header{name: {value}}, header)

		if IsSensitiveHeader(name) {
			require.Equal(t, []string{Placeholder}, result[name])
			return
		}

		require.Equal(t, []string{value}, result[name])
	})
}
