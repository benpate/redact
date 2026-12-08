package redact

import (
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestURL covers each part of a URL that can contain a credential, and each part that is kept
func TestURL(t *testing.T) {

	// check parses one URL, redacts it, and compares the text that comes back
	check := func(name string, value string, expected string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			parsed, err := url.Parse(value)
			require.NoError(t, err)
			require.Equal(t, expected, URL(parsed), "redacting %q", value)
		})
	}

	// Query values
	check("no query", "https://example.com/path", "https://example.com/path")
	check("query values", "https://example.com/v1/geocode/search?apiKey=SECRET&text=123+Main+St", "https://example.com/v1/geocode/search?apiKey=REDACTED&text=REDACTED")
	check("sorted names", "https://example.com/?z=SECRET&a=SECRET", "https://example.com/?a=REDACTED&z=REDACTED")
	check("repeated name", "https://example.com/?key=SECRET&key=SECRET", "https://example.com/?key=REDACTED")
	check("empty value", "https://example.com/?debug=", "https://example.com/?debug=REDACTED")
	check("empty query", "https://example.com/x?", "https://example.com/x")

	// Query names
	check("escaped name", "https://example.com/?a%20b=SECRET", "https://example.com/?a+b=REDACTED")
	check("name with a delimiter", "https://example.com/?a%26b%3Dc=SECRET", "https://example.com/?a%26b%3Dc=REDACTED")
	check("name with invalid UTF-8", "https://example.com/?%ff=SECRET", "https://example.com/?%FF=REDACTED")
	check("valueless name is kept", "https://example.com/hook?SECRET", "https://example.com/hook?SECRET=REDACTED")
	check("empty name", "https://example.com/?=SECRET", "https://example.com/?=REDACTED")

	// Pairs that do not parse are dropped, not reported
	check("malformed pair", "https://example.com/?good=SECRET&bad=%zzSECRET", "https://example.com/?good=REDACTED")
	check("semicolon", "https://example.com/?a=SECRET;b=SECRET", "https://example.com/")

	// Userinfo
	check("password", "https://user:SECRET@example.com/x", "https://user:REDACTED@example.com/x")
	check("empty password", "https://user:@example.com/x", "https://user:REDACTED@example.com/x")
	check("user without password", "https://user@example.com/x", "https://user@example.com/x")

	// Fragments
	check("fragment", "https://example.com/callback#access_token=SECRET", "https://example.com/callback")
	check("escaped fragment", "https://example.com/callback#a%2Fb", "https://example.com/callback")

	// Parts that are kept as they are
	check("server request", "/search?q=SECRET", "/search?q=REDACTED")
	check("escaped path", "https://example.com/a%2Fb?k=SECRET", "https://example.com/a%2Fb?k=REDACTED")
	check("path is kept", "https://example.com/signin/TOKEN", "https://example.com/signin/TOKEN")
	check("opaque", "mailto:someone@example.com?subject=SECRET", "mailto:someone@example.com?subject=REDACTED")
	check("IPv6 host and port", "https://[::1]:8080/x?k=SECRET", "https://[::1]:8080/x?k=REDACTED")
}

// TestURL_Nil confirms a nil URL is reported as empty text
func TestURL_Nil(t *testing.T) {
	require.NotPanics(t, func() {
		require.Empty(t, URL(nil))
	})
}

// TestURL_ZeroValue confirms an empty URL is reported as empty text
func TestURL_ZeroValue(t *testing.T) {
	require.Empty(t, URL(&url.URL{}))
}

// TestURL_BuiltByHand confirms a URL that was never parsed is redacted the same way
func TestURL_BuiltByHand(t *testing.T) {

	// A hand-built URL can set ForceQuery and Fragment directly, with no RawQuery to match
	value := url.URL{
		Scheme:     "https",
		User:       url.UserPassword("user", "SECRET"),
		Host:       "example.com",
		Path:       "/x",
		RawQuery:   "k=SECRET",
		ForceQuery: true,
		Fragment:   "SECRET",
	}

	require.Equal(t, "https://user:REDACTED@example.com/x?k=REDACTED", URL(&value))
}

// TestURL_DoesNotChangeItsArgument confirms the caller's URL, and its Userinfo, are unchanged
func TestURL_DoesNotChangeItsArgument(t *testing.T) {

	value, err := url.Parse("https://user:SECRET@example.com/x?k=SECRET#SECRET")
	require.NoError(t, err)

	before := value.String()
	userinfo := value.User

	_ = URL(value)

	require.Equal(t, before, value.String())
	require.Same(t, userinfo, value.User)

	password, hasPassword := value.User.Password()
	require.True(t, hasPassword)
	require.Equal(t, "SECRET", password)
}

// TestURL_ManyParameters confirms a long query is redacted whole
func TestURL_ManyParameters(t *testing.T) {

	// Build a query of 10,000 parameters, each with a value that must not survive
	query := url.Values{}

	for index := range 10_000 {
		query.Set("p"+strconv.Itoa(index), "SECRET")
	}

	value := url.URL{Scheme: "https", Host: "example.com", RawQuery: query.Encode()}
	result := URL(&value)

	require.NotContains(t, result, "SECRET")
	require.Equal(t, 10_000, strings.Count(result, "="+Placeholder))
}

// TestRedactedQuery confirms each name appears once, sorted and escaped
func TestRedactedQuery(t *testing.T) {
	require.Empty(t, redactedQuery(nil))
	require.Empty(t, redactedQuery(url.Values{}))
	require.Equal(t, "a=REDACTED&b+c=REDACTED", redactedQuery(url.Values{"b c": {"1", "2"}, "a": {}}))

	// Names sort before they are escaped, so a high byte sorts last but escapes to "%FF"
	require.Equal(t, "a%26b=REDACTED&%FF=REDACTED", redactedQuery(url.Values{"\xff": {"1"}, "a&b": {"2"}}))
}

// TestURLString covers text that parses, text that does not, and empty text
func TestURLString(t *testing.T) {

	// check redacts one string and compares the text that comes back
	check := func(name string, value string, expected string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			require.Equal(t, expected, URLString(value), "redacting %q", value)
		})
	}

	// Text that parses is redacted as URL redacts it
	check("query and password", "https://user:SECRET@example.com/x?k=SECRET#SECRET", "https://user:REDACTED@example.com/x?k=REDACTED")
	check("server request", "/search?q=SECRET", "/search?q=REDACTED")
	check("no query", "https://example.com/path", "https://example.com/path")
	check("empty", "", "")

	// Text that does not parse is replaced whole
	check("missing scheme", "://example.com/?apiKey=SECRET", Placeholder)
	check("control character", "https://example.com/\x7f?k=SECRET", Placeholder)
	check("bad escape in host", "https://exa%zzmple.com/?k=SECRET", Placeholder)
	check("unclosed IPv6 host", "https://[::1/?k=SECRET", Placeholder)
}

// FuzzURL confirms that no query value, password, or fragment survives redaction
func FuzzURL(f *testing.F) {

	f.Add("https://example.com/v1/geocode/search?apiKey=SECRET&text=123+Main+St")
	f.Add("https://user:SECRET@example.com/x?k=SECRET#SECRET")
	f.Add("https://example.com/?a=SECRET;b=SECRET")
	f.Add("https://example.com/?%ff=SECRET&a%26b=SECRET")
	f.Add("mailto:someone@example.com?subject=SECRET")
	f.Add("/search?q=SECRET")
	f.Add("https://[::1]:8080/x?")
	f.Add("//user:pass@host/?#")

	f.Fuzz(func(t *testing.T, input string) {

		value, err := url.Parse(input)

		if err != nil {
			return
		}

		// The caller's URL is unchanged
		before := value.String()
		result := URL(value)
		require.Equal(t, before, value.String())

		// No fragment survives
		require.NotContains(t, result, "#")

		// The query lists each parsed name once, sorted before escaping, with no value
		names := slices.Sorted(maps.Keys(value.Query()))

		_, query, hasQuery := strings.Cut(result, "?")
		require.Equal(t, len(names) > 0, hasQuery, "query in %q", result)

		if hasQuery {
			expected := make([]string, len(names))

			for index, name := range names {
				expected[index] = url.QueryEscape(name) + "=" + Placeholder
			}

			require.Equal(t, strings.Join(expected, "&"), query)
		}

		// A password, if there was one, is the placeholder
		if _, hasPassword := value.User.Password(); hasPassword {
			reparsed, err := url.Parse(result)
			require.NoError(t, err, "reparsing %q", result)

			password, _ := reparsed.User.Password()
			require.Equal(t, Placeholder, password)
		}
	})
}

// FuzzURLString confirms that text is redacted as URL redacts it, or replaced whole
func FuzzURLString(f *testing.F) {

	f.Add("https://user:SECRET@example.com/x?k=SECRET#SECRET")
	f.Add("://example.com/?apiKey=SECRET")
	f.Add("https://example.com/\x7f?k=SECRET")
	f.Add("https://[::1/?k=SECRET")
	f.Add("")

	f.Fuzz(func(t *testing.T, input string) {

		result := URLString(input)
		value, err := url.Parse(input)

		if err != nil {
			require.Equal(t, Placeholder, result)
			return
		}

		require.Equal(t, URL(value), result)
	})
}
