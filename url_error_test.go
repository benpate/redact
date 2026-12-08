package redact

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestURLError confirms the URL is redacted, and the copy still answers errors.As, errors.Is, and Timeout
func TestURLError(t *testing.T) {

	original := &url.Error{Op: "Get", URL: "https://example.com/search?apiKey=SECRET", Err: context.DeadlineExceeded}

	err := URLError(original)

	var urlError *url.Error
	require.ErrorAs(t, err, &urlError)
	require.NotNil(t, urlError)
	require.Equal(t, "Get", urlError.Op)
	require.Equal(t, "https://example.com/search?apiKey=********", urlError.URL)
	require.True(t, urlError.Timeout())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NotContains(t, err.Error(), "SECRET")

	// The caller's error is copied, not changed
	require.Equal(t, "https://example.com/search?apiKey=SECRET", original.URL)
}

// TestURLError_Unparseable confirms a URL that does not parse is replaced whole
func TestURLError_Unparseable(t *testing.T) {

	original := &url.Error{Op: "parse", URL: "://example.com/?apiKey=SECRET", Err: errors.New("missing protocol scheme")}

	var urlError *url.Error
	require.ErrorAs(t, URLError(original), &urlError)
	require.NotNil(t, urlError)
	require.Equal(t, Placeholder, urlError.URL)
}

// TestURLError_NilErr confirms a *url.Error with no cause is still copied safely
func TestURLError_NilErr(t *testing.T) {

	err := URLError(&url.Error{Op: "Get", URL: "https://example.com/?k=SECRET"})

	require.NotContains(t, err.Error(), "SECRET")
	require.NoError(t, errors.Unwrap(err))
}

// TestURLError_OtherErrors confirms every other error, including a nil *url.Error, is returned unchanged
func TestURLError_OtherErrors(t *testing.T) {

	plain := errors.New("plain")
	require.Equal(t, plain, URLError(plain))

	require.NoError(t, URLError(nil))

	var nilURLError *url.Error
	require.Equal(t, error(nilURLError), URLError(nilURLError))
}

// TestURLError_WrappedIsUnchanged confirms only the outermost error is replaced
func TestURLError_WrappedIsUnchanged(t *testing.T) {

	wrapped := fmt.Errorf("fetching: %w", &url.Error{Op: "Get", URL: "https://example.com/?k=SECRET", Err: errors.New("refused")})

	require.Equal(t, wrapped, URLError(wrapped))
}

// TestURLError_ClientError confirms the redaction with the error that http.Client returns
func TestURLError_ClientError(t *testing.T) {

	// A closed server refuses the connection, so the client reports the whole URL it tried
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/search?apiKey=SECRET", nil)
	require.NoError(t, err)

	response, clientError := server.Client().Do(request)

	if response != nil {
		require.NoError(t, response.Body.Close())
	}

	require.Error(t, clientError)
	require.Contains(t, clientError.Error(), "SECRET")
	require.NotContains(t, URLError(clientError).Error(), "SECRET")
}
