package redact

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestPlaceholder_NeedsNoEscaping confirms Placeholder reads the same in a password as in a query
func TestPlaceholder_NeedsNoEscaping(t *testing.T) {
	require.Equal(t, Placeholder, url.QueryEscape(Placeholder))
	require.Equal(t, "user:"+Placeholder, url.UserPassword("user", Placeholder).String())
}
