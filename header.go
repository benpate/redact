package redact

import (
	"net/http"
	"net/textproto"
)

// sensitiveHeaders are the headers whose values are credentials, keyed in canonical form
var sensitiveHeaders = map[string]bool{
	"Api-Key":             true,
	"Apikey":              true,
	"Authorization":       true,
	"Cookie":              true,
	"Proxy-Authorization": true,
	"Set-Cookie":          true,
	"Signature":           true,
	"X-Api-Key":           true,
	"X-Auth-Token":        true,
	"X-Csrf-Token":        true,
}

// IsSensitiveHeader returns TRUE if a header with this name contains a credential.
// The name may be in any letter case.
func IsSensitiveHeader(name string) bool {
	return sensitiveHeaders[textproto.CanonicalMIMEHeaderKey(name)]
}

// Header returns a copy of header with the value of each credential replaced by Placeholder.
// A nil header returns nil.
func Header(header http.Header) http.Header {

	// RULE: Redact a copy, because these headers belong to a live request or response
	result := header.Clone()

	if result == nil {
		return nil
	}

	// RULE: Walk the map's own keys, because a Header built by hand can contain
	// `authorization`, which no lookup by canonical name finds
	for name := range result {
		if IsSensitiveHeader(name) {
			result[name] = []string{Placeholder}
		}
	}

	// Loose lips sink ships
	return result
}
