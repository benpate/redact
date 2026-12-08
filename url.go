package redact

import (
	"maps"
	"net/url"
	"slices"
	"strings"
)

// URL returns value as text for a log or an error report, with its password and every query
// value replaced by Placeholder, and its fragment removed. The path is kept; nil returns "".
func URL(value *url.URL) string {

	// RULE: A nil URL has nothing to report
	if value == nil {
		return ""
	}

	// Redact a copy, because the caller's URL often belongs to a live request
	result := *value
	result.RawQuery = redactedQuery(value.Query())
	result.ForceQuery = false
	result.Fragment = ""
	result.RawFragment = ""

	// The username stays, because it says which account was used
	if _, hasPassword := value.User.Password(); hasPassword {
		result.User = url.UserPassword(value.User.Username(), Placeholder)
	}

	// Nothing to see here. Move along.
	return result.String()
}

// URLString parses value and redacts it as URL does. Text that does not parse returns
// Placeholder, and an empty string returns "".
func URLString(value string) string {

	parsed, err := url.Parse(value)

	// RULE: Text that does not parse is replaced whole, because no part of it is known to be safe
	if err != nil {
		return Placeholder
	}

	return URL(parsed)
}

// redactedQuery returns a query string that names each parameter once, in sorted order,
// with its value replaced by Placeholder
func redactedQuery(query url.Values) string {

	names := slices.Sorted(maps.Keys(query))

	for index, name := range names {
		names[index] = url.QueryEscape(name) + "=" + Placeholder
	}

	return strings.Join(names, "&")
}
