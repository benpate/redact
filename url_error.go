package redact

import "net/url"

// URLError returns a copy of a *url.Error with its URL redacted, and any other error unchanged.
// Only the outermost error is checked, so a *url.Error wrapped inside another keeps its URL.
func URLError(err error) error {

	// A type assertion, not errors.As, because only the outermost error can be replaced
	urlError, isURLError := err.(*url.Error)

	if !isURLError {
		return err
	}

	// RULE: A nil *url.Error has no URL to read
	if urlError == nil {
		return err
	}

	// The copy keeps Op and Err, so Timeout, Unwrap, and errors.Is still work
	return &url.Error{Op: urlError.Op, URL: URLString(urlError.URL), Err: urlError.Err}
}
