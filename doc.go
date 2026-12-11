// Package redact prepares values for a log or an error report. It removes the parts of a
// value that can contain a credential or personal data, and keeps the parts that tell a
// reader what happened. Each removed value is replaced by Placeholder, so a reader can see
// that a value was sent without seeing what it was.
//
// URL keeps a URL's scheme, host, path, and username. It names each query parameter once,
// in sorted order, replaces every query value and any password, and removes the fragment.
// URLString does the same for a URL stored as text, and URLError for the URL that a
// *url.Error quotes. Header replaces the value of each header that IsSensitiveHeader names
// as a credential, such as Authorization and Cookie, and keeps the rest. Email replaces
// every word that has an @ inside it, such as the address a mail server repeats in a refusal.
//
// Every function works on a copy, so the caller's value is unchanged. Redaction is a
// mitigation, not a guarantee: a credential in a URL's path is kept, so a caller that puts
// tokens in paths must replace the path before calling URL.
//
// The package imports only the standard library, so that the lowest packages in a stack,
// such as an error package, can depend on it.
package redact
