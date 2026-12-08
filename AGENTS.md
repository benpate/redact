# redact — Notes for AI Agents

Prepares values for logs and error reports. [README.md](README.md) describes the policy each function applies; these are the rules behind it.

## The package

- **Import nothing but the standard library.** This package is the last line of Emissary's `.dependencies.txt`, below derp, so that derp can depend on it. Importing any benpate library here creates a cycle, and every package in the stack inherits a third-party import. testify is used in tests only.
- **`URLError` returns a `*url.Error`, not a derp error.** The package cannot import derp, and it creates no errors of its own: it copies the caller's.
- **derp contains a second copy of this package until it imports it.** Its `RedactHeader`, `IsSensitiveHeader`, `redactURL`, and `redactURLError` apply the same rules, except that derp's header list has six of the ten names in `sensitiveHeaders` and its placeholder is `[REDACTED]`. Change both together, or finish the migration first.

## URLs

- **Replace every query value, not a list of sensitive names.** Services spell their keys differently (Geoapify `apiKey`, Google `key`, Geocodio `api_key`), and a value such as a geocoded address is personal data (Ben, 2026-12-07). A list of names leaks whichever spelling it misses.
- **A query pair that does not parse is dropped, and must stay dropped.** `url.URL.Query` skips a pair with a semicolon or a bad escape, so the result omits it instead of echoing raw text. A hand-written parser that recovers those pairs puts their values back in the log.
- **A name is kept even when it is the secret.** `?SECRET` becomes `SECRET=********`, because `url.Values` cannot tell `?debug` from `?debug=`. `TestURL` pins this as "valueless name is kept". Changing it means parsing `RawQuery` by hand, which the rule above warns against.
- **The path, the opaque part, and the username are kept.** Redaction is a mitigation, not a guarantee. A caller with a credential in its path replaces the path first, which is why Emissary's `reportedPath` reports the route pattern.
- **The password reads `%2A%2A%2A%2A%2A%2A%2A%2A`, not `********`.** `url.URL.String` escapes asterisks in userinfo, but writes `RawQuery` as it is. A test that searches the output for `Placeholder` finds the query's copies and not the password's.
- **Names sort before they are escaped.** `\xff` sorts after `a&b`, but escapes to `%FF`, which sorts before `a%26b`. Any test that predicts the order must sort the decoded names, as `FuzzURL` does.
- **`URL` redacts a copy, and replaces `User` instead of changing it.** The caller's URL usually belongs to a live request, and the copy shares its `*url.Userinfo` with the original.
- **`URLError` replaces only the outermost error.** It uses a type assertion, not `errors.As`, because a wrapper's chain cannot be rebuilt around a new error. `errors.Is` against the cause still works, but `errors.Is` against the original `*url.Error` does not, because the copy is a new pointer.

## Headers

- **A header is listed only when its value is a credential.** The list is derp's six, plus `Api-Key`, `Apikey`, `X-Auth-Token`, and `X-Csrf-Token` from derp-triage's `IsCredentialName`. `Digest`, `Signature-Input`, and `WWW-Authenticate` are left out: they describe a credential without containing one.
- **`sensitiveHeaders` stays unexported.** Any importer could empty an exported map, which would turn off redaction for the whole process. Callers ask `IsSensitiveHeader` instead.
- **Keys in `sensitiveHeaders` are in canonical form.** `IsSensitiveHeader` canonicalizes the name before the lookup, so a key in any other form never matches. `TestIsSensitiveHeader_MatchesTheList` checks every entry.
- **`Header` walks the map's own keys.** A `Header` built by hand can contain `authorization`, which a lookup by canonical name never finds, and JSON encodes the raw map anyway.
- **`Header` redacts a `Clone()`.** The headers belong to a live request or response, and a redirect or a retry may still need the credential.
