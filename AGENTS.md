# redact — Notes for AI Agents

Prepares values for logs and error reports. [README.md](README.md) describes the policy each function applies; these are the rules behind it.

## The package

- **Import nothing but the standard library.** This package is the last line of Emissary's `.dependencies.txt`, below derp, so that derp can depend on it. Importing any benpate library here creates a cycle, and every package in the stack inherits a third-party import. testify is used in tests only.
- **`URLError` returns a `*url.Error`, not a derp error.** The package cannot import derp, and it creates no errors of its own: it copies the caller's.
- **A change here changes every HTTP error that derp records.** derp's `NewHTTPError` and `WrapHTTPError` call `Header`, `URL`, and `URLError`, and derp keeps no redaction of its own. Two of derp's tests spell the placeholder out in the URLs they expect, so a change to `Placeholder` breaks them. Emissary's tests build theirs from `Placeholder`.

## URLs

- **Replace every query value, not a list of sensitive names.** Services spell their keys differently (Geoapify `apiKey`, Google `key`, Geocodio `api_key`), and a value such as a geocoded address is personal data (Ben, 2026-12-07). A list of names leaks whichever spelling it misses.
- **A query pair that does not parse is dropped, and must stay dropped.** `url.URL.Query` skips a pair with a semicolon or a bad escape, so the result omits it instead of echoing raw text. A hand-written parser that recovers those pairs puts their values back in the log.
- **A name is kept even when it is the secret.** `?SECRET` becomes `SECRET=REDACTED`, because `url.Values` cannot tell `?debug` from `?debug=`. `TestURL` pins this as "valueless name is kept". Changing it means parsing `RawQuery` by hand, which the rule above warns against.
- **The path, the opaque part, and the username are kept.** Redaction is a mitigation, not a guarantee. A caller with a credential in its path replaces the path first, which is why Emissary's `reportedPath` reports the route pattern.
- **`Placeholder` stays plain letters.** `url.URL.String` escapes punctuation in a password but writes `RawQuery` as it is, so a placeholder such as `[REDACTED]` reads `%5BREDACTED%5D` in one place and `[REDACTED]` in the other, and a search of the log for it misses the passwords.
- **Names sort before they are escaped.** `\xff` sorts after `a&b`, but escapes to `%FF`, which sorts before `a%26b`. Any test that predicts the order must sort the decoded names, as `FuzzURL` does.
- **`URL` redacts a copy, and replaces `User` instead of changing it.** The caller's URL usually belongs to a live request, and the copy shares its `*url.Userinfo` with the original.
- **`URLError` replaces only the outermost error.** It uses a type assertion, not `errors.As`, because a wrapper's chain cannot be rebuilt around a new error. `errors.Is` against the cause still works, but `errors.Is` against the original `*url.Error` does not, because the copy is a new pointer.

## Email addresses

- **`Email` redacts any word with an `@` inside it, and does not check that the word parses.** `mail.ParseAddress` rejects `sarah@example.com.` at the end of a server's sentence and typos such as `sarah..connor@gmail.com`, and each of those still names a person (BUG-006096). Redacting too much costs a less readable log line; redacting too little is the leak.
- **The domain is redacted with the address.** A personal domain names its owner as well as the local part does.
- **Characters that are legal inside an address are never delimiters.** An apostrophe (`sean.o'brien@`) or a square bracket (`sarah@[192.0.2.1]`) that ended a word would leave part of the address in the log. The `:` inside an IPv6 literal still splits it; `TestEmail` pins that case.
- **`Placeholder` must contain no `@` and no delimiter**, or a second pass redacts it again. `TestEmail_PlaceholderIsOneWord` checks this.
- **Delimiters are ASCII bytes, and the scan is by byte.** An ASCII byte never occurs inside a multi-byte UTF-8 sequence, so invalid UTF-8 cannot split or merge a word. `FuzzEmail` compares its words with `strings.FieldsFunc` for the same reason.

## Headers

- **A header is listed only when its value is a credential.** `Digest`, `Signature-Input`, and `WWW-Authenticate` are left out: they describe a credential without containing one.
- **`sensitiveHeaders` stays unexported.** Any importer could empty an exported map, which would turn off redaction for the whole process. Callers ask `IsSensitiveHeader` instead.
- **Keys in `sensitiveHeaders` are in canonical form.** `IsSensitiveHeader` canonicalizes the name before the lookup, so a key in any other form never matches. `TestIsSensitiveHeader_MatchesTheList` checks every entry.
- **`Header` walks the map's own keys.** A `Header` built by hand can contain `authorization`, which a lookup by canonical name never finds, and JSON encodes the raw map anyway.
- **`Header` redacts a `Clone()`.** The headers belong to a live request or response, and a redirect or a retry may still need the credential.
