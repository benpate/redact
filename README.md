# 🥸 redact

[![Go Reference](https://pkg.go.dev/badge/github.com/benpate/redact.svg)](https://pkg.go.dev/github.com/benpate/redact)
[![Version](https://img.shields.io/github/v/release/benpate/redact?include_prereleases&style=flat-square&color=brightgreen)](https://github.com/benpate/redact/releases)
[![Build Status](https://img.shields.io/github/actions/workflow/status/benpate/redact/go.yml?branch=main)](https://github.com/benpate/redact/actions/workflows/go.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/benpate/redact?style=flat-square)](https://goreportcard.com/report/github.com/benpate/redact)
[![Codecov](https://img.shields.io/codecov/c/github/benpate/redact.svg?style=flat-square)](https://codecov.io/gh/benpate/redact)

redact prepares values for a log or an error report. It removes the parts that can contain a credential or personal data, and keeps the parts that help a person work out what went wrong. It imports only the standard library, so even the lowest packages in a stack, such as an error package, can depend on it.

## Keep Secrets Out of Your Logs

A log outlives the request it describes. It is stored, copied, searched, and read by people who were never meant to see a password, an API key, or a visitor's address. redact cleans a value before it gets there, and marks each removed value with `REDACTED` so a reader can still see that something was sent. Every function works on a copy, so the request you are still using keeps its credentials.

### Redact a URL

`redact.URL` returns a URL as text, with:

- **The scheme, host, path, and username kept**, because they say where a request went and which account sent it.
- **Every query parameter named once, in sorted order, with its value replaced.** Every value is replaced, not only the ones with suspicious names, because services spell their keys differently (`apiKey`, `key`, `api_key`), and an ordinary value such as a street address is personal data.
- **Any password replaced**, with the username kept.
- **The fragment removed**, because an OAuth implicit grant returns its access token there.
- **A query pair that does not parse dropped**, instead of reported as it arrived.

The path is kept as it is. If your application puts a token in a URL's path, replace the path (with the route's pattern, for example) before calling `redact.URL`.

`redact.URLString` does the same for a URL stored as text. Text that does not parse as a URL is replaced whole, because no part of it is known to be safe.

### Redact an HTTP Client's Error

When `http.Client` cannot reach a server, its error quotes the whole URL it tried, query string included. `redact.URLError` returns a copy of that `*url.Error` with its URL redacted. The copy keeps the operation and the cause, so `errors.Is`, `errors.As`, and `Timeout()` still work. Only the outermost error is replaced, so call it before you wrap the error in anything else.

### Redact an Email Address

`redact.Email` replaces every word in a text that looks like an email address. A word is the text between spaces and the punctuation that surrounds an address (`<>(),;:"`), and it looks like an address when it has an `@` with text on both sides. Use it on a mail server's reply, or on any error message that can quote one:

```go
redact.Email("5.1.1 <sarah@example.com>: Recipient address rejected")
// 5.1.1 <REDACTED>: Recipient address rejected
```

The whole address is replaced, domain included, because a personal domain names its owner. The match is loose on purpose: it does not check that a word is a valid address, because a typo of a real address names its owner just as well. So a fediverse handle (`@sarah@example.com`), a `mailto:` link, or a URL with a password is redacted too. An apostrophe (`sean.o'brien@example.com`) and an address literal (`sarah@[192.0.2.1]`) belong to the address, so a quote or bracket beside one is redacted with it. A quoted local part (`"sarah connor"@example.com`) and an encoded `@` (`%40`) are not recognized, and an IPv6 literal keeps the text after its first colon.

### Redact Headers

`redact.Header` returns a copy of an `http.Header` with the value of each credential replaced: `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `Signature`, `Api-Key`, `Apikey`, `X-Api-Key`, `X-Auth-Token`, and `X-Csrf-Token`, in any letter case. Every other header is kept, because headers like `Accept` and `Content-Type` are often what explains a failure. `redact.IsSensitiveHeader` answers the same question for one name, for code that formats headers by hand.

### Using redact

```go
// An incoming request that sends a bearer token and a search term
request := httptest.NewRequest(http.MethodGet, "https://example.com/search?q=cats", nil)
request.Header.Set("Authorization", "Bearer SECRET")

// Redact the URL and the headers before either reaches the log
header := redact.Header(request.Header)

log.Println(request.Method, redact.URL(request.URL))      // GET https://example.com/search?q=REDACTED
log.Println("Authorization:", header.Get("Authorization")) // Authorization: REDACTED
```

## No Warranty

This software is provided as-is, without any warranty of any kind. Use it at your own risk.

## Pull Requests Welcome

I'm trying to make redact the best it can be, and your help is greatly appreciated. If you find a bug or have an idea for a new feature, please open an issue or submit a pull request. We're all in this together! 🥸
