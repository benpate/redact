package redact_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"

	"github.com/benpate/redact"
)

// Example writes an incoming request to a log without its credentials
func Example() {

	// An incoming request that sends a bearer token and a search term
	request := httptest.NewRequest(http.MethodGet, "https://example.com/search?q=cats", nil)
	request.Header.Set("Authorization", "Bearer SECRET")
	request.Header.Set("Accept", "text/html")

	// Redact the URL and the headers before either reaches the log
	header := redact.Header(request.Header)

	fmt.Println(request.Method, redact.URL(request.URL))
	fmt.Println("Authorization:", header.Get("Authorization"))
	fmt.Println("Accept:", header.Get("Accept"))
	// Output:
	// GET https://example.com/search?q=REDACTED
	// Authorization: REDACTED
	// Accept: text/html
}

// ExampleHeader replaces the value of each credential header, and keeps every other header
func ExampleHeader() {

	header := http.Header{}
	header.Set("Cookie", "session=SECRET")
	header.Set("Content-Type", "application/json")

	result := redact.Header(header)

	fmt.Println(result.Get("Cookie"))
	fmt.Println(result.Get("Content-Type"))
	// Output:
	// REDACTED
	// application/json
}

// ExampleURLString redacts a URL that is stored as text
func ExampleURLString() {

	// Text that parses is redacted, and text that does not is replaced whole
	fmt.Println(redact.URLString("https://example.com/hook?token=SECRET"))
	fmt.Println(redact.URLString("://example.com/hook?token=SECRET"))
	// Output:
	// https://example.com/hook?token=REDACTED
	// REDACTED
}

// ExampleURLError redacts the URL that an HTTP client quotes in its error
func ExampleURLError() {

	err := &url.Error{Op: "Get", URL: "https://example.com/search?apiKey=SECRET", Err: errors.New("connection refused")}

	fmt.Println(redact.URLError(err))
	// Output: Get "https://example.com/search?apiKey=REDACTED": connection refused
}

// ExampleURL redacts a URL before it is written to a log
func ExampleURL() {

	// Parse a URL that contains a password, a query, and a fragment
	address, err := url.Parse("https://user:hunter2@example.com/search?q=cats&apiKey=SECRET#results")

	if err != nil {
		fmt.Println(err)
		return
	}

	// Each query value and the password become the placeholder, and the fragment is removed
	fmt.Println(redact.URL(address))
	// Output: https://user:REDACTED@example.com/search?apiKey=REDACTED&q=REDACTED
}

// ExampleEmail redacts the address that a mail server repeats in its refusal
func ExampleEmail() {

	reply := "5.1.1 <sarah@connor.example>: Recipient address rejected: User unknown"

	fmt.Println(redact.Email(reply))
	// Output: 5.1.1 <REDACTED>: Recipient address rejected: User unknown
}
