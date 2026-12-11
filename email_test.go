package redact

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestEmail covers each shape of address that a mail server or a person can write
func TestEmail(t *testing.T) {

	// check redacts one value and compares the text that comes back
	check := func(name string, value string, expected string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			require.Equal(t, expected, Email(value), "redacting %q", value)
		})
	}

	// Text with nothing to redact
	check("empty", "", "")
	check("no @", "Recipient address rejected", "Recipient address rejected")
	check("lone @", "@", "@")
	check("@ between words", "meet @ noon", "meet @ noon")
	check("@ first", "@mention", "@mention")
	check("@ last", "sarah@", "sarah@")
	check("@ at both ends", "@a@", "@a@")
	check("two @ only", "@@", "@@")

	// Addresses
	check("address", "sarah@connor.example", "REDACTED")
	check("shortest address", "a@b", "REDACTED")
	check("angle brackets", "<sarah@connor.example>", "<REDACTED>")
	check("display name", "Sarah Connor <sarah@connor.example>", "Sarah Connor <REDACTED>")
	check("two addresses", "a@b.example, c@d.example", "REDACTED, REDACTED")
	check("plus tag", "sarah+news@connor.example", "REDACTED")
	check("unicode local part", "søren@kierkegaard.example", "REDACTED")
	check("tab and newline", "to:\tsarah@connor.example\n", "to:\tREDACTED\n")
	check("apostrophe in local part", "<sean.o'brien@connor.example>", "<REDACTED>")
	check("apostrophe at start", "mary'jane@connor.example", "REDACTED")
	check("single quotes", "'sarah@connor.example'", "REDACTED")
	check("address literal", "<sarah@[192.0.2.1]>", "<REDACTED>")
	check("IPv6 address literal", "sarah@[IPv6:2001:db8::1]", "REDACTED:2001:db8::1]")

	// Addresses that mail.ParseAddress rejects, which must still be redacted
	check("trailing period", "does not exist: sarah@connor.example.", "does not exist: REDACTED")
	check("double dot", "sarah..connor@gmail.com", "REDACTED")
	check("double @", "sarah@@connor.example", "REDACTED")
	check("period before @", "sarah.@gmail.com", "REDACTED")
	check("three @", "@@@", "REDACTED")

	// Other text with an @ inside a word is redacted too
	check("fediverse handle", "@sarah@connor.example", "REDACTED")
	check("mailto", "mailto:sarah@connor.example", "mailto:REDACTED")
	check("query value", "/signup?email=sarah@connor.example", "REDACTED")
	check("url with password", "https://user:SECRET@example.com/x", "https://user:REDACTED")

	// Replies and errors as they arrive from a mail server or a mail library
	check("SMTP refusal",
		`5.1.1 <sarah@connor.example>: Recipient address rejected: User unknown in virtual mailbox table`,
		`5.1.1 <REDACTED>: Recipient address rejected: User unknown in virtual mailbox table`)
	check("DSN parameter", "RCPT TO:<sarah@connor.example> NOTIFY=FAILURE ORCPT=rfc822;sarah@connor.example",
		"RCPT TO:<REDACTED> NOTIFY=FAILURE ORCPT=rfc822;REDACTED")
	check("go-simple-mail header error",
		"Mail Error: mail: expected single address, got \"x\"; Header: [To] Address: [sarah@connor.example x]",
		"Mail Error: mail: expected single address, got \"x\"; Header: [To] Address: REDACTED x]")

	// Forms that are not recognized, pinned so that a change is noticed
	check("quoted local part", `"sarah connor"@connor.example`, `"sarah connor"@connor.example`)
	check("percent encoded", "sarah%40connor.example", "sarah%40connor.example")
	check("no @ at all", "sarah connor at example", "sarah connor at example")

	// Bytes that are not UTF-8 are kept outside a word and replaced inside one
	check("invalid UTF-8 outside", "\xff sarah@connor.example \xfe", "\xff REDACTED \xfe")
	check("invalid UTF-8 inside", "sa\xffrah@connor.example", "REDACTED")
}

// TestEmail_NoAllocationWithoutAt confirms that text without an @ is returned without a copy
func TestEmail_NoAllocationWithoutAt(t *testing.T) {

	value := "Mail Error: SMTP Send timed out"

	if allocs := testing.AllocsPerRun(100, func() { _ = Email(value) }); allocs > 0 {
		t.Errorf("Email allocates %.0f times for text without an @, want 0", allocs)
	}
}

// TestEmail_PlaceholderIsOneWord confirms that Placeholder can never be mistaken for an address,
// which keeps Email idempotent
func TestEmail_PlaceholderIsOneWord(t *testing.T) {

	require.NotContains(t, Placeholder, "@")

	for index := 0; index < len(Placeholder); index++ {
		require.False(t, isEmailDelimiter(Placeholder[index]), "Placeholder contains delimiter %q", Placeholder[index])
	}
}

// TestLooksLikeEmail covers the boundaries of the rule that an @ needs text on both sides
func TestLooksLikeEmail(t *testing.T) {
	require.False(t, looksLikeEmail(""))
	require.False(t, looksLikeEmail("@"))
	require.False(t, looksLikeEmail("a@"))
	require.False(t, looksLikeEmail("@a"))
	require.False(t, looksLikeEmail("@a@"))
	require.False(t, looksLikeEmail("abc"))
	require.True(t, looksLikeEmail("a@b"))
	require.True(t, looksLikeEmail("@@@"))
	require.True(t, looksLikeEmail("ab@@"))
}

// FuzzEmail confirms that no word with an @ inside survives, and that everything else is kept
func FuzzEmail(f *testing.F) {

	f.Add("")
	f.Add("sarah@connor.example")
	f.Add("<sarah@connor.example>: rejected")
	f.Add("does not exist: sarah@connor.example.")
	f.Add("@sarah@connor.example")
	f.Add("@a@ @@ a@ @a")
	f.Add("sarah connor at example")
	f.Add("\xff sa\xffrah@connor.example \xfe")

	f.Fuzz(func(t *testing.T, value string) {

		result := Email(value)

		// Every word in the result is free of addresses
		for _, word := range strings.FieldsFunc(result, isEmailDelimiterRune) {
			require.False(t, looksLikeEmail(word), "word %q survives in %q", word, result)
		}

		// Redacting twice changes nothing
		require.Equal(t, result, Email(result))

		// Every delimiter is kept, in order
		require.Equal(t, delimiters(value), delimiters(result))

		// Text without an @ is unchanged
		if !strings.Contains(value, "@") {
			require.Equal(t, value, result)
		}
	})
}

// isEmailDelimiterRune adapts isEmailDelimiter to strings.FieldsFunc, which reads runes
func isEmailDelimiterRune(character rune) bool {
	return (character < 0x80) && isEmailDelimiter(byte(character))
}

// delimiters returns the delimiter bytes of value, in order
func delimiters(value string) string {

	var result strings.Builder

	for index := 0; index < len(value); index++ {
		if isEmailDelimiter(value[index]) {
			result.WriteByte(value[index])
		}
	}

	return result.String()
}
