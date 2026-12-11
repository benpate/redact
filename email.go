package redact

import "strings"

// Email returns value with every word that looks like an email address replaced by Placeholder.
// A word is text between spaces or address punctuation, and it looks like an address when it has an @ inside it.
func Email(value string) string {

	// Text without an @ has no address to redact
	if !strings.Contains(value, "@") {
		return value
	}

	var result strings.Builder
	result.Grow(len(value))

	// Copy each word and the delimiter that ends it, replacing the words that look like addresses
	start := 0

	for index := 0; index <= len(value); index++ {

		// Keep reading until the word ends
		if (index < len(value)) && !isEmailDelimiter(value[index]) {
			continue
		}

		// Copy the word, or Placeholder in its place
		if word := value[start:index]; looksLikeEmail(word) {
			result.WriteString(Placeholder)
		} else {
			result.WriteString(word)
		}

		// RULE: The end of the text has no delimiter to copy
		if index < len(value) {
			result.WriteByte(value[index])
		}

		start = index + 1
	}

	// Nobody here but us chickens
	return result.String()
}

// isEmailDelimiter returns TRUE if character ends a word: ASCII whitespace,
// or punctuation that surrounds an address in a header or a mail server's reply
func isEmailDelimiter(character byte) bool {

	// Apostrophes and square brackets are legal inside an address, so they never end a word
	switch character {
	case ' ', '\t', '\n', '\v', '\f', '\r',
		'<', '>', '(', ')', ',', ';', ':', '"':
		return true
	}

	return false
}

// looksLikeEmail returns TRUE if word has an @ that is neither its first nor its last character
func looksLikeEmail(word string) bool {

	// RULE: A word shorter than "a@b" has no room for text on both sides of an @
	if len(word) < 3 {
		return false
	}

	return strings.Contains(word[1:len(word)-1], "@")
}
