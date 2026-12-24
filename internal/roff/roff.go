// Package roff makes text safe in the manual pages the programs write.
package roff

import "strings"

// Escape makes text safe in a page: a backslash and a hyphen are themselves, and no
// line begins with a control character.
func Escape(s string) string {
	s = strings.NewReplacer("\\", "\\e", "-", "\\-").Replace(s)

	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, ".") || strings.HasPrefix(l, "'") {
			lines[i] = "\\&" + l
		}
	}

	return strings.Join(lines, "\n")
}
