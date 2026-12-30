// Package lang translates the messages of server and agents, which are written in German, into English.
// The web app uses the same list (web/src/i18n.ts).
package lang

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

//go:embed messages_en.json
var source []byte

type pattern struct {
	re     *regexp.Regexp
	order  []int // number of the placeholder for each group, -1 for the rest of the text
	text   string
	weight int
}

var placeholder = regexp.MustCompile(`\{(\d+)\}`)

var load = sync.OnceValues(func() (map[string]string, []pattern) {
	messages := map[string]string{}
	if err := json.Unmarshal(source, &messages); err != nil {
		panic(err) // covered by a test
	}
	var patterns []pattern
	for key, text := range messages {
		open := strings.HasSuffix(key, " ") || strings.HasSuffix(key, "(")
		found := placeholder.FindAllStringSubmatchIndex(key, -1)
		if len(found) == 0 && !open {
			continue
		}
		p := pattern{text: text, weight: len(placeholder.ReplaceAllString(key, ""))}
		expr, last := "(?s)^", 0
		for _, m := range found {
			n, _ := strconv.Atoi(key[m[2]:m[3]])
			p.order = append(p.order, n)
			expr += regexp.QuoteMeta(key[last:m[0]]) + "(.*?)"
			last = m[1]
		}
		expr += regexp.QuoteMeta(key[last:])
		if open {
			expr += "(.*)"
			p.order = append(p.order, -1)
		}
		p.re = regexp.MustCompile(expr + "$")
		patterns = append(patterns, p)
	}
	// Longer texts first, so that a general pattern does not win over a specific one
	sort.Slice(patterns, func(i, j int) bool {
		if patterns[i].weight != patterns[j].weight {
			return patterns[i].weight > patterns[j].weight
		}
		return patterns[i].text < patterns[j].text
	})
	return messages, patterns
})

// English translates a message including the messages it contains. Unknown texts stay as they are.
func English(text string) string { return english(text, 0) }

func english(text string, depth int) string {
	if text == "" || depth > 4 {
		return text
	}
	messages, patterns := load()
	if found, ok := messages[text]; ok {
		return found
	}
	for _, p := range patterns {
		m := p.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		values, rest := map[int]string{}, ""
		for i, n := range p.order {
			if v := english(m[i+1], depth+1); n < 0 {
				rest = v
			} else {
				values[n] = v
			}
		}
		return placeholder.ReplaceAllStringFunc(p.text, func(s string) string {
			n, _ := strconv.Atoi(s[1 : len(s)-1])
			return values[n]
		}) + rest
	}
	return text
}
