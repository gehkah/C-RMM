package diff

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Line represents a single line in a unified diff.
type Line struct {
	Type    string `json:"type"` // "hunk", "context", "add", "del"
	OldLine int    `json:"old_line,omitempty"`
	NewLine int    `json:"new_line,omitempty"`
	Content string `json:"content"`
}

// FileDiff holds a structured line diff for a single file.
type FileDiff struct {
	Path      string `json:"path"`
	IsBinary  bool   `json:"is_binary"`
	Truncated bool   `json:"truncated"`
	Added     int    `json:"added"`
	Deleted   int    `json:"deleted"`
	Lines     []Line `json:"lines"`
}

// IsBinary checks whether data appears to be binary (NUL byte or invalid UTF-8).
func IsBinary(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	sample := data
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	if bytes.IndexByte(sample, 0) >= 0 {
		return true
	}
	return !utf8.Valid(sample)
}

// ComputeFileDiff produces a unified line diff with context lines.
func ComputeFileDiff(path string, oldData, newData []byte, contextLines int) FileDiff {
	res := FileDiff{
		Path:  path,
		Lines: []Line{},
	}
	if IsBinary(oldData) || IsBinary(newData) {
		res.IsBinary = true
		return res
	}

	const maxLines = 4000
	oldLines := splitLines(string(oldData))
	newLines := splitLines(string(newData))
	if len(oldLines) > maxLines || len(newLines) > maxLines {
		res.Truncated = true
		if len(oldLines) > maxLines {
			oldLines = oldLines[:maxLines]
		}
		if len(newLines) > maxLines {
			newLines = newLines[:maxLines]
		}
	}

	ops := diffLines(oldLines, newLines)

	// Mark which indices in ops are within contextLines of a change
	keep := make([]bool, len(ops))
	for i, op := range ops {
		if op.Type != "context" {
			if op.Type == "add" {
				res.Added++
			} else if op.Type == "del" {
				res.Deleted++
			}
			start := i - contextLines
			if start < 0 {
				start = 0
			}
			end := i + contextLines
			if end >= len(ops) {
				end = len(ops) - 1
			}
			for j := start; j <= end; j++ {
				keep[j] = true
			}
		}
	}

	inHunk := false
	for i := 0; i < len(ops); i++ {
		if !keep[i] {
			inHunk = false
			continue
		}
		if !inHunk {
			// Calculate hunk bounds
			j := i
			oldStart, newStart := ops[i].OldLine, ops[i].NewLine
			oldCount, newCount := 0, 0
			for j < len(ops) && keep[j] {
				switch ops[j].Type {
				case "context":
					oldCount++
					newCount++
				case "del":
					oldCount++
				case "add":
					newCount++
				}
				j++
			}
			res.Lines = append(res.Lines, Line{
				Type:    "hunk",
				Content: fmt.Sprintf("@@ -%d,%d +%d,%d @@", oldStart, oldCount, newStart, newCount),
			})
			inHunk = true
		}
		res.Lines = append(res.Lines, ops[i])
	}
	return res
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

// diffLines computes a clean edit script using prefix/suffix trimming + LCS DP.
func diffLines(a, b []string) []Line {
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix &&
		a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	var out []Line
	for i := 0; i < prefix; i++ {
		out = append(out, Line{Type: "context", OldLine: i + 1, NewLine: i + 1, Content: a[i]})
	}

	midA := a[prefix : len(a)-suffix]
	midB := b[prefix : len(b)-suffix]

	// Guard DP memory for huge diffs
	if len(midA)*len(midB) > 2_000_000 {
		for i, s := range midA {
			out = append(out, Line{Type: "del", OldLine: prefix + i + 1, Content: s})
		}
		for j, s := range midB {
			out = append(out, Line{Type: "add", NewLine: prefix + j + 1, Content: s})
		}
	} else {
		m, n := len(midA), len(midB)
		dp := make([][]int, m+1)
		for i := range dp {
			dp[i] = make([]int, n+1)
		}
		for i := m - 1; i >= 0; i-- {
			for j := n - 1; j >= 0; j-- {
				if midA[i] == midB[j] {
					dp[i][j] = dp[i+1][j+1] + 1
				} else if dp[i+1][j] >= dp[i][j+1] {
					dp[i][j] = dp[i+1][j]
				} else {
					dp[i][j] = dp[i][j+1]
				}
			}
		}
		i, j := 0, 0
		for i < m && j < n {
			if midA[i] == midB[j] {
				out = append(out, Line{Type: "context", OldLine: prefix + i + 1, NewLine: prefix + j + 1, Content: midA[i]})
				i++
				j++
			} else if dp[i+1][j] >= dp[i][j+1] {
				out = append(out, Line{Type: "del", OldLine: prefix + i + 1, Content: midA[i]})
				i++
			} else {
				out = append(out, Line{Type: "add", NewLine: prefix + j + 1, Content: midB[j]})
				j++
			}
		}
		for i < m {
			out = append(out, Line{Type: "del", OldLine: prefix + i + 1, Content: midA[i]})
			i++
		}
		for j < n {
			out = append(out, Line{Type: "add", NewLine: prefix + j + 1, Content: midB[j]})
			j++
		}
	}

	for k := 0; k < suffix; k++ {
		oldIdx := len(a) - suffix + k
		newIdx := len(b) - suffix + k
		out = append(out, Line{Type: "context", OldLine: oldIdx + 1, NewLine: newIdx + 1, Content: a[oldIdx]})
	}
	return out
}
