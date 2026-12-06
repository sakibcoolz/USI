package static

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

var (
	// inlineLink matches [text](target) and ![alt](target); the target ends
	// at the first space (an optional title follows) or closing parenthesis.
	inlineLink = regexp.MustCompile(`!?\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)`)
	// referenceLink matches a reference definition: [label]: target.
	referenceLink = regexp.MustCompile(`^\s{0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+.*)?$`)
	inlineCode    = regexp.MustCompile("`[^`]*`")
	headingLink   = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
	atxHeading    = regexp.MustCompile(`^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$`)
)

// skippedDirs are generated or third-party trees, not project documentation.
var skippedDirs = map[string]bool{".git": true, "graphify-out": true, "node_modules": true}

// TestDocumentationLinksResolve checks every relative link in the project's
// Markdown files: the target file or directory must exist and, for a link
// to a Markdown heading, the #anchor must match one, using GitHub's heading
// slugs. External links (http, https, mailto) are out of scope. Phase 8
// requires every documentation link to be verified.
func TestDocumentationLinksResolve(t *testing.T) {
	root := filepath.Join("..", "..")
	anchors := map[string]map[string]bool{}
	files := 0
	links := 0

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && skippedDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.EqualFold(filepath.Ext(path), ".md") {
			return nil
		}
		files++
		targets, err := markdownLinks(path)
		if err != nil {
			return err
		}
		for _, l := range targets {
			links++
			if msg := checkLink(path, l.target, anchors); msg != "" {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s:%d: link %q: %s", rel, l.line, l.target, msg)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 30 || links < 100 {
		t.Fatalf("checked %d links in %d Markdown files; the walk is not reaching the documentation", links, files)
	}
}

type link struct {
	target string
	line   int
}

// markdownLinks returns the link targets of a Markdown file, ignoring
// fenced code blocks and inline code spans.
func markdownLinks(path string) ([]link, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []link
	fence := ""
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		n++
		line := sc.Text()
		var inCode bool
		if fence, inCode = trackFence(fence, line); inCode {
			continue
		}
		line = inlineCode.ReplaceAllString(line, "")
		for _, m := range inlineLink.FindAllStringSubmatch(line, -1) {
			out = append(out, link{target: m[1], line: n})
		}
		if m := referenceLink.FindStringSubmatch(line); m != nil {
			out = append(out, link{target: m[1], line: n})
		}
	}
	return out, sc.Err()
}

// trackFence follows fenced code blocks line by line. fence is the marker
// of the open block, or "". It returns the new state and whether line is
// part of a code block (including its opening and closing fences).
func trackFence(fence, line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	marker := fenceMarker(trimmed)
	switch {
	case fence == "" && marker != "":
		return marker, true
	case fence == "":
		return "", false
	case strings.HasPrefix(trimmed, fence) && strings.TrimLeft(trimmed, fence[:1]) == "":
		return "", true
	default:
		return fence, true
	}
}

// fenceMarker returns the run of backticks or tildes that opens a fenced
// code block, or "" when the line does not start one.
func fenceMarker(trimmed string) string {
	for _, c := range []string{"`", "~"} {
		if strings.HasPrefix(trimmed, c+c+c) {
			return strings.Repeat(c, len(trimmed)-len(strings.TrimLeft(trimmed, c)))
		}
	}
	return ""
}

// checkLink resolves target relative to the Markdown file that contains
// it, and returns a description of the problem, or "" when it resolves.
func checkLink(from, target string, anchors map[string]map[string]bool) string {
	lower := strings.ToLower(target)
	for _, scheme := range []string{"http://", "https://", "mailto:"} {
		if strings.HasPrefix(lower, scheme) {
			return ""
		}
	}
	if strings.Contains(target, "://") {
		return "unsupported scheme"
	}

	file, anchor, _ := strings.Cut(target, "#")
	dest := from
	if file != "" {
		if strings.HasPrefix(file, "/") {
			return "absolute paths do not resolve on GitHub or in a checkout; use a relative path"
		}
		dest = filepath.Join(filepath.Dir(from), filepath.FromSlash(file))
		if _, err := os.Stat(dest); err != nil {
			return "target does not exist"
		}
	}
	if anchor == "" || !strings.EqualFold(filepath.Ext(dest), ".md") {
		return ""
	}

	set, ok := anchors[dest]
	if !ok {
		var err error
		if set, err = headingAnchors(dest); err != nil {
			return err.Error()
		}
		anchors[dest] = set
	}
	if !set[anchor] {
		return "no heading with this anchor in " + filepath.Base(dest)
	}
	return ""
}

// headingAnchors returns the GitHub anchors of a Markdown file's ATX
// headings, numbering repeated slugs -1, -2 and so on as GitHub does.
func headingAnchors(path string) (map[string]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	set := map[string]bool{}
	seen := map[string]int{}
	fence := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var inCode bool
		if fence, inCode = trackFence(fence, sc.Text()); inCode {
			continue
		}
		m := atxHeading.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		slug := githubSlug(m[2])
		if n := seen[slug]; n > 0 {
			set[slug+"-"+strconv.Itoa(n)] = true
		} else {
			set[slug] = true
		}
		seen[slug]++
	}
	return set, sc.Err()
}

// githubSlug lowercases a heading, keeps letters, digits, spaces, hyphens
// and underscores, and turns each space into a hyphen.
func githubSlug(heading string) string {
	heading = headingLink.ReplaceAllString(heading, "$1")
	var b strings.Builder
	for _, r := range strings.ToLower(heading) {
		switch {
		case r == ' ':
			b.WriteRune('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

// TestDocumentationLinkChecker checks the checker itself on a fixture, so a
// regression in it cannot pass silently.
func TestDocumentationLinkChecker(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("target.md", "# Quick start\n## Rate limits behind a proxy\n## `make test` and checks\n## Repeat\n## Repeat\n```\n# Not a heading\n```\n")
	src := write("source.md", strings.Join([]string{
		"[ok](target.md#quick-start) [ok](target.md#rate-limits-behind-a-proxy)",
		"[ok](target.md#make-test-and-checks) [ok](target.md#repeat-1) [ok](https://example.com/x)",
		"[ok](#self) `[ignored](missing.md)`",
		"```sh",
		"[ignored](missing.md)",
		"```",
		"[bad](missing.md) [bad](target.md#not-a-heading) [bad](target.md#repeat-2) [bad](/etc/passwd)",
		"[ref]: target.md#nope",
		"# Self",
	}, "\n"))

	links, err := markdownLinks(src)
	if err != nil {
		t.Fatal(err)
	}
	var failed []string
	for _, l := range links {
		if checkLink(src, l.target, map[string]map[string]bool{}) != "" {
			failed = append(failed, l.target)
		}
	}
	want := []string{"missing.md", "target.md#not-a-heading", "target.md#repeat-2", "/etc/passwd", "target.md#nope"}
	if strings.Join(failed, " ") != strings.Join(want, " ") {
		t.Fatalf("failing links = %q, want %q (of %d links)", failed, want, len(links))
	}
}
