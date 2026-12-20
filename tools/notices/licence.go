package main

import (
	"embed"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	idUnknown      = "unknown"       // a licence file whose text matches no known licence
	idNone         = "none"          // a module with no licence file
	idPublicDomain = "public-domain" // only from a reviewed file, see reviewed.go
)

// The known licence texts. In a template, {{any}} stands for up to eight
// words (a holder's name, with no term words), {{num}} for an optional clause number or letter,
// {{a|b}} for one of the given wordings, and {{opt}} ... {{/opt}} for a part
// that may be left out.
//
//go:embed licences/*.txt
var licenceFS embed.FS

type licenceTemplate struct {
	id string
	re *regexp.Regexp
}

var templates = mustLoadTemplates()

func mustLoadTemplates() []licenceTemplate {
	entries, err := licenceFS.ReadDir("licences")
	if err != nil {
		panic(err)
	}
	var out []licenceTemplate
	for _, e := range entries {
		b, err := licenceFS.ReadFile("licences/" + e.Name())
		if err != nil {
			panic(err)
		}
		re, err := compileTemplate(string(b))
		if err != nil {
			panic(fmt.Sprintf("licence template %s: %v", e.Name(), err))
		}
		out = append(out, licenceTemplate{id: strings.TrimSuffix(e.Name(), path.Ext(e.Name())), re: re})
	}
	return out
}

func compileTemplate(text string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("^")
	words := func(s string) string {
		var w strings.Builder
		for _, f := range strings.Fields(normalise(s)) {
			w.WriteString(regexp.QuoteMeta(f) + " ")
		}
		return w.String()
	}
	depth := 0
	rest := text
	for {
		i := strings.Index(rest, "{{")
		if i < 0 {
			b.WriteString(words(rest))
			break
		}
		b.WriteString(words(rest[:i]))
		j := strings.Index(rest[i:], "}}")
		if j < 0 {
			return nil, errors.New("marker not closed")
		}
		marker := rest[i+2 : i+j]
		rest = rest[i+j+2:]
		switch marker {
		case "any":
			b.WriteString(`((?:[a-z0-9]+ ){0,8}?)`)
		case "num":
			b.WriteString(`(?:(?:[0-9]+|[a-z]) )?`)
		case "opt":
			depth++
			b.WriteString("(?:")
		case "/opt":
			if depth == 0 {
				return nil, errors.New("{{/opt}} without {{opt}}")
			}
			depth--
			b.WriteString(")?")
		default:
			alts := strings.Split(marker, "|")
			if len(alts) < 2 {
				return nil, errors.New("unknown marker")
			}
			for k, a := range alts {
				alts[k] = words(a)
			}
			b.WriteString("(?:" + strings.Join(alts, "|") + ")")
		}
	}
	if depth != 0 {
		return nil, errors.New("{{opt}} not closed")
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

// normalise lowers the text and turns every run of characters that are not
// letters or digits into one space. Letters of every script count, so text
// in any language stays in the match, so layout, punctuation and line
// breaks do not count.
func normalise(s string) string {
	var b strings.Builder
	space := false
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			if space && b.Len() > 0 {
				b.WriteByte(' ')
			}
			space = false
			b.WriteRune(r)
			continue
		}
		space = true
	}
	return b.String()
}

// Titles a licence file may start with before the licence text. Only these
// are skipped, so no other words can stand in front of a permissive text.
var titles = []string{
	"license", "licence",
	"mit license", "mit licence", "mit license expat", "mit licence expat", "the mit license", "the mit license mit", "mit license mit",
	"isc license", "the isc license", "isc license isc",
	"bsd license", "the bsd license", "new bsd license", "simplified bsd license",
	"bsd 2 clause license", "the bsd 2 clause license", "2 clause bsd license", "the 2 clause bsd license",
	"bsd 3 clause license", "the bsd 3 clause license", "3 clause bsd license", "the 3 clause bsd license",
}

// A plain copyright line has one allowed shape: "Copyright", "(c)" or the
// sign, years, a holder of at most eight words in Latin letters, and an
// optional "All rights reserved.". A full stop may only end an initial, a
// known abbreviation or the name itself, so no sentence can follow it. A
// comma may only stand between the words of the name before Inc, Ltd, LLC
// or "and", so no clause can follow it either.
const (
	holderWord = `(?:[\p{Latin}0-9&'+/-]+|\([\p{Latin}0-9 ]*\)|<[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+>|\p{Lu}\.|(?:Inc|Ltd|Co|Corp|LLC|GmbH|AG|SA|BV|Jr|Sr|Pty|PLC)\.)`
	holderNext = `(?:\s+` + holderWord + `|,\s+(?:Inc|Ltd|LLC)\.?|,\s+and)`
)

var strictCopyright = regexp.MustCompile(`^(?:[Cc]opyright|COPYRIGHT|\([Cc]\)|©)(?:\s*(?:\([Cc]\)|©))?` +
	`\s+[0-9]{4}(?:\s*[-,]\s*(?:[0-9]{4})?)*,?` +
	`\s+(` + holderWord + holderNext + `{0,7})\.?` +
	`(?:\s+All rights reserved\.?)?$`)

// Words that never stand in a template slot or a holder's name, on top of
// their shapes.
var termWords = []string{
	"license", "licence", "licensed", "licenced", "licenses", "licences",
	"gpl", "agpl", "lgpl", "mpl", "gnu", "sspl", "busl",
	"permission", "permitted", "commercial", "commercially",
	"use", "used", "not", "only", "except", "unless", "terms", "conditions",
	"may", "must", "restricted", "restriction", "prohibited",
	"noncommercial", "forbidden", "sell", "resale", "personal", "evaluation",
}

func hasTermWord(s string) bool {
	for _, w := range strings.Fields(normalise(s)) {
		if slices.Contains(termWords, w) {
			return true
		}
	}
	return false
}

// A line with no year is a copyright line only when it carries the (c) or
// © sign and its holder starts with a capital letter or an address, so
// that no sentence of a licence passes for one.
var strictCopyrightNoYear = regexp.MustCompile(`^(?:[Cc]opyright|COPYRIGHT)\s*(?:\([Cc]\)|©)` +
	`\s+(` + holderWord + holderNext + `{0,7})\.?` +
	`(?:\s+All rights reserved\.?)?$`)

func isStrictCopyright(line string) bool {
	line = strings.TrimSpace(line)
	if m := strictCopyright.FindStringSubmatch(line); m != nil && !hasTermWord(m[1]) {
		return true
	}
	m := strictCopyrightNoYear.FindStringSubmatch(line)
	if m == nil || hasTermWord(m[1]) {
		return false
	}
	first, _ := utf8.DecodeRuneInString(m[1])
	return unicode.IsUpper(first) || first == '<'
}

// body drops the leading blank, title and copyright lines of a licence file.
func body(text string) string {
	lines := strings.Split(text, "\n")
	i := 0
	for ; i < len(lines); i++ {
		n := normalise(lines[i])
		if n == "" || slices.Contains(titles, n) || isStrictCopyright(lines[i]) || n == "all rights reserved" {
			continue
		}
		break
	}
	lines = lines[i:]
	for len(lines) > 0 && (strings.TrimSpace(lines[len(lines)-1]) == "" || trailerURL.MatchString(strings.TrimSpace(lines[len(lines)-1]))) {
		lines = lines[:len(lines)-1]
	}
	return strings.Join(lines, "\n")
}

// A permissive text may end with one line that only points to the licence
// at opensource.org. No other trailing line is skipped.
var trailerURL = regexp.MustCompile(`^<?https?://(?:www\.)?opensource\.org/licenses?/[A-Za-z0-9._-]+>?$`)

// Licences that are never allowed, found by their name in the text. They are
// only named in the failure; any text that matches no known licence fails too.
// GPL comes last because the others name it in their own text.
var denied = []struct{ phrase, id string }{
	{"gnu affero general public license", "AGPL"},
	{"gnu lesser general public license", "LGPL"},
	{"gnu library general public license", "LGPL"},
	{"mozilla public license", "MPL"},
	{"server side public license", "SSPL"},
	{"business source license", "BUSL"},
	{"eclipse public license", "EPL"},
	{"common development and distribution license", "CDDL"},
	{"gnu general public license", "GPL"},
}

// detect returns the licence id of a licence file's text: a denied id when
// the text names one anywhere, else one of the known templates when the whole
// text matches it, and idUnknown otherwise. It never guesses from part of a text.
func detect(text []byte) string {
	if id := deniedIn(text); id != "" {
		return id
	}
	b := normalise(body(string(text)))
	if b == "" {
		return idUnknown
	}
	for _, t := range templates {
		m := t.re.FindStringSubmatch(b + " ")
		if m != nil && !slices.ContainsFunc(m[1:], hasTermWord) {
			return t.id
		}
	}
	return idUnknown
}

// deniedIn returns the id of the first denied licence the text names
// anywhere, or "" when it names none. It reads licence and NOTICE files.
func deniedIn(text []byte) string {
	all := normalise(string(text))
	for _, d := range denied {
		if strings.Contains(all, d.phrase) {
			return d.id
		}
	}
	return ""
}
