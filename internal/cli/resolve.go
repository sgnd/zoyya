package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sgnd/zoyya/internal/out"
)

// synonyms are plain words people type; each maps to the table's word. They
// are not aliases of retired names. Help and docs use only the official name.
var synonyms = map[string]string{
	"ls": "list", "rm": "remove",
	"rules": "rule", "profiles": "profile", "connections": "connection",
	"requests": "request", "hostlists": "hostlist",
}

// foreignWords are words from other tools that were never zoyya commands.
// Each maps to the one full zoyya command that does the job; it is a hint for
// people who know another tool, not an alias. They are read at the top level only.
var foreignWords = map[string]string{
	"block":   "zoyya rule create --action deny",
	"allow":   "zoyya rule create --action allow",
	"watch":   "zoyya connection list --follow",
	"monitor": "zoyya connection list --follow",
	"log":     "zoyya connection list --follow",
	"pending": "zoyya request list",
	"ask":     "zoyya request list",
}

type node struct {
	kids  map[string]*node
	order []string
	leaf  *Leaf
}

func newNode() *node { return &node{kids: map[string]*node{}} }

// root is the command tree, built once from the table.
var root = buildTree(leaves)

func buildTree(leaves []Leaf) *node {
	r := newNode()
	for i := range leaves {
		n := r
		for _, w := range leaves[i].Path {
			c, ok := n.kids[w]
			if !ok {
				c = newNode()
				n.kids[w] = c
				n.order = append(n.order, w)
			}
			n = c
		}
		n.leaf = &leaves[i]
	}
	return r
}

// child returns the table's word for word, and the node it leads to.
func (n *node) child(word string) (string, *node) {
	if c, ok := n.kids[word]; ok {
		return word, c
	}
	if w, ok := synonyms[word]; ok {
		if c, ok := n.kids[w]; ok {
			return w, c
		}
	}
	return "", nil
}

// zoyya is the command line of a path: "zoyya rule group".
func commandLine(words []string) string {
	return strings.TrimSpace("zoyya " + strings.Join(words, " "))
}

// helpLine is what to run to see the next words of a path.
func helpLine(words []string) string {
	return commandLine(words) + " --help"
}

// editDistance is the number of single-letter edits (insert, delete, change)
// between two words.
func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(rb)]
}

// closest returns at most two of the candidates that are near the typed
// word: one edit away for a word of four letters or fewer, two otherwise,
// nearest first, in table order among equals.
func closest(word string, candidates []string) []string {
	limit := 2
	if len([]rune(word)) <= 4 {
		limit = 1
	}
	type near struct {
		word string
		dist int
	}
	var found []near
	for _, c := range candidates {
		if d := editDistance(word, c); d <= limit {
			found = append(found, near{c, d})
		}
	}
	slices.SortStableFunc(found, func(a, b near) int { return a.dist - b.dist })
	var words []string
	for _, f := range found {
		if len(words) == 2 {
			break
		}
		words = append(words, f.word)
	}
	return words
}

// unknownWord is the usage error for a word that is not in the table. It
// never repeats the word: it may be a secret typed in the wrong place. next
// is the word that was typed; words are the table's words reached so far.
func (n *node) unknownWord(typed string, words []string) *out.Error {
	at := commandLine(words)
	lead := fmt.Sprintf("unknown command: no such word after %q", at)
	if len(words) == 0 {
		if cmd, ok := foreignWords[typed]; ok {
			return out.Usage("%s; choose one of %s", lead, strings.Join(n.order, ", ")).
				WithHint(fmt.Sprintf("there is no `%s` command: use `%s`", typed, cmd)).
				WithSuggestion(cmd)
		}
	}
	near := closest(typed, n.order)
	switch len(near) {
	case 1:
		sug := commandLine(append(slices.Clone(words), near[0]))
		hint := fmt.Sprintf("the closest command is `%s`", sug)
		if n.kids[near[0]].leaf == nil {
			hint = fmt.Sprintf("the closest word is `%s`: run `%s` to see its commands", sug, helpLine(append(slices.Clone(words), near[0])))
		}
		return out.Usage("%s; the closest is %q", lead, sug).WithHint(hint).WithSuggestion(sug)
	case 2:
		a := commandLine(append(slices.Clone(words), near[0]))
		b := commandLine(append(slices.Clone(words), near[1]))
		return out.Usage("%s; the closest are %q and %q", lead, a, b).
			WithHint(fmt.Sprintf("run `%s` to see the commands", helpLine(words)))
	}
	return out.Usage("%s; choose one of %s", lead, strings.Join(n.order, ", ")).
		WithHint(fmt.Sprintf("run `%s` to see the commands", helpLine(words)))
}

// incomplete is the usage error for words that end before a leaf.
func (n *node) incomplete(words []string) *out.Error {
	return out.Usage("incomplete command %q: choose one of %s", commandLine(words), strings.Join(n.order, ", ")).
		WithHint(fmt.Sprintf("run `%s` to see the commands", helpLine(words)))
}
