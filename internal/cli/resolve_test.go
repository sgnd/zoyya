package cli

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestResolve(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		wantPath    string
		wantNames   []string
		wantFlags   map[string]string
		wantCommand []string
	}{
		{"built-in", []string{"status"}, "status", nil, nil, nil},
		{"noun and verb", []string{"rule", "list", "--kind", "user"}, "rule list", nil, map[string]string{"kind": "user"}, nil},
		{"area", []string{"connection", "capture", "start", "Spotify"}, "connection capture start", []string{"Spotify"}, nil, nil},
		{"group of rules", []string{"rule", "group", "create", "streaming"}, "rule group create", []string{"streaming"}, nil, nil},
		{"kinds with their own verbs", []string{"agent", "skill", "install"}, "agent skill install", nil, nil, nil},
		{"name after the command", []string{"rule", "show", "12"}, "rule show", []string{"12"}, nil, nil},
		{"run keeps its words after --", []string{"run", "--allow", "github.com", "--", "npm", "install", "--yes"}, "run",
			nil, map[string]string{"allow": "github.com"}, []string{"npm", "install", "--yes"}},
		{"flag first", []string{"-o", "json", "rule", "list"}, "rule list", nil, nil, nil},
		{"ls is list", []string{"rule", "ls"}, "rule list", nil, nil, nil},
		{"rm is remove", []string{"profile", "rm", "office"}, "profile remove", []string{"office"}, nil, nil},
		{"plural noun", []string{"rules", "list"}, "rule list", nil, nil, nil},
		{"plural noun and ls", []string{"profiles", "ls"}, "profile list", nil, nil, nil},
		{"plural connections", []string{"connections", "ls"}, "connection list", nil, nil, nil},
		{"plural requests", []string{"requests", "ls"}, "request list", nil, nil, nil},
		{"plural hostlists", []string{"hostlists", "ls"}, "hostlist list", nil, nil, nil},
		{"synonym inside an area", []string{"rule", "group", "ls"}, "rule group list", nil, nil, nil},
		{"short flags and = values by their names", []string{"rule", "edit", "12", "--off=false", "--port=443", "-y"}, "rule edit",
			[]string{"12"}, map[string]string{"off": "false", "port": "443", "yes": "true"}, nil},
		{"a switch alone is true", []string{"rule", "edit", "12", "--off"}, "rule edit", []string{"12"}, map[string]string{"off": "true"}, nil},
		{"a value that starts with a dash", []string{"rule", "create", "--note", "-h"}, "rule create", nil, map[string]string{"note": "-h"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := root.scan(tt.args)
			if s.err != nil || s.leaf == nil {
				t.Fatalf("scan(%v) = %+v", tt.args, s.err)
			}
			if s.leaf.Command() != tt.wantPath {
				t.Errorf("leaf = %q, want %q", s.leaf.Command(), tt.wantPath)
			}
			if !slices.Equal(s.in.names, tt.wantNames) {
				t.Errorf("names = %q, want %q", s.in.names, tt.wantNames)
			}
			if !maps.Equal(s.in.flags, tt.wantFlags) {
				t.Errorf("flags = %v, want %v", s.in.flags, tt.wantFlags)
			}
			if !slices.Equal(s.in.command, tt.wantCommand) {
				t.Errorf("command = %q, want %q", s.in.command, tt.wantCommand)
			}
		})
	}
}

// Synonyms are plain words, not aliases of retired names: only the ones the
// spec names exist, and docs use the official words.
func TestOnlyThePlainSynonymsExist(t *testing.T) {
	want := map[string]string{
		"ls": "list", "rm": "remove",
		"rules": "rule", "profiles": "profile", "connections": "connection",
		"requests": "request", "hostlists": "hostlist",
	}
	if len(synonyms) != len(want) {
		t.Errorf("synonyms = %v, want %v", synonyms, want)
	}
	for k, v := range want {
		if synonyms[k] != v {
			t.Errorf("synonym %q = %q, want %q", k, synonyms[k], v)
		}
	}
	for k, v := range synonyms {
		if _, ok := root.kids[k]; ok {
			t.Errorf("synonym %q is also a command", k)
		}
		if k == v {
			t.Errorf("synonym %q maps to itself", k)
		}
	}
}

func TestResolveErrors(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantText string
	}{
		{"unknown word", []string{"nope"}, `unknown command: no such word after "zoyya"`},
		{"unknown inside a noun", []string{"rule", "frobnicate"}, `unknown command: no such word after "zoyya rule"`},
		{"unknown inside an area", []string{"rule", "group", "frobnicate"}, `unknown command: no such word after "zoyya rule group"`},
		{"retired word", []string{"connection", "traffic", "show"}, `unknown command: no such word after "zoyya connection traffic"`},
		{"noun alone", []string{"rule"}, "incomplete command"},
		{"area alone", []string{"rule", "group"}, "incomplete command"},
		{"kinds alone", []string{"agent"}, "incomplete command"},
		{"only a flag", []string{"--yes"}, "incomplete command"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := root.scan(tt.args)
			if s.err == nil {
				t.Fatalf("scan(%v) = no error", tt.args)
			}
			if s.err.Exit != 2 || s.err.Code != "USAGE" {
				t.Errorf("error = %s exit %d, want USAGE exit 2", s.err.Code, s.err.Exit)
			}
			if !strings.Contains(s.err.Message, tt.wantText) {
				t.Errorf("message = %q, want it to contain %q", s.err.Message, tt.wantText)
			}
		})
	}
}

// A foreign word maps to one full zoyya command in the hint. These words
// were never zoyya commands: it is a hint, not an alias.
func TestForeignWordsGiveOneCommandInTheHint(t *testing.T) {
	want := map[string]string{
		"block":   "zoyya rule create --action deny",
		"allow":   "zoyya rule create --action allow",
		"watch":   "zoyya connection list --follow",
		"monitor": "zoyya connection list --follow",
		"log":     "zoyya connection list --follow",
		"pending": "zoyya request list",
		"ask":     "zoyya request list",
	}
	if len(foreignWords) != len(want) {
		t.Errorf("foreignWords has %d rows, want %d", len(foreignWords), len(want))
	}
	for word, cmd := range want {
		s := root.scan([]string{word})
		if s.err == nil || s.leaf != nil {
			t.Errorf("%q must be an error, not a command: %+v", word, s)
			continue
		}
		if s.err.Code != "USAGE" || s.err.Exit != 2 {
			t.Errorf("%q: %s exit %d", word, s.err.Code, s.err.Exit)
		}
		if !strings.Contains(s.err.Hint, "`"+cmd+"`") {
			t.Errorf("%q: hint %q does not name `%s`", word, s.err.Hint, cmd)
		}
		if s.err.Suggestion != cmd {
			t.Errorf("%q: suggestion = %q, want %q", word, s.err.Suggestion, cmd)
		}
		// The command it names is a real one.
		fields := strings.Fields(cmd)[1:]
		if p := root.scan(fields); p.err != nil || p.leaf == nil {
			t.Errorf("%q: the command in the hint does not parse: %v", word, p.err)
		}
	}
}

// The foreign words are for the top level only: `request allow` is a command.
func TestForeignWordsAreTopLevelOnly(t *testing.T) {
	s := root.scan([]string{"request", "allow", "1"})
	if s.err != nil || s.leaf == nil || s.leaf.Command() != "request allow" {
		t.Fatalf("request allow = %+v", s)
	}
	s = root.scan([]string{"rule", "block"})
	if s.err == nil || strings.Contains(s.err.Hint, "rule create --action deny") {
		t.Errorf("rule block: %+v", s.err)
	}
}

func TestEditDistance(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"", "", 0}, {"rule", "rule", 0}, {"rul", "rule", 1}, {"rulez", "rule", 1},
		{"lsit", "list", 2}, {"kitten", "sitting", 3}, {"", "abc", 3}, {"abc", "", 3},
		{"stat", "start", 1}, {"status", "stats", 1},
	}
	for _, tt := range tests {
		if got := editDistance(tt.a, tt.b); got != tt.want {
			t.Errorf("editDistance(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

// A word of four letters or fewer may be one edit away, a longer word two;
// at most two suggestions; the hint names a command only when there is one.
func TestDidYouMean(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		suggestion string // the one suggestion; empty when there is none or two
		inMessage  []string
		hintHas    string
	}{
		{"a letter wrong at the top", []string{"ruls", "list"}, "zoyya rule", nil, "`zoyya rule --help`"},
		{"two near top names", []string{"rul", "list"}, "", []string{"zoyya rule", "zoyya run"}, "`zoyya --help`"},
		{"a typo in a verb", []string{"rule", "lst"}, "zoyya rule list", nil, "`zoyya rule list`"},
		{"two edits in a long word", []string{"servcie", "start"}, "zoyya service", nil, "`zoyya service --help`"},
		{"a transposition", []string{"service", "star"}, "zoyya service start", nil, "`zoyya service start`"},
		{"inside an area", []string{"rule", "group", "creat", "x"}, "zoyya rule group create", nil, "`zoyya rule group create`"},
		{"two near words", []string{"config", "et"}, "", []string{"zoyya config get", "zoyya config set"}, "`zoyya config --help`"},
		{"nothing near", []string{"rule", "zzzzzz"}, "", nil, "`zoyya rule --help`"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := root.scan(tt.args)
			if s.err == nil {
				t.Fatalf("scan(%v) = no error", tt.args)
			}
			if s.err.Suggestion != tt.suggestion {
				t.Errorf("suggestion = %q, want %q (message %q)", s.err.Suggestion, tt.suggestion, s.err.Message)
			}
			for _, w := range tt.inMessage {
				if !strings.Contains(s.err.Message, w) {
					t.Errorf("message %q lacks %q", s.err.Message, w)
				}
			}
			if tt.hintHas != "" && !strings.Contains(s.err.Hint, tt.hintHas) {
				t.Errorf("hint = %q, want it to contain %q", s.err.Hint, tt.hintHas)
			}
			if strings.HasSuffix(strings.TrimSpace(s.err.Hint), "?") {
				t.Errorf("hint is a question: %q", s.err.Hint)
			}
		})
	}
}

// A synonym is tried before the distance: `ls` is never a typo.
func TestSynonymWinsOverDistance(t *testing.T) {
	if s := root.scan([]string{"rule", "ls"}); s.err != nil || s.leaf.Command() != "rule list" {
		t.Fatalf("rule ls = %+v", s)
	}
}

// The words zoyya reached are the table's, also on an error.
func TestWordsReachedAreTheTablesOnAnError(t *testing.T) {
	s := root.scan([]string{"rules", "group", "frobnicate"})
	if s.err == nil {
		t.Fatal("no error")
	}
	if got := strings.Join(s.words, " "); got != "rule group" {
		t.Errorf("words = %q, want %q", got, "rule group")
	}
}
