// Package ci tests the scripts the GitHub workflows run.
package ci

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const sentence = "I have read the CLA Document and I hereby sign the CLA"

// person is a commit author or one a Co-authored-by trailer names. An empty
// login is an email of no GitHub account.
type person struct{ login, email string }

// commit is one commit of a pull request.
type commit struct {
	author   person
	trailers []person
}

// comment is one comment on the pull request.
type comment struct{ login, body string }

// pull is a pull request as the check sees it.
type pull struct {
	opener, body string
	commits      []commit
	comments     []comment
}

// by is a commit by login, with the people its trailers name.
func by(login string, trailers ...person) commit {
	return commit{author: account(login), trailers: trailers}
}

func account(login string) person { return person{login, login + "@example.com"} }

var assistant = person{"claude", "noreply@anthropic.com"}

// claScript returns the run block of the CLA workflow's check step.
func claScript(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "cla.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	in := false
	indent := ""
	for _, l := range strings.Split(string(b), "\n") {
		if !in {
			if strings.TrimSpace(l) == "run: |" {
				in = true
				indent = l[:strings.Index(l, "run")] + "  "
			}
			continue
		}
		if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, indent) {
			break
		}
		out = append(out, strings.TrimPrefix(l, indent))
	}
	if len(out) == 0 {
		t.Fatal("no run block in cla.yml")
	}
	return strings.Join(out, "\n")
}

// fakeGh answers the two API calls of the check from files beside it and
// runs the caller's own --jq filter over them, as gh does.
const fakeGh = `#!/bin/sh
dir=$(dirname "$0")
case "$2" in
graphql) file=$dir/commits.json ;;
*/comments) file=$dir/comments.json ;;
*) echo "unexpected call: $*" >&2; exit 1 ;;
esac
while [ "$1" != --jq ]; do shift; done
exec jq -r "$2" "$file"
`

// passes runs the check on p and tells whether it passed.
func passes(t *testing.T, p pull) bool {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	if _, err := exec.LookPath("jq"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("no jq, and CI must run this test")
		}
		t.Skip("no jq")
	}
	type m = map[string]any
	user := func(p person) any {
		if p.login == "" {
			return nil
		}
		return m{"login": p.login}
	}
	nodes := []any{}
	for _, c := range p.commits {
		// GitHub lists the author first, then the trailers.
		all := []any{}
		for _, a := range append([]person{c.author}, c.trailers...) {
			all = append(all, m{"email": a.email, "user": user(a)})
		}
		nodes = append(nodes, m{"commit": m{"author": m{"user": user(c.author)}, "authors": m{"nodes": all}}})
	}
	comments := []any{}
	for _, c := range p.comments {
		comments = append(comments, m{"body": c.body, "user": m{"login": c.login}})
	}
	bin := t.TempDir()
	for name, v := range map[string]any{
		"commits.json":  m{"data": m{"repository": m{"pullRequest": m{"commits": m{"nodes": nodes}}}}},
		"comments.json": comments,
	} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bin, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(fakeGh), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-e", "-c", claScript(t))
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"),
		"AUTHOR="+p.opener, "BODY="+p.body, "REPO=o/r", "PR=7", "GH_TOKEN=fake")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	// A refusal names who has not signed; any other failure is the script's.
	if err != nil && !strings.Contains(string(out), "::error::") {
		t.Fatalf("the check broke: %v\n%s", err, out)
	}
	return err == nil
}

// The untouched template must not pass.
func TestTemplateAloneDoesNotSign(t *testing.T) {
	tpl, err := os.ReadFile(filepath.Join("..", "..", ".github", "pull_request_template.md"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(tpl), sentence) {
		t.Fatal("the template holds the CLA sentence, so an untouched template signs")
	}
	if passes(t, pull{opener: "alice", body: string(tpl), commits: []commit{by("alice")}}) {
		t.Fatal("an untouched template passed the check")
	}
}

func TestWhoMustSign(t *testing.T) {
	signed := "Fixes a typo.\n\n" + sentence + "\n"
	for _, c := range []struct {
		name string
		p    pull
		want bool
	}{
		{"the opener signed", pull{opener: "alice", body: signed, commits: []commit{by("alice")}}, true},
		{"the opener signed, with CRLF lines", pull{opener: "alice", body: "Hi\r\n" + sentence + "\r\n", commits: []commit{by("alice")}}, true},
		{"the opener did not sign", pull{opener: "alice", body: "Fixes a typo.", commits: []commit{by("alice")}}, false},
		{"a changed sentence", pull{opener: "alice", body: "I have not read the CLA Document and I hereby sign the CLA", commits: []commit{by("alice")}}, false},

		{"a second author who did not sign", pull{opener: "alice", body: signed, commits: []commit{by("alice"), by("bob")}}, false},
		{"a second author who signed", pull{opener: "alice", body: signed, commits: []commit{by("alice"), by("bob")},
			comments: []comment{{"bob", sentence}}}, true},
		{"the opener signs for the second author", pull{opener: "alice", body: signed + "@bob " + sentence + "\n",
			commits: []commit{by("alice"), by("bob")}, comments: []comment{{"alice", sentence}}}, false},
		{"an author with no account", pull{opener: "alice", body: signed, commits: []commit{by("alice"), {author: person{"", "x@example.com"}}}}, false},

		{"a comment that quotes the sentence", pull{opener: "alice", body: signed, commits: []commit{by("bob")},
			comments: []comment{{"bob", "> " + sentence + "\n\nWhat does this mean?"}}}, false},
		{"a comment with the sentence inside other words", pull{opener: "alice", body: signed, commits: []commit{by("bob")},
			comments: []comment{{"bob", "Must I write \"" + sentence + "\" here?"}}}, false},
		{"a comment with the sentence on its own line, CRLF", pull{opener: "alice", body: signed, commits: []commit{by("bob")},
			comments: []comment{{"bob", "Done.\r\n" + sentence + "\r\nThanks"}}}, true},

		{"the maintainer's own", pull{opener: "sgnd", commits: []commit{by("sgnd", assistant)}}, true},
		{"the assistant's address in capitals", pull{opener: "sgnd", commits: []commit{by("sgnd", person{"claude", strings.ToUpper(assistant.email)})}}, true},
		{"the maintainer and dependabot", pull{opener: "sgnd", commits: []commit{by("dependabot[bot]"), by("sgnd")}}, true},
		{"an unsigned author behind an exempt opener", pull{opener: "sgnd", commits: []commit{by("sgnd"), by("carol")}}, false},
		{"the assistant's address as the author of a commit", pull{opener: "sgnd", commits: []commit{{author: assistant}}}, false},

		{"a credited contributor who did not sign", pull{opener: "sgnd", commits: []commit{by("sgnd", account("carol"), assistant)}}, false},
		{"a credited contributor who signed", pull{opener: "sgnd", commits: []commit{by("sgnd", account("carol"), assistant)},
			comments: []comment{{"carol", sentence}}}, true},
		{"the maintainer signs for the contributor", pull{opener: "sgnd", body: sentence, commits: []commit{by("sgnd", account("carol"))},
			comments: []comment{{"sgnd", sentence}}}, false},
		{"a credited contributor with no account", pull{opener: "sgnd", commits: []commit{by("sgnd", person{"", "x@example.com"})}}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := passes(t, c.p); got != c.want {
				t.Errorf("passed = %v, want %v", got, c.want)
			}
		})
	}
}
