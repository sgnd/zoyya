package managed

import (
	"net/url"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/sgnd/zoyya/internal/out"
)

// Place is where a new policy comes from: a file directly in the machine's
// policy folder, or an https URL. Once linked, the held policy lives in the
// managed state; a place only offers the next one.
type Place string

// Folder is the machine's policy folder below the config folder. Only root
// writes there; a person's own folders are never a policy place.
const Folder = "managed"

// maxPlaceBytes bounds the text of a place.
const maxPlaceBytes = 2048

const hintPlace = "give a file in the machine's policy folder, or an https URL"

// ParsePlace checks the text of --policy, or of the place in an enrol file.
// folder is the machine's policy folder (the config folder joined with
// Folder). A URL must be https, with a host and no user or password in it;
// a path must name a file directly in folder.
func ParsePlace(s, folder string) (Place, error) {
	if s == "" || len(s) > maxPlaceBytes || strings.ContainsFunc(s, unicode.IsControl) {
		return "", out.Errf(out.CodeUsage, hintPlace, "the policy place is empty, too long, or holds a control character")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		switch {
		case err != nil:
			return "", out.Errf(out.CodeUsage, hintPlace, "the policy place is not a URL")
		case u.Scheme != "https":
			return "", out.Errf(out.CodeUsage, hintPlace, "the policy URL must use https, not %.10q", u.Scheme)
		case u.Host == "" || u.Hostname() == "":
			return "", out.Errf(out.CodeUsage, hintPlace, "the policy URL has no host")
		case u.User != nil:
			return "", out.Errf(out.CodeUsage, hintPlace, "the policy URL must not hold a user or password")
		case u.Fragment != "":
			return "", out.Errf(out.CodeUsage, hintPlace, "the policy URL must not end in a #fragment")
		}
		return Place(s), nil
	}
	if !filepath.IsAbs(s) || filepath.Clean(s) != s || filepath.Dir(s) != filepath.Clean(folder) {
		return "", out.Errf(out.CodeUsage, hintPlace, "a policy file must be directly in %s", folder)
	}
	return Place(s), nil
}

// IsURL reports whether p is a URL; otherwise it is a file.
func (p Place) IsURL() bool { return strings.HasPrefix(string(p), "https://") }

const hintUnreachable = "the held policy stays in force; run `zoyya service management status` to see the last fetch"

// Unreachable is the MANAGED_UNREACHABLE of a place that gave no file.
func Unreachable(format string, a ...any) *out.Error {
	return out.Errf(out.ManagedUnreachable, hintUnreachable, format, a...)
}
