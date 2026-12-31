package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sgnd/zoyya/internal/out"
)

// input is what the scan made of the words after the command. The handler
// and the tier check read these values, never the raw words, so they cannot
// read a flag two different ways.
type input struct {
	names   []string          // the NAME words
	flags   map[string]string // each flag of the command by its name; "true" or "false" for a switch
	command []string          // the program command after "--", without the "--"
}

// scanned is what one pass over the arguments found.
type scanned struct {
	format     string // the output asked for with -o: "", "json" or "text"
	help       bool   // --help or -h as a flag of its own
	leaf       *Leaf  // the command, when the words reach one
	at         *node  // where the words stopped
	words      []string
	in         input
	seen       map[string]bool // every flag read so far, -o and -h included
	err        *out.Error
	wordErr    bool // err is a word that is not in the table: help does not hide it
	bare       bool // no command word and no other flag: zoyya alone, or only -o
	incomplete bool // err is words that end before a leaf
}

// scan reads args once. Words walk the command table until a leaf. Flags are
// read after that, against the flags of the command: -o and -h are read
// anywhere before "--"; after "--" every word belongs to the program command.
// A flag may be given once, and "--" is never the value of a flag.
// An unknown word or flag is never repeated in an error: it may be a secret
// typed in the wrong place.
func (n *node) scan(args []string) scanned {
	s := scanned{at: n, bare: true, seen: map[string]bool{}}
	setErr := func(e *out.Error) {
		if s.err == nil {
			s.err = e
		}
	}
	i := 0

	// Words, up to a leaf.
	stopped := false
	for i < len(args) && s.leaf == nil && !stopped {
		a := args[i]
		switch {
		case a == "--":
			// Words after "--" belong to a program command, and no command
			// has been named yet: this is not zoyya alone.
			s.bare = false
			stopped = true
		case isGlobalFlag(a):
			used, err := s.global(args, i)
			if err != nil {
				setErr(err)
			}
			i += used
		case strings.HasPrefix(a, "-") && len(a) > 1:
			s.bare = false
			stopped = true
		default:
			s.bare = false
			w, c := s.at.child(a)
			if c == nil {
				setErr(s.at.unknownWord(a, s.words))
				s.wordErr = true
				stopped = true
				break
			}
			s.words = append(s.words, w)
			s.at = c
			s.leaf = c.leaf
			i++
		}
	}

	if s.leaf == nil {
		// No command: still read -o and -h from what is left, so the error
		// is printed the way the caller asked, and --help is answered.
		for i < len(args) && args[i] != "--" {
			if isGlobalFlag(args[i]) {
				used, err := s.global(args, i)
				if err != nil && s.err == nil {
					setErr(err)
				}
				i += used
				continue
			}
			i++
		}
		if s.err == nil {
			setErr(s.at.incomplete(s.words))
			s.incomplete = true
		}
		return s
	}

	// Flags and names of the command.
	for i < len(args) {
		a := args[i]
		if a == "--" {
			s.in.command = slices.Clone(args[i+1:])
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			s.in.names = append(s.in.names, a)
			i++
			continue
		}
		if isGlobalFlag(a) {
			used, err := s.global(args, i)
			if err != nil {
				setErr(err)
			}
			i += used
			continue
		}
		used, err := s.leafFlag(args, i)
		if err != nil {
			setErr(err)
		}
		i += used
	}
	return s
}

// isGlobalFlag reports whether a is -h, --help, -o or --output, with or
// without "=value".
func isGlobalFlag(a string) bool {
	name, _, _ := strings.Cut(a, "=")
	return name == "-h" || name == "--help" || name == "-o" || name == "--output"
}

// once marks the flag name as read, and is a usage error when it was read
// before: a flag is given once.
func (s *scanned) once(name string) *out.Error {
	if s.seen[name] {
		if f, _ := flagByName(name); f.Type == "list" {
			return out.Usage("--%s is given twice: give it once, with commas between the values: --%s a,b", name, name)
		}
		return out.Usage("--%s is given twice: give it once", name)
	}
	s.seen[name] = true
	return nil
}

// set keeps the value of a flag of the command.
func (s *scanned) set(name, val string) *out.Error {
	if err := s.once(name); err != nil {
		return err
	}
	if s.in.flags == nil {
		s.in.flags = map[string]string{}
	}
	s.in.flags[name] = val
	return nil
}

// global reads -h or -o at args[i]. It returns the number of arguments used.
func (s *scanned) global(args []string, i int) (int, *out.Error) {
	name, val, hasVal := strings.Cut(args[i], "=")
	if name == "-h" || name == "--help" {
		if hasVal {
			// Like a person's yes, help is the flag alone: --help=false is not a no.
			return 1, out.Usage("--help takes no value: help is the flag alone")
		}
		if err := s.once("help"); err != nil {
			return 1, err
		}
		s.help = true
		return 1, nil
	}
	used := 1
	if !hasVal {
		if i+1 >= len(args) || args[i+1] == "--" {
			return used, out.Usage("-o needs a value: text or json")
		}
		val = args[i+1]
		used = 2
	}
	if err := s.once("output"); err != nil {
		return used, err
	}
	switch val {
	case "json", "text":
		s.format = val
		return used, nil
	}
	return used, out.Usage("-o takes text or json")
}

// leafFlag reads one flag of the command at args[i] and returns the number of
// arguments it used.
func (s *scanned) leafFlag(args []string, i int) (int, *out.Error) {
	a := args[i]
	name, val, hasVal := strings.Cut(a, "=")
	var def Flag
	var ok bool
	if long, isLong := strings.CutPrefix(name, "--"); isLong {
		def, ok = flagByName(long)
	} else if short := strings.TrimPrefix(name, "-"); len([]rune(short)) == 1 {
		def, ok = flagByShort(short)
	}
	if !ok || !(slices.Contains(globalFlags, def.Name) || s.leaf.HasFlag(def.Name)) {
		return 1, s.unknownFlag(name)
	}
	flag := "--" + def.Name
	if slices.Contains(approvalFlags, def.Name) && hasVal {
		// A person's yes is the flag alone. A value would make a later check
		// of "is it there" read --yes=false as a yes.
		return 1, out.Usage("%s takes no value: a person's yes is the flag alone", flag)
	}
	switch {
	case def.Type == "bool":
		if hasVal && val != "true" && val != "false" {
			return 1, out.Usage("%s takes true or false", flag)
		}
		if !hasVal {
			val = "true"
		}
		return 1, s.set(def.Name, val)
	case hasVal:
		return 1, s.set(def.Name, val)
	case i+1 >= len(args) || args[i+1] == "--":
		// "--" ends the flags: it is never a value.
		return 1, out.Usage("%s needs a value", flag).
			WithHint(fmt.Sprintf("run `%s` to see the flags", helpLine(s.words)))
	}
	return 2, s.set(def.Name, args[i+1])
}

// unknownFlag is the usage error for a flag the command does not have. It
// names no flag that was typed; the suggestion is one of the command's own.
func (s *scanned) unknownFlag(typed string) *out.Error {
	cmd := commandLine(s.words)
	candidates := append(slices.Clone(s.leaf.Flags), globalFlags...)
	near := closest(strings.TrimLeft(typed, "-"), candidates)
	e := out.Usage("unknown flag for %q", cmd)
	if len(near) == 1 {
		return e.WithHint(fmt.Sprintf("use `--%s` instead; run `%s` to see every flag", near[0], helpLine(s.words))).
			WithSuggestion("--" + near[0])
	}
	return e.WithHint(fmt.Sprintf("run `%s` to see the flags", helpLine(s.words)))
}
