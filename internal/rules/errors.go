package rules

import (
	"errors"
	"fmt"
	"strings"
)

// ErrInvalid matches every error that says the rules are wrong: a syntax
// error, a fault in a field, a file that is too large. The command line maps
// it to one error code.
var ErrInvalid = errors.New("invalid rules")

// ErrTooLarge matches the errors about a limit. It also matches ErrInvalid.
var ErrTooLarge = errors.New("rules too large")

// FieldError is one fault. Rule is the position of the rule in its file,
// counted from 1, or 0 when the fault is in the file itself.
type FieldError struct {
	Rule  int
	Field string
	Msg   string
}

func (e FieldError) Error() string {
	if e.Rule == 0 {
		return e.Field + ": " + e.Msg
	}
	return fmt.Sprintf("rule %d, %s: %s", e.Rule, e.Field, e.Msg)
}

// Is makes a FieldError match ErrInvalid.
func (e FieldError) Is(target error) bool { return target == ErrInvalid }

// ValidationError lists the faults of a rules file, one clear message each.
type ValidationError struct {
	Faults []FieldError
	// More counts the faults left out of the list after MaxFaults.
	More int
}

func (e *ValidationError) Error() string {
	var b strings.Builder
	for i, f := range e.Faults {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(f.Error())
	}
	if e.More > 0 {
		if len(e.Faults) > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "and %d more faults not shown", e.More)
	}
	return b.String()
}

// Is makes a ValidationError match ErrInvalid.
func (e *ValidationError) Is(target error) bool { return target == ErrInvalid }

// Unwrap lets errors.As find the single faults.
func (e *ValidationError) Unwrap() []error {
	out := make([]error, len(e.Faults))
	for i, f := range e.Faults {
		out[i] = f
	}
	return out
}

// SyntaxError is a file that is not TOML.
type SyntaxError struct {
	// Line is the line of the fault, counted from 1; 0 when it is not known.
	Line int
	Msg  string
}

func (e *SyntaxError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
	}
	return e.Msg
}

// Is makes a SyntaxError match ErrInvalid.
func (e *SyntaxError) Is(target error) bool { return target == ErrInvalid }

// LimitError is a file that goes over a limit.
type LimitError struct {
	// Line is the line where the file goes over the limit, counted from 1; 0
	// when the limit is about the whole file.
	Line int
	Msg  string
}

func (e *LimitError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
	}
	return e.Msg
}

// Is makes a LimitError match ErrTooLarge and ErrInvalid.
func (e *LimitError) Is(target error) bool { return target == ErrTooLarge || target == ErrInvalid }

// faultList collects faults up to MaxFaults and counts the rest.
type faultList struct {
	list []FieldError
	more int
}

func (f *faultList) add(rule int, field, format string, args ...any) {
	if len(f.list) >= MaxFaults {
		f.more++
		return
	}
	f.list = append(f.list, FieldError{Rule: rule, Field: field, Msg: fmt.Sprintf(format, args...)})
}

func (f *faultList) err() error {
	if len(f.list) == 0 {
		return nil
	}
	return &ValidationError{Faults: f.list, More: f.more}
}
