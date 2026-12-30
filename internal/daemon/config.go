package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/store"
	"github.com/sgnd/zoyya/internal/tier"
)

// ConfigWriter is a config store that can write a planned change: the
// condition for serving `config set`.
type ConfigWriter interface {
	config.Source
	ApplyChange(ctx context.Context, ch config.SettingChange) (*config.Snapshot, error)
}

const configKeyHint = "run `zoyya config show` to see every setting, and `zoyya config set KEY` to see the values a setting takes"

// decodeArgs reads the args of a request into v. Unknown keys and wrong types
// are usage errors; the arguments are the caller's, so nothing in them is
// echoed.
func decodeArgs(raw json.RawMessage, v any) *out.Error {
	a := bytes.TrimSpace(raw)
	if len(a) == 0 {
		a = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(a))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return out.Usage("the arguments of the request do not fit the command")
	}
	return nil
}

type keyArgs struct {
	Key *string `json:"key"`
}

type setArgs struct {
	Key   *string `json:"key"`
	Value *string `json:"value"`
}

// settingValue is the value of a setting as its command shows it: text, or
// the list of names of a list key.
func settingValue(key string, v config.Value) any {
	for _, k := range config.Keys() {
		if k.Name == key && k.Kind == config.KindList {
			list := v.List
			if list == nil {
				list = []string{}
			}
			return list
		}
	}
	return v.Text
}

// configGet answers `config get`: one setting, the mode included.
func (s *Server) configGet(ctx context.Context, c Call) (any, *out.Error) {
	var a keyArgs
	if oe := decodeArgs(c.Request.Args, &a); oe != nil {
		return nil, oe
	}
	if a.Key == nil {
		return nil, out.Usage("config get needs the name of a setting").WithHint(configKeyHint)
	}
	snap := s.configSnapshot(ctx)
	if snap == nil {
		return nil, noConfig()
	}
	for _, sd := range snap.Show().Settings {
		if sd.Key == *a.Key {
			return api.ConfigGetData{Key: sd.Key, Value: sd.Value, Set: sd.Set, Locked: sd.Locked, NotInForce: sd.NotInForce}, nil
		}
	}
	return nil, out.Usage("%.64q is not a setting", *a.Key).WithHint(configKeyHint)
}

// configSetNeed is the evaluator of `config set`: it checks the key and the
// value, plans the change against the snapshot in force and says what the
// change needs. A change that is not known to tighten needs the person.
func (s *Server) configSetNeed(ctx context.Context, c Call) (Need, *out.Error) {
	var a setArgs
	if oe := decodeArgs(c.Request.Args, &a); oe != nil {
		return Need{}, oe
	}
	if a.Key == nil || a.Value == nil {
		return Need{}, out.Usage("config set needs a setting and a value").WithHint(configKeyHint)
	}
	snap := s.configSnapshot(ctx)
	if snap == nil {
		return Need{}, noConfig()
	}
	ch, err := config.PlanChange(snap, *a.Key, *a.Value)
	var oe *out.Error
	switch {
	case errors.As(err, &oe):
		return Need{}, oe
	case errors.Is(err, config.ErrManagedLocked):
		return Need{}, out.Errf(out.ManagedLocked, "ask whoever manages this computer to change it",
			"%.64q is set by the managed policy and a local change cannot override it", *a.Key)
	case errors.Is(err, config.ErrInvalid):
		return Need{}, out.Usage("%s", strings.TrimPrefix(err.Error(), config.ErrInvalid.Error()+": ")).WithHint(configKeyHint)
	case err != nil:
		return Need{}, out.Errf(out.ServiceDenied, "read the log with `zoyya service read`", "zoyyad could not plan the change")
	case ch.Key == "mode" && config.ModeRelease(rules.Mode(ch.New.Text)) != "":
		// A mode this release does not build (ask) is refused, also the one
		// the file names already, so nobody is told it is in force. It is
		// refused here, so a dry run says so and no person is asked first.
		// ch.New.Text is a mode ParseMode accepted.
		m := ch.New.Text
		return Need{}, out.Errf(out.NotBuilt,
			"until then every connection passes and is logged: see them with `zoyya connection list`",
			"mode %s: Coming soon", m)
	case !config.KeyInForce(ch.Key):
		// Nothing in this release reads the key: a value set now would look
		// in force and do nothing. Refused like a mode that is not built.
		return Need{}, out.Errf(out.NotBuilt,
			"see what is in force with `zoyya config show`",
			"%s: Coming soon", ch.Key)
	}
	// A strict mode is checked against the caller's own session before a
	// person is asked, also in a dry run.
	strict, oe := s.strictCheck(ctx, snap, ch, c.Identity)
	if oe != nil {
		return Need{}, oe
	}
	need := Need{
		Tier:    tier.TierChange,
		Command: "sudo zoyya config set " + shellQuote(ch.Key) + " " + shellQuote(valueText(ch.New)),
		Text:    fmt.Sprintf("set %s from %q to %q", ch.Key, valueText(ch.Old), valueText(ch.New)),
		Plan:    setPlan{change: ch, strict: strict},
		State:   planState(snap, ch),
		Preview: api.ConfigSetData{
			Key: ch.Key, OldValue: settingValue(ch.Key, ch.Old), Value: settingValue(ch.Key, ch.New),
			Changed: !ch.Same, DryRun: true, Strict: strict,
		},
	}
	if ch.Confirm {
		need.Text = "confirm mode block-all: it stays, and no longer goes back by itself"
	}
	if strict != nil {
		need.Text += "; it cuts " + strings.Join(strict.Cuts, "; ") + ", while open and incoming connections stay"
	}
	if ch.Loosens && !ch.Same {
		need.Tier = tier.TierPerson
	}
	return need, nil
}

// planState names what a person confirms a change against: the file it
// writes, as it was, and the managed policy in force, which locks keys and
// sets what wins over the local files. A move of either refuses the
// confirmed change.
func planState(snap *config.Snapshot, ch config.SettingChange) string {
	managed, _ := snap.File(config.ManagedName)
	return ch.File + " " + ch.Base + " managed " + managed.Hash
}

func valueText(v config.Value) string {
	if v.List != nil {
		return strings.Join(v.List, ",")
	}
	return v.Text
}

// shellQuote quotes s for a POSIX shell, so a value in a hint cannot run
// anything. Plain words are left as they are.
func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.,:/@%+=") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// configSet applies the plan of the evaluator. The audit row is written
// before the file, and a change that cannot be recorded is refused: nothing
// is written. If the file is written and its outcome row is not, the change
// stands and the answer says so.
func (s *Server) configSet(ctx context.Context, c Call) (any, *out.Error) {
	p, ok := c.Plan.(setPlan)
	w, isWriter := s.cfg.Store.(ConfigWriter)
	if !ok || !isWriter {
		return nil, out.Errf(out.TierMissing, "this is a bug in Zoyya: report it", "config set has no plan")
	}
	ch := p.change
	data := api.ConfigSetData{
		Key: ch.Key, OldValue: settingValue(ch.Key, ch.Old), Value: settingValue(ch.Key, ch.New), Changed: !ch.Same,
		Strict: p.strict,
	}
	if ch.Same {
		return data, nil
	}
	if s.cfg.Audit == nil {
		return nil, logRefused()
	}
	id := c.Identity
	who, name := authorOf(c)
	var snap *config.Snapshot
	var applyErr error
	err := s.cfg.Audit.Change(ctx, store.Entry{
		Who: who, Account: strconv.FormatUint(uint64(id.UID), 10), PID: id.PID, AgentName: name,
		Command: "config set", StateBefore: ch.Base,
		Args: []store.Arg{{Name: "key", Value: ch.Key}, {Name: "value", Value: valueText(ch.New)}},
	}, func(ctx context.Context) (string, error) {
		snap, applyErr = w.ApplyChange(ctx, ch)
		if applyErr != nil {
			return "", applyErr
		}
		fs, _ := snap.File(ch.File)
		return fs.Hash, nil
	})
	switch {
	case applyErr != nil:
		return nil, s.writeFailed(applyErr)
	case errors.Is(err, store.ErrOutcomeNotRecorded):
		s.cfg.Log.Error("zoyyad wrote a setting and could not record its outcome", "key", ch.Key, "error", err)
		return Reply{Data: data, Warnings: []string{
			"the change was applied and the row with its outcome was not written: the audit row of the change stays pending"}}, nil
	case err != nil:
		return nil, logRefused()
	}
	if ch.Key == "mode" && !ch.Confirm {
		data.Waits = modeWait(snap)
	}
	return data, nil
}

// authorOf is who the audit names for a change: a person only when the
// person check confirmed this call. Every other caller is not known to be a
// person, so it counts as an agent, and the name says what was seen: the
// agent's name, or the kind of caller (a script, or unknown when the look at
// its processes did not finish).
func authorOf(c Call) (store.Who, string) {
	if c.Confirmed {
		return store.WhoPerson, ""
	}
	if name := c.Identity.Caller.Agent; name != "" {
		return store.WhoAgent, name
	}
	return store.WhoAgent, kindName(c.Identity.Caller.Kind)
}

// writeFailed turns the failure of a write into an answer. A refusal of the
// store that has a code (the file moved since the change was planned) keeps
// it.
func (s *Server) writeFailed(err error) *out.Error {
	var oe *out.Error
	if errors.As(err, &oe) {
		return oe
	}
	s.cfg.Log.Error("zoyyad could not write a setting", "error", err)
	return out.Errf(out.ServiceDenied, "read the log with `zoyya service read`", "zoyyad could not write the setting")
}

func logRefused() *out.Error {
	return out.Errf(out.LogFailed, "read the log with `zoyya service read`",
		"zoyyad cannot record this change in its log, so it does not make it; nothing was changed")
}
