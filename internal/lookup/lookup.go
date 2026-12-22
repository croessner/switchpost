// Package lookup is the common lookup interface of receive (ARCHITECTURE
// "Common lookup interface for gRPC and Socketmap"): a map provides data,
// the calling rule decides what a result means. Only a genuine miss lets
// a rule try its next key; every error stays an error.
package lookup

import (
	"context"
	"fmt"
	"strings"
)

// Kind classifies a lookup result.
type Kind int

// Result kinds. Every kind other than Hit and Miss is an error: a
// required check defers on it and never caches it as a miss.
const (
	// Hit carries a value, which may be empty.
	Hit Kind = iota + 1
	// Miss is a genuine miss.
	Miss
	// Unavailable is a down service, a refused connection or a
	// temporary error the provider reported.
	Unavailable
	// Timeout is an expired deadline.
	Timeout
	// Contract is a reply that breaks the protocol: a malformed frame,
	// an unknown status, an oversize reply or a missing result.
	Contract
	// Config is a persistent query or configuration error, for example
	// an unknown map; it also alarms.
	Config
	// Permission is a refused or unconfirmed identity; it also alarms.
	Permission
)

var kindNames = map[Kind]string{
	Hit: "hit", Miss: "miss", Unavailable: "unavailable", Timeout: "timeout",
	Contract: "contract", Config: "config", Permission: "permission",
}

func (k Kind) String() string {
	if n, ok := kindNames[k]; ok {
		return n
	}

	return fmt.Sprintf("kind(%d)", int(k))
}

// Result is the outcome of one lookup.
type Result struct {
	Kind Kind
	// Value is set for a Hit only.
	Value []byte
	// List is set for a Hit of a static map, whose entries are lists in
	// the configuration.
	List []string
	// Detail is an operator diagnostic for an error. It never carries
	// the key or the value.
	Detail string
}

// Failed reports whether r is an error.
func (r Result) Failed() bool { return r.Kind != Hit && r.Kind != Miss }

// Alarm reports whether r is an error that also alarms the operator.
func (r Result) Alarm() bool { return r.Kind == Config || r.Kind == Permission }

// Map is one named data set.
type Map interface {
	// Lookup queries one key. Keys are data: the map never interprets
	// them as a query language.
	Lookup(ctx context.Context, key string) Result
}

// First asks its maps in order, like a Postfix map list (M5.3): the first
// hit answers, a genuine miss asks the next map, and an error answers at
// once, so a failed member never lets a later one decide.
type First []Map

// Lookup returns the first hit, the first error, or a miss.
func (f First) Lookup(ctx context.Context, key string) Result {
	for _, m := range f {
		if r := m.Lookup(ctx, key); r.Kind != Miss {
			return r
		}
	}

	return Result{Kind: Miss}
}

// Static is a map held in the configuration.
type Static map[string][]string

// Lookup returns the entry's list.
func (s Static) Lookup(_ context.Context, key string) Result {
	v, ok := s[key]
	if !ok {
		return Result{Kind: Miss}
	}

	return Result{Kind: Hit, List: v}
}

// Items returns the elements of a hit: a static list as configured, or
// a dynamic value split at commas without trimming (docs/lookup.md; alias
// targets are trimmed by their consumer). An
// empty value has no elements.
func (r Result) Items() []string {
	if r.List != nil {
		return r.List
	}

	if len(r.Value) == 0 {
		return nil
	}

	return strings.Split(string(r.Value), ",")
}

// Empty reports a hit without a value, which never grants anything.
func (r Result) Empty() bool { return r.Kind == Hit && len(r.List) == 0 && len(r.Value) == 0 }
