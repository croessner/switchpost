package luaapi

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Frame is one message between a role and its worker: a 4-octet length
// in network order, then JSON. The worker's pipes are created by the
// role, so only the role can talk to it; every frame from the worker is
// untrusted input all the same.
type Frame struct {
	Type string `json:"type"`
	ID   uint64 `json:"id"`

	// Prepare and call identify the generation and the source.
	Instance   string `json:"instance,omitempty"`
	Generation uint64 `json:"generation,omitempty"`
	Digest     string `json:"digest,omitempty"`

	// Prepare: the source and the stages it must export.
	Name   string   `json:"name,omitempty"`
	Source string   `json:"source,omitempty"`
	Stages []string `json:"stages,omitempty"`

	// Call: the stage, the remaining time and the copies of the inputs.
	Stage      string          `json:"stage,omitempty"`
	DeadlineMs int64           `json:"deadline_ms,omitempty"`
	Input      json.RawMessage `json:"input,omitempty"` // an Input
	Limits     *CallLimits     `json:"limits,omitempty"`

	// Lookup request (worker) and answer (role).
	Map string `json:"map,omitempty"`
	// Key and Value are octets, which a JSON string could not hold.
	Key    []byte `json:"key,omitempty"`
	Status string `json:"status,omitempty"`
	Value  []byte `json:"value,omitempty"`
	Code   string `json:"code,omitempty"`

	// Result: the script's single result, or a fixed failure class.
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// Input are a call's two arguments; their encoding counts against
// lua.max_input_bytes, and so does what lookup.get answers.
type Input struct {
	Ctx    map[string]any `json:"ctx"`
	Params map[string]any `json:"params,omitempty"`
}

// CallLimits are the invocation bounds a call carries to the worker.
type CallLimits struct {
	MaxDepth   int `json:"max_depth"`
	MaxOutput  int `json:"max_output"`
	MaxLookups int `json:"max_lookups"`
	CallStack  int `json:"call_stack"`
	Registry   int `json:"registry"`
}

// Frame types.
const (
	FramePrepare      = "prepare"
	FramePrepared     = "prepared"
	FrameCall         = "call"
	FrameResult       = "result"
	FrameLookup       = "lookup"
	FrameLookupResult = "lookup_result"
)

// Failure classes a worker reports; they never carry script text.
const (
	FailPrepare  = "prepare"
	FailExport   = "export"
	FailJIT      = "jit_unavailable" // lua.jit on a platform without qualified native code
	FailScript   = "script"
	FailTimeout  = "timeout"
	FailInput    = "input"
	FailOutput   = "output"
	FailUnknown  = "unknown_source"
	FailProtocol = "protocol"
)

// ErrFrameTooLarge refuses a frame above the configured limit.
var ErrFrameTooLarge = errors.New("lua: frame too large")

// WriteFrame writes one frame of at most max octets.
func WriteFrame(w io.Writer, f *Frame, max int) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}

	if len(b) > max {
		return ErrFrameTooLarge
	}

	var hdr [4]byte

	binary.BigEndian.PutUint32(hdr[:], uint32(len(b))) //nolint:gosec // bounded by max above

	if _, err := w.Write(append(hdr[:], b...)); err != nil {
		return err
	}

	return nil
}

// ReadFrame reads one frame of at most max octets; unknown fields are
// refused.
func ReadFrame(r *bufio.Reader, max int) (*Frame, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}

	n := binary.BigEndian.Uint32(hdr[:])
	if int64(n) > int64(max) {
		return nil, ErrFrameTooLarge
	}

	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}

	var f Frame

	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	d.UseNumber()

	if err := d.Decode(&f); err != nil {
		return nil, fmt.Errorf("lua: frame: %w", err)
	}

	return &f, nil
}

// Digest is the hex SHA-256 of a source.
func Digest(src []byte) string {
	sum := sha256.Sum256(src)

	return hex.EncodeToString(sum[:])
}
