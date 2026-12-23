package hooks

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"slices"
	"strconv"
	"unicode/utf8"
)

// CBOR (RFC 8949) with the data model of JSON (§2.2): text strings as map
// keys, numbers, booleans, null, arrays and maps, and byte strings for Bytes
// values. The encoder writes the core deterministic form (RFC 8949 §4.2.1);
// the decoder takes any well-formed item of this model, indefinite lengths
// included, and refuses tags, undefined, other simple values, NaN, infinity
// and duplicate keys.

var errCBOR = errors.New("hooks: invalid CBOR")

// maxCBORDepth bounds nesting, as encoding/json bounds its own.
const maxCBORDepth = 512

const (
	cborUint  = 0
	cborNeg   = 1
	cborBytes = 2
	cborText  = 3
	cborArray = 4
	cborMap   = 5
	cborTag   = 6
	cborOther = 7
)

// MarshalCBOR encodes a JSON value.
func MarshalCBOR(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := putCBOR(&b, v); err != nil {
		return nil, err
	}

	return b.Bytes(), nil
}

func putHead(b *bytes.Buffer, major byte, n uint64) {
	major <<= 5

	switch {
	case n < 24:
		b.WriteByte(major | byte(n))
	case n <= math.MaxUint8:
		b.Write([]byte{major | 24, byte(n)})
	case n <= math.MaxUint16:
		b.WriteByte(major | 25)
		b.Write(binary.BigEndian.AppendUint16(nil, uint16(n)))
	case n <= math.MaxUint32:
		b.WriteByte(major | 26)
		b.Write(binary.BigEndian.AppendUint32(nil, uint32(n)))
	default:
		b.WriteByte(major | 27)
		b.Write(binary.BigEndian.AppendUint64(nil, n))
	}
}

func putCBOR(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteByte(0xf6)
	case bool:
		if x {
			b.WriteByte(0xf5)
		} else {
			b.WriteByte(0xf4)
		}
	case string:
		// A text string is UTF-8 (RFC 8949 §3.1), as encoding/json ensures.
		x = string(bytes.ToValidUTF8([]byte(x), []byte("\ufffd")))
		putHead(b, cborText, uint64(len(x)))
		b.WriteString(x)
	case []byte:
		putHead(b, cborBytes, uint64(len(x)))
		b.Write(x)
	case json.Number:
		return putNumber(b, x)
	case []any:
		putHead(b, cborArray, uint64(len(x)))

		for _, e := range x {
			if err := putCBOR(b, e); err != nil {
				return err
			}
		}
	case map[string]any:
		return putMap(b, x)
	default:
		return errCBOR
	}

	return nil
}

func putNumber(b *bytes.Buffer, x json.Number) error {
	if n, err := strconv.ParseUint(x.String(), 10, 64); err == nil {
		putHead(b, cborUint, n)

		return nil
	}

	if n, err := strconv.ParseInt(x.String(), 10, 64); err == nil {
		if n == 0 { // "-0"
			putHead(b, cborUint, 0)

			return nil
		}

		putHead(b, cborNeg, uint64(-(n + 1))) //nolint:gosec // n is negative

		return nil
	}

	// Below int64, still within the major type (RFC 8949 §3.1).
	if v, ok := new(big.Int).SetString(x.String(), 10); ok && v.Sign() < 0 && v.Not(v).IsUint64() {
		putHead(b, cborNeg, v.Uint64())

		return nil
	}

	f, err := x.Float64()
	if err != nil {
		return errCBOR
	}

	b.WriteByte(cborOther<<5 | 27)
	b.Write(binary.BigEndian.AppendUint64(nil, math.Float64bits(f)))

	return nil
}

// putMap writes the members in the order of their encoded keys: shorter
// first, then bytewise.
func putMap(b *bytes.Buffer, x map[string]any) error {
	keys := make([]string, 0, len(x))
	for k := range x {
		keys = append(keys, k)
	}

	slices.SortFunc(keys, func(p, q string) int { return cmp.Or(cmp.Compare(len(p), len(q)), cmp.Compare(p, q)) })
	putHead(b, cborMap, uint64(len(x)))

	for _, k := range keys {
		if err := errors.Join(putCBOR(b, k), putCBOR(b, x[k])); err != nil {
			return err
		}
	}

	return nil
}

// UnmarshalCBOR decodes one item and nothing behind it.
func UnmarshalCBOR(raw []byte) (any, error) {
	d := &cborReader{b: raw}

	v, err := d.item(0)
	if err != nil {
		return nil, err
	}

	if len(d.b) != 0 {
		return nil, errCBOR
	}

	return v, nil
}

type cborReader struct{ b []byte }

// indefinite is the length of an item without one.
const indefinite = math.MaxUint64

// head reads an initial byte with its argument.
func (d *cborReader) head() (major, info byte, n uint64, err error) {
	c, err := d.take(1)
	if err != nil {
		return 0, 0, 0, err
	}

	major, info = c[0]>>5, c[0]&31

	switch {
	case info < 24:
		return major, info, uint64(info), nil
	case info <= 27:
		arg, err := d.take(1 << (info - 24))
		if err != nil {
			return 0, 0, 0, err
		}

		for _, o := range arg {
			n = n<<8 | uint64(o)
		}

		// The value that marks an unknown length is no length either way.
		if n == indefinite && major != cborUint && major != cborNeg && major != cborOther {
			return 0, 0, 0, errCBOR
		}

		return major, info, n, nil
	case info == 31 && major >= cborBytes && major != cborTag:
		return major, info, indefinite, nil
	default:
		return 0, 0, 0, errCBOR
	}
}

func (d *cborReader) take(n uint64) ([]byte, error) {
	if n > uint64(len(d.b)) {
		return nil, errCBOR
	}

	out := d.b[:n]
	d.b = d.b[n:]

	return out, nil
}

// ended takes the "break" that closes an item without a length.
func (d *cborReader) ended() bool {
	if len(d.b) > 0 && d.b[0] == 0xff {
		d.b = d.b[1:]

		return true
	}

	return false
}

func (d *cborReader) item(depth int) (any, error) {
	major, info, n, err := d.head()
	if err != nil || depth > maxCBORDepth {
		return nil, errCBOR
	}

	switch major {
	case cborUint:
		return json.Number(strconv.FormatUint(n, 10)), nil
	case cborNeg:
		if n > math.MaxInt64 {
			v := new(big.Int).SetUint64(n)

			return json.Number(v.Not(v).String()), nil
		}

		return json.Number(strconv.FormatInt(-1-int64(n), 10)), nil
	case cborBytes:
		return d.octets(cborBytes, n)
	case cborText:
		b, err := d.octets(cborText, n)
		if err != nil {
			return nil, err
		}

		return string(b), nil
	case cborArray:
		return d.array(n, depth)
	case cborMap:
		return d.object(n, depth)
	case cborOther:
		return simple(info, n)
	}

	return nil, errCBOR // a tag has no JSON value
}

// octets reads a string, in chunks of the same type without a length. Every
// text chunk is valid by itself (RFC 8949 §3.2.3).
func (d *cborReader) octets(kind byte, n uint64) ([]byte, error) {
	if n != indefinite {
		b, err := d.take(n)
		if err != nil || kind == cborText && !utf8.Valid(b) {
			return nil, errCBOR
		}

		return bytes.Clone(b[:len(b):len(b)]), nil
	}

	out := []byte{}

	for !d.ended() {
		major, _, n, err := d.head()
		if err != nil || major != kind || n == indefinite {
			return nil, errCBOR
		}

		b, err := d.octets(kind, n)
		if err != nil {
			return nil, err
		}

		out = append(out, b...)
	}

	return out, nil
}

func (d *cborReader) array(n uint64, depth int) (any, error) {
	out := []any{}

	for i := uint64(0); i < n; i++ {
		if n == indefinite && d.ended() {
			break
		}

		v, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}

		out = append(out, v)
	}

	return out, nil
}

func (d *cborReader) object(n uint64, depth int) (any, error) {
	out := map[string]any{}

	for i := uint64(0); i < n; i++ {
		if n == indefinite && d.ended() {
			break
		}

		k, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}

		name, ok := k.(string)
		if _, dup := out[name]; !ok || dup {
			return nil, errCBOR
		}

		if out[name], err = d.item(depth + 1); err != nil {
			return nil, err
		}
	}

	return out, nil
}

// simple reads false, true, null and floating-point numbers.
func simple(info byte, n uint64) (any, error) {
	var f float64

	switch info {
	case 20, 21:
		return info == 21, nil
	case 22:
		return nil, nil //nolint:nilnil // the value null
	case 25:
		f = half(uint16(n)) //nolint:gosec // a two-octet argument
	case 26:
		f = float64(math.Float32frombits(uint32(n))) //nolint:gosec // a four-octet argument
	case 27:
		f = math.Float64frombits(n)
	default:
		return nil, errCBOR
	}

	if math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, errCBOR
	}

	return json.Number(strconv.FormatFloat(f, 'g', -1, 64)), nil
}

// half is a half-precision number (RFC 8949 Appendix D).
func half(h uint16) float64 {
	exp, mant := int(h>>10&31), float64(h&1023)

	var f float64

	switch exp {
	case 0:
		f = math.Ldexp(mant, -24)
	case 31:
		if f = math.Inf(1); mant != 0 {
			f = math.NaN()
		}
	default:
		f = math.Ldexp(mant+1024, exp-25)
	}

	if h&0x8000 != 0 {
		return -f
	}

	return f
}
