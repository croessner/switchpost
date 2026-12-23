package hooks

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// TestCBORVectors uses the examples of RFC 8949 Appendix A that the JSON data
// model has; the deterministic ones encode back to the same octets.
func TestCBORVectors(t *testing.T) {
	for in, want := range map[string]string{
		"00": `0`, "17": `23`, "1818": `24`, "1903e8": `1000`, "1a000f4240": `1000000`, "1b000000e8d4a51000": `1000000000000`,
		"1bffffffffffffffff": `18446744073709551615`, "20": `-1`, "3903e7": `-1000`, "fb3ff199999999999a": `1.1`, "fb7e37e43c8800759c": `1e+300`,
		"fbc010666666666666": `-4.1`, "f4": `false`, "f5": `true`, "f6": `null`, "60": `""`, "6161": `"a"`, "62225c": `"\"\\"`, "62c3bc": `"ü"`,
		"80": `[]`, "83010203": `[1,2,3]`, "8301820203820405": `[1,[2,3],[4,5]]`, "a0": `{}`, "a26161016162820203": `{"a":1,"b":[2,3]}`,
	} {
		raw, _ := hex.DecodeString(in)

		v, err := UnmarshalCBOR(raw)
		if err != nil {
			t.Errorf("%s: %v", in, err)

			continue
		}

		if j, _ := json.Marshal(v); string(j) != want {
			t.Errorf("%s: %s, want %s", in, j, want)
		}

		if out, err := MarshalCBOR(v); err != nil || hex.EncodeToString(out) != in {
			t.Errorf("%s encodes to %x %v", in, out, err)
		}
	}

	// Below int64, still an integer.
	if out, err := MarshalCBOR(json.Number("-9223372036854775809")); err != nil || hex.EncodeToString(out) != "3b8000000000000000" {
		t.Errorf("below int64: %x %v", out, err)
	}

	// Other encodings of the same values.
	for in, want := range map[string]string{
		"f93e00": `1.5`, "f97bff": `65504`, "f90001": `5.960464477539063e-08`, "f9c400": `-4`, "fa47c35000": `100000`, "f90000": `0`,
		"1800": `0`, "9fff": `[]`, "9f018202039f0405ffff": `[1,[2,3],[4,5]]`, "bf61610161629f0203ffff": `{"a":1,"b":[2,3]}`,
		"7f657374726561646d696e67ff": `"streaming"`, "3bffffffffffffffff": `-18446744073709551616`,
	} {
		raw, _ := hex.DecodeString(in)

		v, err := UnmarshalCBOR(raw)
		if j, _ := json.Marshal(v); err != nil || string(j) != want {
			t.Errorf("%s: %s %v, want %s", in, j, err, want)
		}
	}

	if v, err := UnmarshalCBOR([]byte{0x5f, 0x42, 1, 2, 0x43, 3, 4, 5, 0xff}); err != nil || string(v.([]byte)) != "\x01\x02\x03\x04\x05" {
		t.Errorf("byte chunks: %v %v", v, err)
	}
}

// TestCBORRefused: malformed items and items without a JSON value.
func TestCBORRefused(t *testing.T) {
	for name, in := range map[string]string{
		"empty": "", "trailing": "0000", "tag": "c001", "undefined": "f7", "simple": "f0", "simple byte": "f8ff", "nan": "f97e00", "infinity": "fa7f800000",
		"short argument": "19", "short text": "62", "huge text": "7bfffffffffffffffe", "unknown length as length": "7bffffffffffffffff", "huge array": "9bfffffffffffffffe",
		"reserved length": "1c", "break alone": "ff", "open array": "9f01", "odd map": "bf6161ff", "integer key": "a10102", "duplicate key": "a2616101616102",
		"bad utf-8": "61ff", "mixed chunks": "7f4101ff", "nested chunks": "7f7f6161ffff", "indefinite integer": "1f", "deep": strings.Repeat("81", 600) + "00",
		"split character": "7f61c361bcff",
	} {
		raw, err := hex.DecodeString(in)
		if err != nil {
			t.Fatal(name, err)
		}

		if v, err := UnmarshalCBOR(raw); err == nil {
			t.Errorf("%s: %v", name, v)
		}
	}
}

func FuzzCBOR(f *testing.F) {
	for _, s := range []string{"a26161016162820203", "9f018202039f0405ffff", "7f657374726561646d696e67ff", "fb3ff199999999999a", "f98000"} {
		b, _ := hex.DecodeString(s)
		f.Add(b)
	}

	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := UnmarshalCBOR(b)
		if err != nil {
			return
		}

		out, err := MarshalCBOR(v)
		if err != nil {
			t.Fatalf("%x decodes to %v and does not encode: %v", b, v, err)
		}

		if again, err := UnmarshalCBOR(out); err != nil || !Equal(v, again) {
			t.Fatalf("%x: %v, then %v %v", b, v, again, err)
		}
	})
}
