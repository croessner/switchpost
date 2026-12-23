// Package hookstest lets a scanner written for JSON serve a client that speaks
// CBOR, so that one test shows equal results in both (draft-03 §2.2).
package hookstest

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/croessner/switchpost/internal/hooks"
)

// CBOR confirms the serialization a registration asks for and translates hook
// requests and patches between CBOR and the JSON next speaks.
func CBOR(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		registers := strings.HasPrefix(r.URL.Path, "/registrations") && r.Method == http.MethodPost

		if r.Header.Get("Content-Type") == hooks.CBOR {
			v, err := hooks.UnmarshalCBOR(raw)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)

				return
			}

			raw, _ = json.Marshal(v)
		}

		r.Body = io.NopCloser(bytes.NewReader(raw))
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)

		body := rec.Body.Bytes()

		switch {
		case registers && rec.Code == http.StatusCreated:
			body = confirmed(raw, body)
		case len(body) > 0 && r.Header.Get("Accept") == hooks.CBOR:
			body = patched(body)

			rec.Header().Set("Content-Type", hooks.CBOR)
		}

		for k, v := range rec.Header() {
			w.Header()[k] = v
		}

		w.WriteHeader(rec.Code)
		_, _ = w.Write(body)
	})
}

func confirmed(req, res []byte) []byte {
	var asked, given map[string]any

	if json.Unmarshal(req, &asked) != nil || json.Unmarshal(res, &given) != nil {
		return res
	}

	given["serialization"] = asked["serialization"]
	b, _ := json.Marshal(given)

	return b
}

// patched is a JSON patch in CBOR; a patch that is no JSON stays as it is, for
// the client to refuse.
func patched(raw []byte) []byte {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()

	var v any
	if d.Decode(&v) != nil {
		return raw
	}

	ops, _ := v.([]any)
	for _, o := range ops {
		op, _ := o.(map[string]any)
		path, _ := op["path"].(string)
		op["value"] = octets(path[strings.LastIndexByte(path, '/')+1:], op["value"])
	}

	b, err := hooks.MarshalCBOR(v)
	if err != nil {
		return raw
	}

	return b
}

// octets turns the base64 of Bytes members into the byte strings CBOR has.
func octets(name string, v any) any {
	switch x := v.(type) {
	case string:
		if name != "rawMessage" && name != "blob" {
			return x
		}

		if b, err := base64.StdEncoding.DecodeString(x); err == nil {
			return b
		}
	case map[string]any:
		for k := range x {
			x[k] = octets(k, x[k])
		}
	case []any:
		for i := range x {
			x[i] = octets(name, x[i])
		}
	}

	return v
}
