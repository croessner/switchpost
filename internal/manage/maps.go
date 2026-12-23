//go:build unix

package manage

import (
	"context"
	"net/http"
	"unicode/utf8"
)

// MapAnswer is GET /v1/maps/{name}: what the active generation's map says of one key
// (M16.1). A miss is an answer, a failure is not one. Live marks a question that
// went to another service just now, and not to data the role holds.
type MapAnswer struct {
	Map    string   `json:"map"`
	Key    string   `json:"key"`
	Result string   `json:"result"`
	Values []string `json:"values,omitempty"`
	Live   bool     `json:"live"`
	// Detail says why the map did not answer.
	Detail string `json:"detail,omitempty"`
}

// The results of a map.
const (
	MapHit    = "hit"
	MapMiss   = "miss"
	MapFailed = "failed"
)

// maxMapKey bounds a key as the lookup clients do.
const maxMapKey = 1024

// AddMaps serves queries of the active generation's maps; ask reports false for a
// name the instance does not have.
func (s *Server) AddMaps(ask func(ctx context.Context, name, key string) (MapAnswer, bool)) {
	s.Add("GET /v1/maps/{name}", "map", PermInspect, func(w http.ResponseWriter, r *http.Request, p Peer) {
		name, key := r.PathValue("name"), r.URL.Query().Get("key")
		if key == "" || len(key) > maxMapKey || !utf8.ValidString(key) {
			Refuse(w, http.StatusBadRequest, CodeInvalid, "key must be 1 to 1024 bytes of UTF-8")

			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), s.CallTimeout())
		defer cancel()

		a, ok := ask(ctx, name, key)
		if !ok {
			Refuse(w, http.StatusNotFound, CodeNotFound, "the active configuration has no such map")

			return
		}

		a.Map, a.Key = name, key
		// The key may be an address: it is not logged.
		s.Log.Debug("admin query", p.Attr(), "operation", "map", "map", name, "result", a.Result, "live", a.Live)
		Answer(w, http.StatusOK, a)
	})
}
