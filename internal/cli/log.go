package cli

import (
	"encoding/base64"
	"io"
	"log/slog"
	"time"
	"unicode/utf8"
)

// Logger returns the operational logger for logging.format and
// logging.level.
func Logger(w io.Writer, format, level, unit string) *slog.Logger {
	lv := new(slog.LevelVar)
	lv.Set(Level(level))

	return LoggerVar(w, format, unit, lv)
}

// Level is the slog level of a logging.level value.
func Level(level string) slog.Level {
	switch level {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// LoggerVar is Logger with a level that a reload can change. unit is
// logging.timing_unit.
func LoggerVar(w io.Writer, format, unit string, lv *slog.LevelVar) *slog.Logger {
	opts := &slog.HandlerOptions{Level: lv, ReplaceAttr: render(unit)}

	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}

	return slog.New(slog.NewTextHandler(w, opts))
}

// render writes each duration as a number with its unit in the field's name, so that
// both formats say the same and sums need no parser, and a string that is no UTF-8 as
// base64 under a name that says so, since neither format could give its bytes back
// (ARCHITECTURE "Operational logging and identities", "Secure representation").
func render(unit string) func([]string, slog.Attr) slog.Attr {
	return func(_ []string, a slog.Attr) slog.Attr {
		switch v := a.Value.Resolve(); v.Kind() {
		case slog.KindDuration:
			return timed(a.Key, unit, v.Duration())
		case slog.KindString:
			if s := v.String(); !utf8.ValidString(s) {
				return slog.String(a.Key+"_base64", base64.StdEncoding.EncodeToString([]byte(s)))
			}
		}

		return a
	}
}

func timed(key, unit string, d time.Duration) slog.Attr {
	switch unit {
	case "s":
		return slog.Float64(key+"_s", d.Seconds())
	case "ms":
		return slog.Float64(key+"_ms", float64(d.Microseconds())/1000)
	}

	return slog.Int64(key+"_us", d.Microseconds())
}
