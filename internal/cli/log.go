package cli

import (
	"io"
	"log/slog"
)

// Logger returns the operational logger for logging.format and
// logging.level.
func Logger(w io.Writer, format, level string) *slog.Logger {
	lv := new(slog.LevelVar)
	lv.Set(Level(level))

	return LoggerVar(w, format, lv)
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

// LoggerVar is Logger with a level that a reload can change.
func LoggerVar(w io.Writer, format string, lv *slog.LevelVar) *slog.Logger {
	opts := &slog.HandlerOptions{Level: lv}

	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}

	return slog.New(slog.NewTextHandler(w, opts))
}
