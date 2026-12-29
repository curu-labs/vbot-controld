package plugins

import (
	"errors"
	"fmt"
)

// ErrNotFound is returned by lookups when no loaded declaration matches.
var ErrNotFound = errors.New("plugin declaration not found")

// ValidationError marks a malformed declaration or tool arguments.
type ValidationError struct {
	Msg string
}

func (e *ValidationError) Error() string { return "plugin validation error: " + e.Msg }

func validationErrf(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}
