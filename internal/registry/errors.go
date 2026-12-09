package registry

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

var (
	ErrNotFound         = errors.New("registry resource not found")
	ErrUnauthorized     = errors.New("registry authorization failed")
	ErrRateLimited      = errors.New("registry rate limited")
	ErrTimeout          = errors.New("registry request timed out")
	ErrNetwork          = errors.New("registry network failure")
	ErrInvalid          = errors.New("invalid registry input or response")
	ErrPageLimit        = errors.New("registry tag page limit reached")
	ErrCredentialHelper = errors.New("registry credential helper failed")
)

type Error struct {
	Kind       error
	StatusCode int
	RetryAfter time.Duration
	Detail     string
}

func (e *Error) Error() string {
	if e.StatusCode != 0 {
		return fmt.Sprintf("%s (HTTP %d)", e.Kind, e.StatusCode)
	}
	return e.Kind.Error()
}
func (e *Error) Unwrap() error { return e.Kind }

// Discard upstream errors rather than retaining requests, response bodies or helper diagnostics.
func safeError(err error) error {
	if err == nil {
		return nil
	}
	for _, kind := range []error{ErrInvalid, ErrPageLimit} {
		if errors.Is(err, kind) {
			return kind
		}
	}
	var safe *Error
	if errors.As(err, &safe) {
		return safe
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	var network net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &network) && network.Timeout()) {
		return &Error{Kind: ErrTimeout}
	}
	var status *transport.Error
	if errors.As(err, &status) {
		return statusError(status.StatusCode, "")
	}
	return &Error{Kind: ErrNetwork}
}

func statusError(status int, retry string) error {
	kind := ErrNetwork
	switch status {
	case http.StatusNotFound:
		kind = ErrNotFound
	case http.StatusUnauthorized, http.StatusForbidden:
		kind = ErrUnauthorized
	case http.StatusTooManyRequests:
		kind = ErrRateLimited
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		kind = ErrTimeout
	}
	return &Error{Kind: kind, StatusCode: status, RetryAfter: retryAfter(retry)}
}

func retryAfter(value string) time.Duration {
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds > 0 && seconds <= int64((1<<63-1)/time.Second) {
			return time.Duration(seconds) * time.Second
		}
		return 0
	}
	if date, err := http.ParseTime(value); err == nil {
		return max(0, time.Until(date))
	}
	return 0
}
