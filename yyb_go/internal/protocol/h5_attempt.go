package protocol

import "errors"

// H5AuthorizationAttemptError marks a failure that happened after an H5 OAuth
// authorization request may already have reached WeChat.
//
// Unlike wx.login there is no safe replay of an authorization request: the
// open.weixin.qq.com confirmation page can issue a one-time code, so callers
// must not refresh the MMTLS PSK, rotate AutoAuth, rebuild the session or
// switch egress and send the same state again. Only a ShortLink dial failure
// before any byte was written (ShortlinkUnsentError) or an authenticated
// application-level rejection (ShortlinkRejectedError, e.g. -14, rejected
// before the authorization ran) are returned unwrapped so the generic
// recovery path may still handle them.
type H5AuthorizationAttemptError struct{ Cause error }

func (e *H5AuthorizationAttemptError) Error() string { return e.Cause.Error() }
func (e *H5AuthorizationAttemptError) Unwrap() error { return e.Cause }

// IsH5AuthorizationAttempt reports whether err, or any error it wraps, was
// raised after an H5 authorization request had been sent. httpapi uses it to
// stop its retry ladder for /wx/h5code and /wxapp/getH5Code.
func IsH5AuthorizationAttempt(err error) bool {
	var attempt *H5AuthorizationAttemptError
	return errors.As(err, &attempt)
}

// wrapH5SendResult classifies an error returned by sendEnvelope for an H5
// authorization request. Pre-send failures pass through unchanged; everything
// else is wrapped as an authorization attempt.
func wrapH5SendResult(err error) error {
	if err == nil {
		return nil
	}
	var rejected *ShortlinkRejectedError
	var unsent *ShortlinkUnsentError
	if errors.As(err, &rejected) || errors.As(err, &unsent) {
		return err
	}
	return &H5AuthorizationAttemptError{Cause: err}
}
