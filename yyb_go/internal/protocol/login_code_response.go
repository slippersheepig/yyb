package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

var (
	ErrLoginCodeMalformed   = errors.New("wx.login returned a malformed response")
	ErrLoginCodeUnavailable = errors.New("wx.login returned empty code")
)

// LoginCodeRejectedError captures an explicit non-zero business status from
// wx_login_transfer (outer[1]) or JSLoginResponse (outer[2].1 / outer[2].2).
// Business rejections must never trigger session rebuilds or OAuth refreshes.
type LoginCodeRejectedError struct {
	Stage string
	Code  int32
}

func (e *LoginCodeRejectedError) Error() string {
	return fmt.Sprintf("wx.login %s rejected: code=%d", e.Stage, e.Code)
}

func IsBusinessResponseRejection(err error) bool {
	var login *LoginCodeRejectedError
	var h5 *ErrH5OAuthBusinessRejected
	var a8 *ErrH5A8KeyBusinessRejected
	return errors.As(err, &login) || errors.As(err, &h5) || errors.As(err, &a8)
}

type loginResponseField struct {
	wire int
	n    uint64
	b    []byte
}

func loginResponseFields(raw []byte) (map[int]loginResponseField, error) {
	fields := make(map[int]loginResponseField)
	for len(raw) > 0 {
		tag, n := binary.Uvarint(raw)
		if n <= 0 {
			return nil, ErrLoginCodeMalformed
		}
		number := int(tag >> 3)
		wire := int(tag & 7)
		if number < 1 {
			return nil, ErrLoginCodeMalformed
		}
		raw = raw[n:]
		field := loginResponseField{wire: wire}
		switch wire {
		case 0: // varint
			val, vn := binary.Uvarint(raw)
			if vn <= 0 {
				return nil, ErrLoginCodeMalformed
			}
			field.n = val
			raw = raw[vn:]
		case 1: // fixed64
			if len(raw) < 8 {
				return nil, ErrLoginCodeMalformed
			}
			raw = raw[8:]
		case 2: // length-delimited
			ln, lnBytes := binary.Uvarint(raw)
			if lnBytes <= 0 || ln > uint64(len(raw)-lnBytes) {
				return nil, ErrLoginCodeMalformed
			}
			raw = raw[lnBytes:]
			field.b = raw[:int(ln)]
			raw = raw[int(ln):]
		case 5: // fixed32
			if len(raw) < 4 {
				return nil, ErrLoginCodeMalformed
			}
			raw = raw[4:]
		default:
			return nil, ErrLoginCodeMalformed
		}
		if number <= 3 {
			if _, duplicate := fields[number]; duplicate {
				return nil, ErrLoginCodeMalformed
			}
			fields[number] = field
		}
	}
	return fields, nil
}

func parseLoginCodeResponse(raw []byte) ([]byte, error) {
	outer, err := loginResponseFields(raw)
	if err != nil {
		return nil, err
	}
	body, ok := outer[2]
	if !ok {
		if transfer, present := outer[1]; present {
			if rejection, handled := parseTransferRejection(transfer); handled {
				return nil, rejection
			}
		}
		return nil, ErrLoginCodeUnavailable
	}
	if body.wire != 2 {
		return nil, ErrLoginCodeMalformed
	}
	fields, err := loginResponseFields(body.b)
	if err != nil {
		return nil, err
	}
	for _, status := range []struct {
		number int
		stage  string
	}{{1, "jslogin_business"}, {2, "jslogin_result"}} {
		field, present := fields[status.number]
		if !present {
			continue
		}
		if field.wire != 2 {
			return nil, ErrLoginCodeMalformed
		}
		base, err := loginResponseFields(field.b)
		if err != nil {
			return nil, err
		}
		if ret, present := base[1]; present {
			if ret.wire != 0 {
				return nil, ErrLoginCodeMalformed
			}
			if code := int32(ret.n); code != 0 {
				return nil, &LoginCodeRejectedError{Stage: status.stage, Code: code}
			}
		}
	}
	code, ok := fields[3]
	if !ok || (code.wire == 2 && len(code.b) == 0) {
		return nil, ErrLoginCodeUnavailable
	}
	if code.wire != 2 {
		return nil, ErrLoginCodeMalformed
	}
	return code.b, nil
}

func parseTransferRejection(field loginResponseField) (error, bool) {
	ret := field
	if field.wire == 2 {
		base, err := loginResponseFields(field.b)
		if err != nil {
			return err, true
		}
		var ok bool
		ret, ok = base[1]
		if !ok {
			return nil, false
		}
	} else if field.wire != 0 {
		return ErrLoginCodeMalformed, true
	}
	if ret.wire != 0 {
		return ErrLoginCodeMalformed, true
	}
	if code := int32(ret.n); code != 0 {
		return &LoginCodeRejectedError{Stage: "wx_login_transfer", Code: code}, true
	}
	return nil, false
}
