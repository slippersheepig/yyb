// Package qbbrowser describes the QQ Browser standalone WeChat login service.
package qbbrowser

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	HostAppID      = "wx0dbc1ae97f156c38"
	BufferURL      = "https://kde.qq.com/trpc.ad.wx_oauth_svr.WxOauthHttpSvr/GetWxLoginBuffer"
	SuccessErrCode = 0
)

type TokenRejectedError struct{ Code int }

func (e *TokenRejectedError) Error() string {
	return fmt.Sprintf("QQBrowser login buffer rejected: code=%d", e.Code)
}

type Credentials struct {
	QBAccessToken  string `json:"qb_access_token"`
	WXRefreshToken string `json:"wx_refresh_token,omitempty"`
	UserID         string `json:"user_id"`
	OpenID         string `json:"openid,omitempty"`
	UnionID        string `json:"unionid,omitempty"`
	GUID           string `json:"guid"`
	Nickname       string `json:"nickname"`
	QBRNCookie     string `json:"qbrn_cookie,omitempty"`
}

func (c Credentials) Validate() error {
	if strings.TrimSpace(c.QBAccessToken) == "" || (strings.TrimSpace(c.UserID) == "" && !c.CanRefresh()) {
		return errors.New("invalid QQBrowser credentials")
	}
	if len(c.QBRNCookie) > 8192 || strings.ContainsAny(c.QBRNCookie, "\r\n") {
		return errors.New("invalid QQBrowser device header")
	}
	return nil
}

func (c Credentials) CanRefresh() bool {
	return strings.TrimSpace(c.OpenID) != "" && strings.TrimSpace(c.WXRefreshToken) != ""
}

func (c Credentials) Identity() string {
	if c.OpenID != "" {
		return "qbbrowser:" + c.OpenID
	}
	return "qbbrowser:" + c.UserID
}

func FetchBuffer(ctx context.Context, client *http.Client, creds Credentials) (string, error) {
	if err := creds.Validate(); err != nil {
		return "", err
	}
	if client == nil {
		client = &http.Client{}
	}
	input := map[string]any{
		"access_token": creds.QBAccessToken,
		"appid":        HostAppID,
	}
	if creds.UserID != "" {
		input["user_id"], input["guid"] = creds.UserID, creds.GUID
	}
	body, _ := json.Marshal(input)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, BufferURL, strings.NewReader(string(body)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", clientUserAgent)
	if creds.QBRNCookie != "" {
		req.Header.Set("x-qbrn-cookie", creds.QBRNCookie)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("QQBrowser buffer transport failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("QQBrowser buffer HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1_000_001))
	if err != nil {
		return "", errors.New("invalid QQBrowser buffer response")
	}
	var out struct {
		LoginBuffer string          `json:"login_buffer"`
		ErrCode     json.RawMessage `json:"err_code"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", errors.New("invalid QQBrowser buffer response")
	}
	if len(out.ErrCode) != 0 {
		var code *int
		if json.Unmarshal(out.ErrCode, &code) != nil || code == nil {
			return "", errors.New("invalid QQBrowser business code")
		}
		if *code != SuccessErrCode {
			return "", &TokenRejectedError{Code: *code}
		}
	}
	if strings.TrimSpace(out.LoginBuffer) == "" {
		return "", errors.New("QQBrowser response has no login buffer")
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(out.LoginBuffer))
	if err != nil {
		return "", errors.New("invalid QQBrowser ticket encoding")
	}
	fields, err := parsePBFields(decoded)
	if err != nil || len(fields[1]) == 0 || len(fields[2]) == 0 || string(fields[3]) != HostAppID {
		return "", errors.New("QQBrowser ticket provider mismatch")
	}
	return strings.TrimSpace(out.LoginBuffer), nil
}

func parsePBFields(raw []byte) (map[int][]byte, error) {
	fields := map[int][]byte{}
	for len(raw) > 0 {
		tag, n := binary.Uvarint(raw)
		if n <= 0 || tag>>3 == 0 {
			return nil, errors.New("malformed tag")
		}
		num := int(tag >> 3)
		wire := int(tag & 7)
		raw = raw[n:]
		if wire != 2 {
			if num <= 3 {
				return nil, errors.New("ticket field must be bytes")
			}
			skipped, err := skipPBValue(wire, raw)
			if err != nil {
				return nil, err
			}
			raw = raw[skipped:]
			continue
		}
		ln, lnBytes := binary.Uvarint(raw)
		if lnBytes <= 0 || ln > uint64(len(raw)-lnBytes) {
			return nil, errors.New("malformed bytes")
		}
		raw = raw[lnBytes:]
		v := raw[:int(ln)]
		raw = raw[int(ln):]
		if num <= 3 && len(fields[num]) != 0 {
			return nil, errors.New("duplicate ticket field")
		}
		fields[num] = v
	}
	return fields, nil
}
