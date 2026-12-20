package qr

import (
	"log"
	"os"
	"strings"
	"sync"
)

const (
	// legacySharedQimei36 是早期版本曾共享的硬编码值，已被风控拉黑，必须弃用。
	legacySharedQimei36 = "40c13e04ccc4ffd286e095a9300015718618"

	envAppstoreQimei36     = "YYB_APPSTORE_QIMEI36"
	envAppstoreClientID    = "YYB_APPSTORE_CLIENT_ID"
	envAppstoreQimeiUUID42 = "YYB_APPSTORE_QIMEI_UUID42"
	envAppstoreFingerprint = "YYB_APPSTORE_QIMEI_FINGERPRINT"
	envAppstoreQimeiH38    = "YYB_APPSTORE_QIMEI_H38"
	envAppstoreQimeiQ36    = "YYB_APPSTORE_QIMEI_Q36"
)

type appstoreDeviceProfile struct {
	Qimei36     string
	ClientID    string
	UUID42      string
	Fingerprint string
	H38         string
	Q36         string
}

func IsLegacySharedAppstoreQimei36(q string) bool {
	return strings.EqualFold(strings.TrimSpace(q), legacySharedQimei36)
}

var (
	invalidAppstoreQimeiMu   sync.Mutex
	lastInvalidAppstoreQimei string
)

// IsPCAppstoreQimei36 判断 qimei36 是否为 PC 端 cpt=1 渠道签发的 3000 型设备标识。
func IsPCAppstoreQimei36(q string) bool {
	s := normalizeAppstoreQimei36(q)
	if len(s) != 36 {
		return false
	}
	return s[24:28] == "3000"
}

func logIgnoredAppstoreQimeiEnv(raw, reason string) {
	key := raw + "|" + reason
	invalidAppstoreQimeiMu.Lock()
	if lastInvalidAppstoreQimei != key {
		lastInvalidAppstoreQimei = key
		log.Printf("yyb-appstore: 环境变量 %s %s，已忽略", envAppstoreQimei36, reason)
	}
	invalidAppstoreQimeiMu.Unlock()
}

// currentAppstoreProfile 读取环境变量中的真实设备标识；未配置、格式非法、命中旧共享值或非 PC 端 3000 型时返回零值。
func currentAppstoreProfile() appstoreDeviceProfile {
	raw := strings.TrimSpace(os.Getenv(envAppstoreQimei36))
	if raw == "" {
		return appstoreDeviceProfile{}
	}
	qimei := normalizeAppstoreQimei36(raw)
	if qimei == "" {
		logIgnoredAppstoreQimeiEnv(raw, "格式无效（需 36 位十六进制）")
		return appstoreDeviceProfile{}
	}
	if IsLegacySharedAppstoreQimei36(qimei) {
		logIgnoredAppstoreQimeiEnv(raw, "为已风控拉黑的旧共享默认值")
		return appstoreDeviceProfile{}
	}
	if !IsPCAppstoreQimei36(qimei) {
		logIgnoredAppstoreQimeiEnv(raw, "不是 PC 端 3000 型设备标识")
		return appstoreDeviceProfile{}
	}
	return appstoreDeviceProfile{
		Qimei36:     qimei,
		ClientID:    strings.TrimSpace(os.Getenv(envAppstoreClientID)),
		UUID42:      strings.ToLower(strings.TrimSpace(os.Getenv(envAppstoreQimeiUUID42))),
		Fingerprint: strings.ToLower(strings.TrimSpace(os.Getenv(envAppstoreFingerprint))),
		H38:         strings.ToLower(strings.TrimSpace(os.Getenv(envAppstoreQimeiH38))),
		Q36:         strings.ToLower(strings.TrimSpace(os.Getenv(envAppstoreQimeiQ36))),
	}
}

func RealAppstoreQimei36() string {
	return currentAppstoreProfile().Qimei36
}

func realAppstoreQimei36() string { return RealAppstoreQimei36() }

func DerivedAppstoreQimei36(guid string) string {
	return derivedQimei36(guid)
}

// EffectiveAppstoreQimei36 计算账号当前应使用的 qimei36。
func EffectiveAppstoreQimei36(guid, boundQimei string) string {
	if p := currentAppstoreProfile(); p.Qimei36 != "" {
		return p.Qimei36
	}
	q := normalizeAppstoreQimei36(boundQimei)
	if q == "" || IsLegacySharedAppstoreQimei36(q) || !IsPCAppstoreQimei36(q) {
		return derivedQimei36(guid)
	}
	return q
}

func appstoreDeviceCookies(guid, qimei string) []appstoreDeviceCookie {
	cookies := []appstoreDeviceCookie{
		{Name: "guid", Value: guid},
		{Name: "qimei36", Value: qimei},
	}
	p := currentAppstoreProfile()
	if p.Qimei36 == "" || !strings.EqualFold(p.Qimei36, strings.TrimSpace(qimei)) {
		return cookies
	}
	if p.UUID42 != "" {
		cookies = append(cookies, appstoreDeviceCookie{Name: "_qimei_uuid42", Value: p.UUID42})
	}
	if p.Fingerprint != "" {
		cookies = append(cookies, appstoreDeviceCookie{Name: "_qimei_fingerprint", Value: p.Fingerprint})
	}
	if p.H38 != "" {
		cookies = append(cookies, appstoreDeviceCookie{Name: "_qimei_h38", Value: p.H38})
	}
	if p.Q36 != "" {
		cookies = append(cookies, appstoreDeviceCookie{Name: "_qimei_q36", Value: p.Q36})
	}
	if p.ClientID != "" {
		cookies = append(cookies, appstoreDeviceCookie{Name: "yybClient-id", Value: p.ClientID})
	}
	return cookies
}

type appstoreDeviceCookie struct {
	Name  string
	Value string
}
