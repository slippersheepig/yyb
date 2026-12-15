package qr

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestAppstoreSubscribePingLive 会真实连接应用宝设备网关并发送一次心跳帧，
// 随后走一遍应用宝二维码生成流程（不含扫码），用于部署环境验证出网连通性。
// 默认跳过，设置 YYB_LIVE_PROBE=1 后运行：
//
//	YYB_LIVE_PROBE=1 go test ./internal/qr -run TestAppstoreSubscribePingLive -v
func TestAppstoreSubscribePingLive(t *testing.T) {
	if os.Getenv("YYB_LIVE_PROBE") != "1" {
		t.Skip("set YYB_LIVE_PROBE=1 to run the live subscribe probe")
	}
	c := NewClient(20 * time.Second)
	img, err := c.GetQRCodeImageForProduct(context.Background(), "appstore")
	if err != nil {
		t.Fatalf("live appstore QR flow failed: %v", err)
	}
	if len(img.ImageBytes) == 0 {
		t.Fatal("QR image is empty")
	}
	t.Logf("registered device guid %s against %s; QR session %s ready (uuid=%s, qimei36=%s)",
		img.Session.ClientGUID, appstoreSubscribeURL, img.Session.ID, img.Session.WXUUID, img.Session.Qimei36)
}
