package qr

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestAppstoreSubscribePingLive 会真实连接应用宝设备网关、发送登记帧并确认收到 ack，
// 随后走一遍应用宝二维码生成流程（不含扫码），并确认登记长连接在回调前仍在线。
// 用于部署环境验证出网连通性与 #202 风控要求；默认跳过，设置 YYB_LIVE_PROBE=1 后运行：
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
	t.Cleanup(img.Session.Close)
	if len(img.ImageBytes) == 0 {
		t.Fatal("QR image is empty")
	}
	if !img.Session.DeviceLinkAlive() {
		t.Fatalf("subscribe link is not alive after QR creation")
	}
	// 回调前的 Ensure 必须成功，否则 pcyyb_oauth 会被网关以 403 拒绝。
	if err := img.Session.deviceLink.Ensure(context.Background()); err != nil {
		t.Fatalf("Ensure() before callback failed: %v", err)
	}
	t.Logf("registered device guid %s (qimei36=%s) against %s; QR session %s ready (uuid=%s); subscribe link alive",
		img.Session.ClientGUID, img.Session.Qimei36, appstoreSubscribeURL, img.Session.ID, img.Session.WXUUID)
}
