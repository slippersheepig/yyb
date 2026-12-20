package qr

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestAppstoreSubscribePingLive(t *testing.T) {
	if os.Getenv("YYB_LIVE_PROBE") != "1" {
		t.Skip("set YYB_LIVE_PROBE=1 to run the live subscribe probe")
	}
	t.Cleanup(StopAllDeviceSubscriptions)
	c := NewClient(20 * time.Second)
	img, err := c.GetQRCodeImageForProduct(context.Background(), "appstore")
	if err != nil {
		t.Fatalf("live appstore QR flow failed: %v", err)
	}
	if len(img.ImageBytes) == 0 {
		t.Fatal("QR image is empty")
	}
	if !img.Session.DeviceLinkAlive() {
		t.Fatalf("subscribe link is not alive after QR creation")
	}
	if err := EnsureAccountDeviceSubscription(context.Background(), "appstore", img.Session.ClientGUID, img.Session.Qimei36, "", false); err != nil {
		t.Fatalf("EnsureAccountDeviceSubscription() failed: %v", err)
	}
	t.Logf("registered device guid %s (qimei36=%s) against %s; QR session %s ready (uuid=%s); subscribe link alive",
		img.Session.ClientGUID, img.Session.Qimei36, appstoreSubscribeURL, img.Session.ID, img.Session.WXUUID)
}
