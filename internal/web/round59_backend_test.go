package web

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Round 59 (1): a buyer-supplied Telegram receipt document must
// never be served as a sniffable page in the panel origin. Only
// verified PNG/JPEG/WebP bytes go inline; everything else is an
// opaque attachment with nosniff + sandbox CSP.
func TestRound59ReceiptServeNeverInlineNonImage(t *testing.T) {
	pngBuf := &bytes.Buffer{}
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	if err := png.Encode(pngBuf, img); err != nil {
		t.Fatal(err)
	}
	jpgBuf := &bytes.Buffer{}
	if err := jpeg.Encode(jpgBuf, img, nil); err != nil {
		t.Fatal(err)
	}
	webp := append([]byte("RIFF\x10\x00\x00\x00WEBPVP8 "), make([]byte, 16)...)

	cases := []struct {
		name       string
		body       []byte
		wantType   string
		attachment bool
	}{
		{"html script", []byte(`<html><script>fetch('/x')</script></html>`),
			"application/octet-stream", true},
		{"svg script", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
			"application/octet-stream", true},
		{"pdf", []byte("%PDF-1.7 fake"), "application/octet-stream", true},
		{"png", pngBuf.Bytes(), "image/png", false},
		{"jpeg", jpgBuf.Bytes(), "image/jpeg", false},
		{"webp", webp, "image/webp", false},
		{"png polyglot", append(pngBuf.Bytes(), []byte("<script>alert(1)</script>")...),
			"image/png", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					if strings.HasSuffix(r.URL.Path, "/getFile") {
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(
							`{"ok":true,"result":{"file_path":"receipts/f1"}}`))
						return
					}
					_, _ = w.Write(tc.body)
				}))
			defer srv.Close()
			ws := &WebServer{telegramAPIBase: srv.URL}
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/receipt", nil)
			ws.serveSalesReceipt(rec, req,
				&salesBotOrder{ID: "o1", ReceiptFileID: "fid", ReceiptKind: "document"},
				salesBotSettings{Token: "1:test"})
			if rec.Code != http.StatusOK {
				t.Fatalf("code = %d body %q", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Type"); got != tc.wantType {
				t.Errorf("Content-Type = %q, want %q", got, tc.wantType)
			}
			dispo := rec.Header().Get("Content-Disposition")
			if tc.attachment && !strings.HasPrefix(dispo, "attachment") {
				t.Errorf("Content-Disposition = %q, want attachment", dispo)
			}
			if !tc.attachment && dispo != "" {
				t.Errorf("image receipt must stay inline, disposition %q", dispo)
			}
			if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Error("nosniff missing")
			}
			if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "sandbox") {
				t.Errorf("CSP = %q, want sandbox", csp)
			}
			if !bytes.Equal(rec.Body.Bytes(), tc.body) {
				t.Error("body changed")
			}
		})
	}
	// A tall bank-receipt screenshot (height over the logo cap)
	// is still a valid inline receipt image.
	tall := &bytes.Buffer{}
	if err := png.Encode(tall, image.NewRGBA(image.Rect(0, 0, 8, 5000))); err != nil {
		t.Fatal(err)
	}
	if ct, err := validateReceiptImageBytes(tall.Bytes()); err != nil || ct != "image/png" {
		t.Errorf("tall receipt = %q, %v", ct, err)
	}
}

// Round 59 (1) intake: only a photo or an image-MIME document is
// accepted as a receipt; a non-image document is rejected and the
// buyer is re-prompted, in the top-up flow end to end.
func TestRound59ReceiptDocumentIntake(t *testing.T) {
	for _, tc := range []struct {
		msg      *tgMessage
		wantKind string
		rejected bool
	}{
		{&tgMessage{Photo: []tgPhoto{{FileID: "p1"}}}, "photo", false},
		{&tgMessage{Document: &tgDocument{FileID: "d1", MimeType: "image/png"}}, "document", false},
		{&tgMessage{Document: &tgDocument{FileID: "d2", MimeType: "image/jpeg"}}, "document", false},
		{&tgMessage{Document: &tgDocument{FileID: "d3", MimeType: "text/html"}}, "", true},
		{&tgMessage{Document: &tgDocument{FileID: "d4", MimeType: "image/svg+xml"}}, "", true},
		{&tgMessage{Document: &tgDocument{FileID: "d5", MimeType: "application/pdf"}}, "", true},
		{&tgMessage{Document: &tgDocument{FileID: "d6"}}, "", true},
		{&tgMessage{Text: "receipt text"}, "", false},
		{nil, "", false},
	} {
		_, kind, rejected := receiptFileFromMessage(tc.msg)
		if kind != tc.wantKind || rejected != tc.rejected {
			t.Errorf("receiptFileFromMessage(%+v) = kind %q rejected %v, want %q/%v",
				tc.msg, kind, rejected, tc.wantKind, tc.rejected)
		}
	}

	h := newShopHarness(t)
	h.accept(222, "buyer")
	h.cb(222, "buyer", "menu:wallet")
	h.cb(222, "buyer", "wallet:topup")
	h.cb(222, "buyer", "topup:amount:200000")
	h.cb(222, "buyer", "topup:card")
	docUpdate := func(mime string) {
		h.next++
		body := fmt.Sprintf(`{"update_id":%d,"message":{"message_id":%d,`+
			`"from":{"id":222,"username":"buyer","first_name":"Ali"},`+
			`"chat":{"id":222,"type":"private"},`+
			`"document":{"file_id":"doc1","mime_type":%q}}}`,
			h.next, h.next, mime)
		sbWebhook(t, h.ws, h.secret, body)
	}
	docUpdate("text/html")
	if len(h.ws.loadSalesBotState().Orders) != 0 {
		t.Fatal("HTML document created a top-up order")
	}
	if text := h.fake.lastTextTo(222); !strings.Contains(text, "پذیرفته نشد") &&
		!strings.Contains(text, "not accepted") {
		t.Fatalf("rejection prompt missing: %q", text)
	}
	// The session is still waiting: an image document now lands.
	docUpdate("image/png")
	var topup *salesBotOrder
	for _, o := range h.ws.loadSalesBotState().Orders {
		if o.Kind == "topup" {
			topup = o
		}
	}
	if topup == nil || topup.ReceiptFileID != "doc1" || topup.ReceiptKind != "document" {
		t.Fatalf("image-document topup = %+v", topup)
	}
}

// Round 59 (2): a scoped webhooks:write key cannot test, enable,
// edit, re-key or delete an admin's loopback webhook; the admin
// still can, and non-loopback webhooks are unaffected.
func TestRound59ScopedKeyCannotTouchLoopbackWebhook(t *testing.T) {
	ws, h, _, cleanup := panelMulti(t)
	defer cleanup()
	w := pubReq(t, h, "POST", "/api/v1/api-keys",
		`{"name":"wh","scopes":["webhooks:write"]}`, pubMasterKey, nil)
	whKey, _ := pubData(t, w)["api_key"].(string)
	if whKey == "" {
		t.Fatalf("scoped key missing: %s", w.Body.String())
	}
	w = pubReq(t, h, "POST", "/api/v2/webhooks",
		`{"name":"local","url":"http://127.0.0.1:9999/hook","events":["ping"],"enabled":false}`,
		pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("admin loopback create = %d %s", w.Code, w.Body.String())
	}
	loopID, _ := pubData(t, w)["webhook"].(map[string]any)["id"].(string)
	storedSecret := func() string {
		for _, wh := range ws.db.LoadPublicAPIState().Webhooks {
			if wh.ID == loopID {
				return wh.Secret
			}
		}
		return ""
	}
	secretBefore := storedSecret()

	for _, tc := range []struct{ method, path, body string }{
		{"PATCH", "/api/v2/webhooks/" + loopID, `{"enabled":true}`},
		{"PATCH", "/api/v2/webhooks/" + loopID, `{"events":["order.paid"]}`},
		{"PATCH", "/api/v2/webhooks/" + loopID, `{"secret":"scoped-secret-123456"}`},
		{"PATCH", "/api/v2/webhooks/" + loopID, `{"url":"https://example.com/hook"}`},
		{"POST", "/api/v2/webhooks/" + loopID + "/rotate-secret", `{}`},
		{"POST", "/api/v2/webhooks/" + loopID + "/test", `{}`},
		{"DELETE", "/api/v2/webhooks/" + loopID, `{}`},
	} {
		w = pubReq(t, h, tc.method, tc.path, tc.body, whKey, nil)
		if w.Code != http.StatusForbidden {
			t.Errorf("scoped %s %s = %d %s, want 403",
				tc.method, tc.path, w.Code, w.Body.String())
		}
	}
	if storedSecret() != secretBefore {
		t.Error("scoped rotate/patch changed the loopback webhook secret")
	}
	for _, wh := range ws.db.LoadPublicAPIState().Webhooks {
		if wh.ID == loopID && (wh.Enabled || wh.URL != "http://127.0.0.1:9999/hook") {
			t.Errorf("loopback webhook mutated by scoped key: %+v", wh)
		}
	}

	// Admin enable + test + rotate still work (test delivery to a
	// dead loopback port fails fast and is reported, not blocked).
	w = pubReq(t, h, "PATCH", "/api/v2/webhooks/"+loopID, `{"enabled":true}`, pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("admin enable = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "POST", "/api/v2/webhooks/"+loopID+"/test", `{}`, whKey, nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("scoped test of enabled loopback = %d, want 403", w.Code)
	}
	w = pubReq(t, h, "POST", "/api/v2/webhooks/"+loopID+"/test", `{}`, pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("admin test = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "POST", "/api/v2/webhooks/"+loopID+"/rotate-secret", `{}`, pubMasterKey, nil)
	if w.Code != http.StatusOK || storedSecret() == secretBefore {
		t.Fatalf("admin rotate = %d %s", w.Code, w.Body.String())
	}

	// Non-loopback webhook: the scoped key keeps full control.
	w = pubReq(t, h, "POST", "/api/v2/webhooks",
		`{"name":"pub","url":"https://example.com/hook","events":["ping"],"enabled":false}`,
		whKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("scoped public create = %d %s", w.Code, w.Body.String())
	}
	pubID, _ := pubData(t, w)["webhook"].(map[string]any)["id"].(string)
	w = pubReq(t, h, "PATCH", "/api/v2/webhooks/"+pubID, `{"enabled":true}`, whKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("scoped public patch = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "POST", "/api/v2/webhooks/"+pubID+"/rotate-secret", `{}`, whKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("scoped public rotate = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "DELETE", "/api/v2/webhooks/"+pubID, `{}`, whKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("scoped public delete = %d %s", w.Code, w.Body.String())
	}
}

// Round 59 (3): broadcast_schedule caps — delay (no int64
// overflow into immediate send), text length, pending count.
func TestRound59BroadcastScheduleCaps(t *testing.T) {
	h := newShopHarness(t)
	schedule := func(text string, delay int64) (any, error) {
		return panelDo(t, h.ws, "broadcast_schedule", map[string]any{
			"audience": "all", "text": text, "delay_hours": delay,
		})
	}
	for _, delay := range []int64{1441, 1 << 40} {
		if _, err := schedule("hello", delay); err == nil {
			t.Errorf("delay %d accepted", delay)
		}
	}
	if _, err := schedule(strings.Repeat("س", 3001), 1); err == nil {
		t.Error("3001-rune text accepted")
	}
	if n := len(h.ws.loadSalesBotState().Shop.Scheduled); n != 0 {
		t.Fatalf("rejected schedules stored: %d", n)
	}
	res, err := schedule(strings.Repeat("س", 3000), 1440)
	if err != nil {
		t.Fatalf("boundary schedule rejected: %v", err)
	}
	sendAt := res.(map[string]any)["send_at"].(int64)
	now := time.Now().Unix()
	if sendAt < now+1439*3600 || sendAt > now+1441*3600 {
		t.Errorf("send_at = %d, now %d: not ~1440h ahead", sendAt, now)
	}
	// Pending-count cap: sent history does not count, pending does.
	h.seed(func(st *salesBotState) {
		st.Shop.Scheduled = nil
		for i := 0; i < maxPendingScheduled; i++ {
			st.Shop.Scheduled = append(st.Shop.Scheduled, salesScheduledBroadcast{
				ID: fmt.Sprint(i), Text: "x", SendAt: now + 3600, SentAt: now,
			})
		}
	})
	if _, err := schedule("after sent history", 1); err != nil {
		t.Fatalf("sent history blocked scheduling: %v", err)
	}
	h.seed(func(st *salesBotState) {
		st.Shop.Scheduled = nil
		for i := 0; i < maxPendingScheduled; i++ {
			st.Shop.Scheduled = append(st.Shop.Scheduled, salesScheduledBroadcast{
				ID: fmt.Sprint(i), Text: "x", SendAt: now + 3600,
			})
		}
	})
	if _, err := schedule("one too many", 1); err == nil {
		t.Error("pending cap not enforced")
	}
}

// Round 59 (4): Residesh create validation — exact ref, 16-digit
// card, positive pay_toman not below the order amount.
func TestRound59ResideshCreateValidation(t *testing.T) {
	payload := ""
	newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		jsonReply(w, payload)
	})
	def, cfg := gwTestCfg("residesh", map[string]string{
		"base_url": "https://pay.example.org", "api_key": "key1"})
	create := func() error {
		_, _, _, err := gatewayCreate(context.Background(), def, cfg,
			150000, "ord1", "https://panel.example.org/cb")
		return err
	}
	valid := `"order_id":"ro1","ref":"ord1","pay_toman":150123,` +
		`"card_number":"6037-0000-0000-0000","card_holder":"Holder","bank":"Bank"`
	payload = "{" + valid + "}"
	if err := create(); err != nil {
		t.Fatalf("valid residesh create rejected: %v", err)
	}
	// pay_toman exactly the order amount is fine.
	payload = "{" + strings.Replace(valid, "150123", "150000", 1) + "}"
	if err := create(); err != nil {
		t.Fatalf("pay_toman == amount rejected: %v", err)
	}
	bad := map[string]string{
		"missing ref":      strings.Replace(valid, `"ref":"ord1",`, "", 1),
		"wrong ref":        strings.Replace(valid, `"ref":"ord1"`, `"ref":"ord2"`, 1),
		"card 15 digits":   strings.Replace(valid, "6037-0000-0000-0000", "6037-0000-0000-000", 1),
		"card 17 digits":   strings.Replace(valid, "6037-0000-0000-0000", "6037-0000-0000-00000", 1),
		"card empty":       strings.Replace(valid, `"6037-0000-0000-0000"`, `""`, 1),
		"pay_toman zero":   strings.Replace(valid, "150123", "0", 1),
		"pay_toman neg":    strings.Replace(valid, "150123", "-5", 1),
		"pay_toman below":  strings.Replace(valid, "150123", "149999", 1),
		"pay_toman absent": strings.Replace(valid, `"pay_toman":150123,`, "", 1),
	}
	for name, p := range bad {
		payload = "{" + p + "}"
		if err := create(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
