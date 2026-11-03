package traefikx402

import (
	"encoding/base64"
	"net/http"
	"sync/atomic"
	"testing"
)

const settleOK = `{"success":true,"transaction":"0x1","network":"eip155:84532"}`

func TestUnknownSettlementKeepsReplayGuard(t *testing.T) {
	pending := `{"success":false,"errorReason":"settlement_pending","transaction":"0xabc","network":"eip155:84532"}`
	tests := []struct {
		name         string
		mode         string
		settle       string
		code         int
		wantFirst    int
		wantUpstream int32
		wantRetry    int
	}{
		{"after/pending", settleAfter, pending, 200, 402, 1, 402},
		{"after/transport error", settleAfter, `oops`, 502, 500, 1, 402},
		{"before/pending", settleBefore, pending, 200, 402, 0, 402},
		{"before/transport error", settleBefore, `oops`, 502, 500, 0, 402},
		{"after/definite failure", settleAfter, `{"success":false,"errorReason":"insufficient_funds"}`, 200, 402, 2, 200},
		{"before/definite failure", settleBefore, `{"success":false,"errorReason":"insufficient_funds"}`, 200, 402, 1, 200},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeFacilitator(t)
			f.settleResp, f.settleCode = tc.settle, tc.code
			c := baseConfig(f)
			c.Settlement = tc.mode
			var calls int32
			p := newTestPlugin(t, c, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&calls, 1)
				_, _ = w.Write([]byte("ok"))
			}))
			hdr := map[string]string{headerSignature: payHeader(t, usdcAccept())}
			if rec := do(p, "GET", "http://api.test/premium/x", hdr); rec.Code != tc.wantFirst {
				t.Fatalf("first status %d, want %d", rec.Code, tc.wantFirst)
			}
			f.mu.Lock()
			f.settleResp, f.settleCode = settleOK, 200
			f.mu.Unlock()
			rec := do(p, "GET", "http://api.test/premium/x", hdr)
			if rec.Code != tc.wantRetry {
				t.Fatalf("retry status %d, want %d", rec.Code, tc.wantRetry)
			}
			if tc.wantRetry == 402 {
				contains(t, rec.Body.String(), reasonReplay)
			}
			if got := atomic.LoadInt32(&calls); got != tc.wantUpstream {
				t.Fatalf("upstream ran %d times", got)
			}
		})
	}
}

func TestReplayGuardIgnoresEncoding(t *testing.T) {
	f := newFakeFacilitator(t)
	p := newTestPlugin(t, baseConfig(f), okUpstream("ok"))
	sig := payHeader(t, usdcAccept())
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		t.Fatal(err)
	}
	variants := map[string]string{
		"raw std":      base64.RawStdEncoding.EncodeToString(raw),
		"url":          base64.URLEncoding.EncodeToString(raw),
		"raw url":      base64.RawURLEncoding.EncodeToString(raw),
		"padded space": " " + sig + " ",
	}
	if rec := do(p, "GET", "http://api.test/premium/x", map[string]string{headerSignature: sig}); rec.Code != 200 {
		t.Fatalf("first: %d", rec.Code)
	}
	for name, v := range variants {
		t.Run(name, func(t *testing.T) {
			rec := do(p, "GET", "http://api.test/premium/x", map[string]string{headerSignature: v})
			if rec.Code != 402 {
				t.Fatalf("re-encoded replay got %d", rec.Code)
			}
			contains(t, rec.Body.String(), reasonReplay)
		})
	}
}

func TestFacilitator5xxJSONIsNotAVerdict(t *testing.T) {
	for _, mode := range []string{settleAfter, settleBefore} {
		t.Run(mode, func(t *testing.T) {
			f := newFakeFacilitator(t)
			f.settleResp, f.settleCode = `{"success":false,"errorReason":"upstream_down"}`, 503
			c := baseConfig(f)
			c.Settlement = mode
			p := newTestPlugin(t, c, okUpstream("ok"))
			hdr := map[string]string{headerSignature: payHeader(t, usdcAccept())}
			rec := do(p, "GET", "http://api.test/premium/x", hdr)
			if rec.Code != 500 {
				t.Fatalf("settle 503: status %d", rec.Code)
			}
			contains(t, rec.Body.String(), reasonUnexpectedSettle)
			if rec = do(p, "GET", "http://api.test/premium/x", hdr); rec.Code != 402 {
				t.Fatalf("retry status %d, guard must stay claimed", rec.Code)
			}
		})
	}
	f := newFakeFacilitator(t)
	f.verifyResp, f.verifyCode = `{"isValid":false,"invalidReason":"x"}`, 503
	p := newTestPlugin(t, baseConfig(f), okUpstream("ok"))
	rec := do(p, "GET", "http://api.test/premium/x", map[string]string{headerSignature: payHeader(t, usdcAccept())})
	if rec.Code != 500 {
		t.Fatalf("verify 503: status %d", rec.Code)
	}
}

func TestFacilitatorNonVerdictBodyIsAnError(t *testing.T) {
	tests := []struct {
		name, body string
		code       int
	}{
		{"401 unauthorized", `{"error":"unauthorized"}`, 401},
		{"429 rate limit", `{"error":"slow down"}`, 429},
		{"200 without verdict", `{}`, 200},
	}
	for _, tc := range tests {
		t.Run("verify/"+tc.name, func(t *testing.T) {
			f := newFakeFacilitator(t)
			f.verifyResp, f.verifyCode = tc.body, tc.code
			p := newTestPlugin(t, baseConfig(f), okUpstream("ok"))
			rec := do(p, "GET", "http://api.test/premium/x", map[string]string{headerSignature: payHeader(t, usdcAccept())})
			if rec.Code != 500 {
				t.Fatalf("status %d, want 500", rec.Code)
			}
			contains(t, rec.Body.String(), reasonUnexpectedVerify)
		})
		t.Run("settle/"+tc.name, func(t *testing.T) {
			f := newFakeFacilitator(t)
			f.settleResp, f.settleCode = tc.body, tc.code
			p := newTestPlugin(t, baseConfig(f), okUpstream("ok"))
			hdr := map[string]string{headerSignature: payHeader(t, usdcAccept())}
			rec := do(p, "GET", "http://api.test/premium/x", hdr)
			if rec.Code != 500 {
				t.Fatalf("status %d, want 500", rec.Code)
			}
			contains(t, rec.Body.String(), reasonUnexpectedSettle)
		})
	}
}

func TestFailedSettlementDropsUpstreamHeaders(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Paid-Data", "secret")
		w.Header().Set("Location", "/private")
		_, _ = w.Write([]byte("hello"))
	})
	pre := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Outer", "kept")
			next.ServeHTTP(w, r)
		})
	}
	f := newFakeFacilitator(t)
	f.settleResp = `{"success":false,"errorReason":"insufficient_funds"}`
	p := newTestPlugin(t, baseConfig(f), up)
	rec := do(pre(p), "GET", "http://api.test/premium/x", map[string]string{headerSignature: payHeader(t, usdcAccept())})
	if rec.Code != 402 {
		t.Fatalf("status %d", rec.Code)
	}
	for _, h := range []string{"X-Paid-Data", "Location"} {
		if v := rec.Header().Get(h); v != "" {
			t.Fatalf("upstream header %s=%q leaked to an unpaid response", h, v)
		}
	}
	if rec.Header().Get("X-Outer") != "kept" {
		t.Fatal("header set before the plugin was dropped")
	}
}

func TestChallengeConversionDropsUpstreamHeaders(t *testing.T) {
	f := newFakeFacilitator(t)
	c := baseConfig(f)
	c.ChallengeStatuses = []int{401}
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(401)
	})
	p := newTestPlugin(t, c, up)
	rec := do(p, "GET", "http://api.test/premium/x", nil)
	if rec.Code != 402 {
		t.Fatalf("status %d", rec.Code)
	}
	if v := rec.Header().Get("WWW-Authenticate"); v != "" {
		t.Fatalf("WWW-Authenticate=%q on a 402", v)
	}
}
