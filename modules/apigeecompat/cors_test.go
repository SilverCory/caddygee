package apigeecompat

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func FuzzPOLCORSNoReflectionWithCredentials(f *testing.F) {
	f.Add("https://app.example.com", "https://app.example.com")
	f.Add("https://app.example.com", "https://APP.example.com")
	f.Add("https://app.example.com", "https://app.example.com.evil.net")
	f.Add("https://app.example.com", "null")
	f.Add("null", "null")
	f.Fuzz(func(t *testing.T, allowed, origin string) {
		if allowed == "" || allowed == "*" || strings.ContainsAny(allowed+origin, "\r\n\x00") {
			return
		}
		c := CORS{AllowOrigins: []string{allowed}, AllowCredentials: true}
		r := polReq("GET", "/", nil)
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		_ = c.ServeHTTP(w, r, polNoop)
		got := w.Header().Get("Access-Control-Allow-Origin")
		if got == "" {
			return
		}
		if got == "*" || !strings.EqualFold(got, allowed) {
			t.Fatalf("allow_origins [%q] with credentials reflected %q for Origin %q", allowed, got, origin)
		}
	})
}
