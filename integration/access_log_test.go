//go:build integration

package integration_test

import (
	"testing"
	"time"
)

// TestSecurity_SYS01_AccessLogRedactsCredentials checks that API keys and debug
// tokens sent by clients never appear in Caddy's log output.
func TestSecurity_SYS01_AccessLogRedactsCredentials(t *testing.T) {
	gw, _ := sysStartGateway(t, false)
	rec := &sysRecorder{}
	sysMustDeploy(t, gw, "tenant-a", "orders", sysFragment(t, "tenant-a-orders.caddyfile", rec.upstream(t, "A")))
	debugToken := gw.IssueDebugToken()

	secrets := map[string]string{
		"X-Api-Key header":      "HDRKEY" + sysRandHex(6),
		"apikey query":          "QRYKEY" + sysRandHex(6),
		"X-Apigee-Debug header": debugToken,
		"_debug query":          debugToken,
	}
	var leaks []<-chan string
	var names []string
	for name, s := range secrets {
		leaks = append(leaks, gw.caddyLog.Watch(s))
		names = append(names, name)
	}
	logged := gw.caddyLog.Watch("handled request")
	sysRaw(t, gw, sysReq("GET", "/orders/list?apikey="+secrets["apikey query"]+"&_debug="+debugToken,
		"X-Api-Key", secrets["X-Api-Key header"], "X-Apigee-Debug", debugToken))
	select {
	case <-logged:
	case <-time.After(3 * time.Second):
		t.Fatal("no access log line was written")
	}
	time.Sleep(200 * time.Millisecond)
	for i, ch := range leaks {
		select {
		case line := <-ch:
			t.Errorf("%s value written to the log: %.300s", names[i], line)
		default:
		}
	}
}
