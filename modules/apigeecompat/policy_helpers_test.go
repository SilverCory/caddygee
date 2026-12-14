package apigeecompat

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func polCtx() caddy.Context { return caddy.Context{Context: context.Background()} }

func polFS() *FlowState { return &FlowState{vars: map[string]interface{}{}} }

func polReq(method, target string, fs *FlowState) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	if fs != nil {
		r = r.WithContext(context.WithValue(r.Context(), flowStateKey, fs))
	}
	return r
}

type polNextRec struct{ ran atomic.Bool }

func (n *polNextRec) ServeHTTP(w http.ResponseWriter, r *http.Request) error {
	n.ran.Store(true)
	return nil
}

var polNoop = caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { return nil })

func polParse(t testing.TB, src string, parse func(httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error)) (caddyhttp.MiddlewareHandler, error) {
	t.Helper()
	return parse(httpcaddyfile.Helper{Dispenser: caddyfile.NewTestDispenser(src)})
}

// polEmulator returns a Firestore client on the emulator, or skips.
func polEmulator(t *testing.T) *firestore.Client {
	t.Helper()
	if os.Getenv("FIRESTORE_EMULATOR_HOST") == "" {
		t.Skip("FIRESTORE_EMULATOR_HOST not set")
	}
	cl, err := firestore.NewClient(context.Background(), fmt.Sprintf("pol-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatalf("firestore client: %v", err)
	}
	t.Cleanup(func() { cl.Close() })
	return cl
}

// polDeadFirestore returns a client whose every call fails, without the emulator.
func polDeadFirestore(t *testing.T) *firestore.Client {
	t.Helper()
	t.Setenv("FIRESTORE_EMULATOR_HOST", "")
	cl, err := firestore.NewClient(context.Background(), "pol-dead",
		option.WithEndpoint("127.0.0.1:1"),
		option.WithoutAuthentication(),
		option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
	)
	if err != nil {
		t.Fatalf("firestore client: %v", err)
	}
	t.Cleanup(func() { cl.Close() })
	return cl
}
