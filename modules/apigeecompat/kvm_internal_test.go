package apigeecompat

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestSecurity_POL03_KVMCollectionNotTenantSettable(t *testing.T) {
	_, err := polParse(t, "kvm {\n map_name secrets\n collection apps\n}", parseKVMCaddyfile)
	if err == nil {
		t.Error("kvm accepted `collection apps`: a fragment can read any Firestore collection with the gateway's credentials")
	}
}

func TestSecurity_POL03_KVMDocumentCannotOverwriteUnrelatedFlowVars(t *testing.T) {
	cl := polEmulator(t)
	ctx := context.Background()
	if _, err := cl.Collection("kvm").Doc("shared-config").Set(ctx, map[string]interface{}{
		"backendUrl":             "https://backend.example.com",
		"environment.name":       "attacker-env",
		"verifyapikey.VK.app_id": "forged-app",
	}); err != nil {
		t.Fatal(err)
	}
	k := &KVM{MapName: "shared-config", Collection: "kvm", fsClient: cl, logger: zap.NewNop(), kvCache: newTTLCache[map[string]string](time.Minute)}
	fs := polFS()
	fs.Set("environment.name", "prod")
	_ = k.ServeHTTP(httptest.NewRecorder(), polReq("GET", "/", fs), polNoop)
	if v := fs.GetString("environment.name"); v != "prod" {
		t.Errorf("KVM document overwrote environment.name with %q; only the keys the policy gets may be copied", v)
	}
	if v := fs.GetString("verifyapikey.VK.app_id"); v != "" {
		t.Errorf("KVM document set verifyapikey.VK.app_id=%q", v)
	}
}
