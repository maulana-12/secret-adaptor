//go:build integration

package hashicorp

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	vault "github.com/hashicorp/vault/api"
	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// TestIntegrationVaultKVv2 exercises the adaptor against a real Vault KV v2
// mount. It requires VAULT_ADDR and VAULT_TOKEN; otherwise it is skipped.
// VAULT_NAMESPACE and VAULT_MOUNT are optional. Run with:
//
//	VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=root \
//	  go test -tags integration -run TestIntegrationVaultKVv2 ./...
func TestIntegrationVaultKVv2(t *testing.T) {
	address := os.Getenv("VAULT_ADDR")
	token := os.Getenv("VAULT_TOKEN")
	if address == "" || token == "" {
		t.Skip("VAULT_ADDR and VAULT_TOKEN are required")
	}
	namespace := os.Getenv("VAULT_NAMESPACE")
	mount := os.Getenv("VAULT_MOUNT")
	effectiveMount := strings.Trim(mount, "/")
	if effectiveMount == "" {
		effectiveMount = DefaultMount
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	a, err := New(Config{
		Address:   address,
		Token:     token,
		Namespace: namespace,
		Mount:     mount,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	key := fmt.Sprintf("spa-integration-%d", time.Now().UnixNano())
	ref := secret.Ref{Adaptor: a.Name(), Key: key}

	admin, err := vault.NewClient(&vault.Config{Address: address})
	if err != nil {
		t.Fatalf("admin client: %v", err)
	}
	admin.SetToken(token)
	if namespace != "" {
		admin.SetNamespace(namespace)
	} else {
		admin.ClearNamespace()
	}
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		if err := admin.KVv2(effectiveMount).DeleteMetadata(cleanupCtx, key); err != nil {
			t.Logf("cleanup DeleteMetadata: %v", err)
		}
	}()

	put := func(payload []byte) {
		t.Helper()
		buf, err := secret.NewBuffer(append([]byte(nil), payload...))
		if err != nil {
			t.Skipf("locked memory unavailable: %v", err)
		}
		defer func() { _ = buf.Destroy() }()
		if err := a.Put(ctx, ref, buf); err != nil {
			t.Fatalf("Put: %v", err)
		}
	}

	oldPayload := []byte("spa1|1|it-old|opaque-ciphertext-old")
	newPayload := []byte("spa1|1|it-new|opaque-ciphertext-new")

	put(oldPayload)
	v1, err := a.Version(ctx, ref)
	if err != nil || v1 == "" {
		t.Fatalf("Version after first Put = (%q, %v)", v1, err)
	}
	got, err := a.Get(ctx, ref)
	if err != nil || !bytes.Equal(got, oldPayload) {
		t.Fatalf("Get after first Put = (%q, %v), want %q", got, err, oldPayload)
	}

	put(newPayload)
	v2, err := a.Version(ctx, ref)
	if err != nil || v2 == "" || v2 == v1 {
		t.Fatalf("Version after second Put = (%q, %v), want change from %q", v2, err, v1)
	}

	// Grace period: previous version stays readable by explicit pin.
	gotOld, err := a.Get(ctx, secret.Ref{Adaptor: a.Name(), Key: key, Version: v1})
	if err != nil || !bytes.Equal(gotOld, oldPayload) {
		t.Fatalf("Get pinned old version = (%q, %v), want %q", gotOld, err, oldPayload)
	}
	gotNew, err := a.Get(ctx, ref)
	if err != nil || !bytes.Equal(gotNew, newPayload) {
		t.Fatalf("Get latest = (%q, %v), want %q", gotNew, err, newPayload)
	}

	// Missing/unknown pinned version must fail closed (nil payload).
	if gotMissing, err := a.Get(ctx, secret.Ref{Adaptor: a.Name(), Key: key, Version: "999999"}); err == nil || gotMissing != nil {
		t.Fatalf("Get missing version = (%q, %v), want error + nil", gotMissing, err)
	}
}
