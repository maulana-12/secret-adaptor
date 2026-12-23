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

	write := func(rotate bool, payload []byte) string {
		t.Helper()
		buf, err := secret.NewBuffer(append([]byte(nil), payload...))
		if err != nil {
			t.Skipf("locked memory unavailable: %v", err)
		}
		defer func() { _ = buf.Destroy() }()
		if rotate {
			version, err := a.Rotate(ctx, ref, buf)
			if err != nil {
				t.Fatalf("Rotate: %v", err)
			}
			return version
		}
		if err := a.Put(ctx, ref, buf); err != nil {
			t.Fatalf("Put: %v", err)
		}
		return ""
	}

	oldPayload := []byte("spa1|1|it-old|opaque-ciphertext-old")
	newPayload := []byte("spa1|1|it-new|opaque-ciphertext-new")

	write(false, oldPayload)
	versions, err := a.ListVersions(ctx, ref)
	if err != nil || len(versions) == 0 || versions[len(versions)-1].ID == "" {
		t.Fatalf("ListVersions after first Put = (%+v, %v)", versions, err)
	}
	v1 := versions[len(versions)-1].ID
	got, err := a.Get(ctx, ref)
	if err != nil || !bytes.Equal(got, oldPayload) {
		t.Fatalf("Get after first Put = (%q, %v), want %q", got, err, oldPayload)
	}

	v2 := write(true, newPayload)
	if v2 == "" || v2 == v1 {
		t.Fatalf("Rotate version = %q, want change from %q", v2, v1)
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

// TestIntegrationVersionStore exercises the VersionStore capability against a real
// Vault KV v2 mount: listing must be oldest-first, soft-deleted versions must
// vanish from the listing and fail pinned reads.
func TestIntegrationVersionStore(t *testing.T) {
	address := os.Getenv("VAULT_ADDR")
	token := os.Getenv("VAULT_TOKEN")
	if address == "" || token == "" {
		t.Skip("VAULT_ADDR and VAULT_TOKEN are required")
	}
	namespace := os.Getenv("VAULT_NAMESPACE")
	mount := os.Getenv("VAULT_MOUNT")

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

	key := fmt.Sprintf("spa-integration-prune-%d", time.Now().UnixNano())
	ref := secret.Ref{Adaptor: a.Name(), Key: key}

	var v1, v2 string
	for i, payload := range [][]byte{[]byte("spa1|prune-1"), []byte("spa1|prune-2")} {
		buf, err := secret.NewBuffer(append([]byte(nil), payload...))
		if err != nil {
			t.Skipf("locked memory unavailable: %v", err)
		}
		if i == 0 {
			if err := a.Put(ctx, ref, buf); err != nil {
				t.Fatalf("Put: %v", err)
			}
			_ = buf.Destroy()
			versions, err := a.ListVersions(ctx, ref)
			if err != nil || len(versions) == 0 {
				t.Fatalf("ListVersions after Put = (%+v, %v)", versions, err)
			}
			v1 = versions[len(versions)-1].ID
			continue
		}
		v2, err = a.Rotate(ctx, ref, buf)
		_ = buf.Destroy()
		if err != nil || v1 == "" || v2 == "" {
			t.Fatalf("Rotate after Put: (%q, %v)", v2, err)
		}
	}

	versions, err := a.ListVersions(ctx, ref)
	if err != nil {
		t.Fatalf("ListVersions: %v", err)
	}
	if len(versions) != 2 || versions[0].ID != v1 || versions[1].ID != v2 {
		t.Fatalf("ListVersions = %v, want [%s %s] (oldest first)", versions, v1, v2)
	}
	for _, info := range versions {
		if info.CreatedAt.IsZero() {
			t.Fatalf("ListVersions version %q has no creation time", info.ID)
		}
	}

	if err := a.DeleteVersion(ctx, ref, v1); err != nil {
		t.Fatalf("DeleteVersion(%q): %v", v1, err)
	}
	after, err := a.ListVersions(ctx, ref)
	if err != nil || len(after) != 1 || after[0].ID != v2 {
		t.Fatalf("ListVersions after delete = (%v, %v), want [%s]", after, err, v2)
	}
	if blob, err := a.Get(ctx, secret.Ref{Adaptor: a.Name(), Key: key, Version: v1}); err == nil || blob != nil {
		t.Fatalf("pinned read of deleted version = (%v, %v), want fail-closed", blob, err)
	}
}
