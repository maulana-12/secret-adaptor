//go:build integration

package gsm

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// TestIntegrationGSM exercises the adaptor against a real Secret Manager
// project. It requires Application Default Credentials and
// GOOGLE_CLOUD_PROJECT; otherwise it is skipped. Run with:
//
//	GOOGLE_CLOUD_PROJECT=my-project go test -tags integration -run TestIntegrationGSM ./...
func TestIntegrationGSM(t *testing.T) {
	project := os.Getenv("GOOGLE_CLOUD_PROJECT")
	if project == "" {
		t.Skip("GOOGLE_CLOUD_PROJECT not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	a, err := New(ctx, Config{ProjectID: project})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = a.Close() }()

	key := fmt.Sprintf("spa-integration-%d", time.Now().UnixNano())
	ref := secret.Ref{Adaptor: a.Name(), Key: key}
	secretID, err := SecretID(key)
	if err != nil {
		t.Fatalf("SecretID: %v", err)
	}

	admin, err := secretmanager.NewClient(ctx)
	if err != nil {
		t.Fatalf("admin client: %v", err)
	}
	defer func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer dcancel()
		if err := admin.DeleteSecret(dctx, &secretmanagerpb.DeleteSecretRequest{
			Name: "projects/" + project + "/secrets/" + secretID,
		}); err != nil {
			t.Logf("cleanup DeleteSecret: %v", err)
		}
		_ = admin.Close()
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
	newPayload := []byte("spa1|2|it-new|opaque-ciphertext-new")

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

	// Grace period: the previous version stays readable by explicit pin.
	gotOld, err := a.Get(ctx, secret.Ref{Adaptor: a.Name(), Key: key, Version: v1})
	if err != nil || !bytes.Equal(gotOld, oldPayload) {
		t.Fatalf("Get pinned old version = (%q, %v), want %q", gotOld, err, oldPayload)
	}
	gotNew, err := a.Get(ctx, ref)
	if err != nil || !bytes.Equal(gotNew, newPayload) {
		t.Fatalf("Get latest = (%q, %v), want %q", gotNew, err, newPayload)
	}
}
