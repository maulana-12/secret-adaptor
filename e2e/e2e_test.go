package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maulana-12/secret-adaptor/module/v1/jwt"
	"github.com/maulana-12/secret-adaptor/vault/v1/hashicorp"
	"github.com/maulana-12/secret-plugable-adaptor/adaptortest"
	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// fakeVault is a minimal in-memory KV v2 server used only by the end-to-end
// tests. It lets the real hashicorp adaptor exercise the real upstream Hub
// without production credentials.
type fakeVault struct {
	t      *testing.T
	mu     sync.Mutex
	token  string
	mount  string
	secret map[string]*fakeKVSecret
}

type fakeKVSecret struct {
	current   int
	versions  map[int]string    // base64 payloads
	createdAt map[int]time.Time // per-version metadata created_time
}

func newFakeVault(t *testing.T, token string) (*fakeVault, *httptest.Server) {
	t.Helper()
	f := &fakeVault{
		t:      t,
		token:  token,
		mount:  hashicorp.DefaultMount,
		secret: make(map[string]*fakeKVSecret),
	}
	srv := httptest.NewServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeVault) writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeVault) writeError(w http.ResponseWriter, status int, message string) {
	f.writeJSON(w, status, map[string]interface{}{"errors": []string{message}})
}

func (f *fakeVault) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Token") != f.token {
		f.writeError(w, http.StatusForbidden, "permission denied")
		return
	}
	dataPrefix := "/v1/" + f.mount + "/data/"
	metadataPrefix := "/v1/" + f.mount + "/metadata/"
	deletePrefix := "/v1/" + f.mount + "/delete/"
	path := r.URL.Path

	switch {
	case strings.HasPrefix(path, dataPrefix):
		key := strings.TrimPrefix(path, dataPrefix)
		f.handleData(w, r, key)
	case strings.HasPrefix(path, metadataPrefix):
		key := strings.TrimPrefix(path, metadataPrefix)
		f.handleMetadata(w, r, key)
	case strings.HasPrefix(path, deletePrefix):
		key := strings.TrimPrefix(path, deletePrefix)
		f.handleDelete(w, r, key)
	default:
		f.writeError(w, http.StatusNotFound, "unsupported path")
	}
}

func (f *fakeVault) handleData(w http.ResponseWriter, r *http.Request, key string) {
	switch r.Method {
	case http.MethodGet:
		version := 0
		if raw := r.URL.Query().Get("version"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed <= 0 {
				f.writeError(w, http.StatusBadRequest, "invalid version")
				return
			}
			version = parsed
		}
		f.mu.Lock()
		sec := f.secret[key]
		if sec == nil {
			f.mu.Unlock()
			f.writeError(w, http.StatusNotFound, "secret not found")
			return
		}
		if version == 0 {
			version = sec.current
		}
		value, ok := sec.versions[version]
		f.mu.Unlock()
		if !ok {
			f.writeError(w, http.StatusNotFound, "secret version not found")
			return
		}
		f.writeJSON(w, http.StatusOK, map[string]interface{}{
			"data": map[string]interface{}{
				"data": map[string]interface{}{"value": value},
				"metadata": map[string]interface{}{
					"version":       version,
					"created_time":  time.Now().UTC().Format(time.RFC3339Nano),
					"deletion_time": "",
					"destroyed":     false,
				},
			},
		})
	case http.MethodPost, http.MethodPut:
		var body struct {
			Data map[string]interface{} `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			f.writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		value, ok := body.Data["value"].(string)
		if !ok {
			f.writeError(w, http.StatusBadRequest, "data.value must be a string")
			return
		}
		f.mu.Lock()
		sec := f.secret[key]
		if sec == nil {
			sec = &fakeKVSecret{
				versions:  make(map[int]string),
				createdAt: make(map[int]time.Time),
			}
			f.secret[key] = sec
		}
		sec.current++
		version := sec.current
		sec.versions[version] = value
		sec.createdAt[version] = time.Now().UTC()
		f.mu.Unlock()
		f.writeJSON(w, http.StatusOK, map[string]interface{}{
			"data": map[string]interface{}{"version": version},
		})
	default:
		f.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (f *fakeVault) handleMetadata(w http.ResponseWriter, r *http.Request, key string) {
	if r.Method != http.MethodGet {
		f.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	f.mu.Lock()
	sec := f.secret[key]
	current := 0
	versions := make(map[string]interface{})
	if sec != nil {
		current = sec.current
		for version, created := range sec.createdAt {
			if _, active := sec.versions[version]; !active {
				continue
			}
			versions[strconv.Itoa(version)] = map[string]interface{}{
				"created_time":  created.UTC().Format(time.RFC3339Nano),
				"deletion_time": "",
				"destroyed":     false,
			}
		}
	}
	f.mu.Unlock()
	if current == 0 {
		f.writeError(w, http.StatusNotFound, "secret not found")
		return
	}
	f.writeJSON(w, http.StatusOK, map[string]interface{}{
		"data": map[string]interface{}{
			"current_version": current,
			"versions":        versions,
		},
	})
}

func (f *fakeVault) handleDelete(w http.ResponseWriter, r *http.Request, key string) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		f.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Versions []string `json:"versions"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		f.writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	f.mu.Lock()
	sec := f.secret[key]
	if sec != nil {
		for _, raw := range body.Versions {
			version, err := strconv.Atoi(raw)
			if err != nil {
				continue
			}
			delete(sec.versions, version)
			delete(sec.createdAt, version)
		}
	}
	f.mu.Unlock()
	f.writeJSON(w, http.StatusOK, map[string]interface{}{"data": map[string]interface{}{}})
}

func (f *fakeVault) setCreatedAt(key string, times map[int]time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sec := f.secret[key]
	if sec == nil {
		return
	}
	if sec.createdAt == nil {
		sec.createdAt = make(map[int]time.Time)
	}
	for version, at := range times {
		sec.createdAt[version] = at
	}
}

func (f *fakeVault) versionCount(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	sec := f.secret[key]
	if sec == nil {
		return 0
	}
	return len(sec.versions)
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return b
}

func writeKeyFile(t *testing.T, dir, name string) (string, []byte) {
	t.Helper()
	material := randomBytes(t, secret.EnvelopeKeySize)
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, material, 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", name, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("Chmod(%s): %v", name, err)
	}
	return path, material
}

type testEnv struct {
	hub   *secret.Hub
	vault *hashicorp.Adaptor
	fake  *adaptortest.FakeAdaptor
	store *fakeVault
	prov1 *secret.FileKeyProvider
	prov2 *secret.FileKeyProvider
	key1  []byte
	key2  []byte
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	path1, key1 := writeKeyFile(t, dir, "master-v1.key")
	path2, key2 := writeKeyFile(t, dir, "master-v2.key")
	prov1, err := secret.NewFileKeyProvider("k1", path1)
	if err != nil {
		t.Fatalf("NewFileKeyProvider k1: %v", err)
	}
	prov2, err := secret.NewFileKeyProvider("k2", path2)
	if err != nil {
		t.Fatalf("NewFileKeyProvider k2: %v", err)
	}

	store, srv := newFakeVault(t, "e2e-vault-token")
	vaultAdaptor, err := hashicorp.New(hashicorp.Config{
		Address:    srv.URL,
		Token:      "e2e-vault-token",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("hashicorp.New: %v", err)
	}
	fakeAdaptor := adaptortest.NewFakeAdaptor("fake")

	hub, err := secret.New(secret.WithKeyProvider(prov1))
	if err != nil {
		t.Fatalf("secret.New: %v", err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	for _, step := range []func() error{
		func() error { return hub.Register(vaultAdaptor) },
		func() error { return hub.Register(fakeAdaptor) },
		func() error { return hub.RegisterOp(jwt.SignOp{}) },
		func() error { return hub.RegisterOp(jwt.VerifyOp{}) },
		func() error { return hub.SetDefault(hashicorp.RegistryName) },
	} {
		if err := step(); err != nil {
			t.Fatalf("hub setup: %v", err)
		}
	}
	return &testEnv{
		hub:   hub,
		vault: vaultAdaptor,
		fake:  fakeAdaptor,
		store: store,
		prov1: prov1,
		prov2: prov2,
		key1:  key1,
		key2:  key2,
	}
}

func staticGenerator(material []byte) secret.Generator {
	return func(ctx context.Context) (*secret.Buffer, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return secret.NewBuffer(bytes.Clone(material))
	}
}

func (e *testEnv) execute(t *testing.T, ref secret.Ref, op string, in []byte) []byte {
	t.Helper()
	out, err := e.hub.Execute(context.Background(), ref, op, in)
	if err != nil {
		t.Fatalf("Execute(%s, %s): %v", ref.Adaptor, op, err)
	}
	return out
}

func (e *testEnv) sign(t *testing.T, ref secret.Ref, claims []byte) []byte {
	t.Helper()
	token := e.execute(t, ref, jwt.SignOpName, claims)
	if !bytes.HasPrefix(token, []byte("eyJ")) {
		t.Fatalf("sign result does not look like a compact JWT: %q", token)
	}
	return token
}

func (e *testEnv) verify(t *testing.T, ref secret.Ref, token, wantPayload []byte) {
	t.Helper()
	got := e.execute(t, ref, jwt.VerifyOpName, token)
	if !bytes.Equal(got, wantPayload) {
		t.Fatalf("verify payload = %s, want %s", got, wantPayload)
	}
}

func (e *testEnv) verifyInvalid(t *testing.T, ref secret.Ref, token []byte) {
	t.Helper()
	got := e.execute(t, ref, jwt.VerifyOpName, token)
	if !bytes.Contains(got, []byte(`"valid":false`)) {
		t.Fatalf("verify result = %s, want valid:false", got)
	}
}

// keyLenProbe is a test-only module adaptor that records the plaintext length
// it sees (metadata only — never the material) so tests can assert the shape
// of secrets the Hub generated from a module's declared SecretSpec.
type keyLenProbe struct {
	mu     sync.Mutex
	sawLen int
}

func (p *keyLenProbe) Name() string { return "e2e-key-len-probe" }

// Run implements secret.OpAdaptor. It only stores the plaintext length and
// returns a fixed finished result; the material never leaves the buffer.
func (p *keyLenProbe) Run(ctx context.Context, plain *secret.Buffer, _ []byte) ([]byte, error) {
	if plain == nil || plain.IsDestroyed() {
		return nil, secret.ErrBufferDestroyed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := plain.Reveal(func(raw []byte) error {
		p.mu.Lock()
		p.sawLen = len(raw)
		p.mu.Unlock()
		return nil
	}); err != nil {
		return nil, err
	}
	return []byte("{}"), nil
}

func (p *keyLenProbe) sawPlaintextLen() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sawLen
}

// TestEndToEndRotateForUsesModuleSecretSpec proves the real jwt module's
// SecretSpecProvider declaration drives hub.RotateFor/RotateForOps against
// the real HashiCorp vault: rotations without an explicit generator produce
// a 256-bit raw HMAC key (32 bytes), usable end to end by both JWT ops.
func TestEndToEndRotateForUsesModuleSecretSpec(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	key := "jwt/spec-key"
	ref := secret.Ref{Adaptor: hashicorp.RegistryName, Key: key}

	// newTestEnv registers jwt.SignOp/VerifyOp via hub.RegisterOp; the Hub
	// validated their declared SecretSpec fail-closed during setup.
	probe := &keyLenProbe{}
	if err := env.hub.RegisterOp(probe); err != nil {
		t.Fatalf("RegisterOp(probe): %v", err)
	}

	// Rotating for the sign op without a generator must honor the module's
	// declared spec: 256 bits of raw entropy.
	if err := env.hub.RotateFor(ctx, ref, jwt.SignOpName, hashicorp.RegistryName); err != nil {
		t.Fatalf("RotateFor(%s): %v", jwt.SignOpName, err)
	}
	if got := env.store.versionCount(key); got != 1 {
		t.Fatalf("version count after RotateFor = %d, want 1", got)
	}
	if _, err := env.hub.Execute(ctx, ref, probe.Name(), nil); err != nil {
		t.Fatalf("Execute probe after RotateFor: %v", err)
	}
	if got := probe.sawPlaintextLen(); got != 32 {
		t.Fatalf("stored secret len = %d, want 32 (256-bit raw spec of %s)", got, jwt.SignOpName)
	}

	// The spec-shaped key signs and verifies end to end.
	claims := []byte(`{"sub":"spec-probe"}`)
	token := env.sign(t, ref, claims)
	env.verify(t, ref, token, claims)

	// RotateForOps reconciles both JWT ops (identical specs compose) and
	// writes the next version with the same declared shape.
	if err := env.hub.RotateForOps(ctx, ref, []string{jwt.SignOpName, jwt.VerifyOpName}, hashicorp.RegistryName); err != nil {
		t.Fatalf("RotateForOps: %v", err)
	}
	if got := env.store.versionCount(key); got != 2 {
		t.Fatalf("version count after RotateForOps = %d, want 2", got)
	}
	if _, err := env.hub.Execute(ctx, ref, probe.Name(), nil); err != nil {
		t.Fatalf("Execute probe after RotateForOps: %v", err)
	}
	if got := probe.sawPlaintextLen(); got != 32 {
		t.Fatalf("stored secret len after RotateForOps = %d, want 32", got)
	}

	// The old token fails against the rotated latest key, but still verifies
	// through the explicit old-version ref (grace period dual-ref pattern).
	env.verifyInvalid(t, ref, token)
	oldRef := ref
	oldRef.Version = "1"
	env.verify(t, oldRef, token, claims)

	// Unknown op names fail closed and name the offending entry.
	err := env.hub.RotateFor(ctx, ref, "ghost-op")
	if !errors.Is(err, secret.ErrOpNotFound) {
		t.Fatalf("RotateFor(ghost-op) error = %v, want ErrOpNotFound", err)
	}
	if !strings.Contains(err.Error(), `"ghost-op"`) {
		t.Fatalf("RotateFor error should name the unknown op, got %v", err)
	}
}

func nextEvent(t *testing.T, events <-chan secret.Event) secret.Event {
	t.Helper()
	select {
	case ev := <-events:
		return ev
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Hub rotation event")
		return secret.Event{}
	}
}

func TestEndToEndRotateJWTGraceAndDurationRewrap(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	key := "jwt/hmac-key"
	ref := secret.Ref{Adaptor: hashicorp.RegistryName, Key: key}

	events := make(chan secret.Event, 8)
	unsub := env.hub.Subscribe(ref, func(ev secret.Event) { events <- ev })
	defer unsub()

	// Provision the first HMAC key through Hub.Rotate -> Writer.Put.
	claims1 := []byte(`{"sub":"legacy-client","iat":1516239022}`)
	if err := env.hub.Rotate(ctx, ref, staticGenerator(env.key1), hashicorp.RegistryName); err != nil {
		t.Fatalf("initial Rotate: %v", err)
	}
	ev1 := nextEvent(t, events)
	if ev1.Ref.Adaptor != hashicorp.RegistryName || ev1.Ref.Key != key ||
		ev1.NewVersion != "1" || ev1.Reason != secret.EventRotatePush {
		t.Fatalf("initial event = %+v", ev1)
	}
	if v, err := env.vault.Version(ctx, ref); err != nil || v != "1" {
		t.Fatalf("Version after initial Rotate = (%q, %v), want \"1\"", v, err)
	}

	token1 := env.sign(t, ref, claims1)
	if bytes.Contains(token1, env.key1) {
		t.Fatal("signed JWT leaked raw HMAC key bytes")
	}
	env.verify(t, ref, token1, claims1)

	// Rotate the HMAC value: new version, event, grace reads of the old key.
	claims2 := []byte(`{"sub":"new-client","iat":1516239023}`)
	if err := env.hub.Rotate(ctx, ref, staticGenerator(env.key2), hashicorp.RegistryName); err != nil {
		t.Fatalf("second Rotate: %v", err)
	}
	ev2 := nextEvent(t, events)
	if ev2.OldVersion != "1" || ev2.NewVersion != "2" || ev2.Reason != secret.EventRotatePush {
		t.Fatalf("second event = %+v, want old=1 new=2 rotate-push", ev2)
	}
	if v, err := env.vault.Version(ctx, ref); err != nil || v != "2" {
		t.Fatalf("Version after second Rotate = (%q, %v), want \"2\"", v, err)
	}
	if got := env.store.versionCount(key); got != 2 {
		t.Fatalf("backend version count = %d, want 2 (old version retained)", got)
	}

	token2 := env.sign(t, ref, claims2)
	env.verify(t, ref, token2, claims2)

	// Latest key rejects the legacy token; dual-ref with the pinned old
	// version verifies it while the backend still retains version 1.
	env.verifyInvalid(t, ref, token1)
	oldRef := ref
	oldRef.Version = "1"
	env.verify(t, oldRef, token1, claims1)

	// Rewrap envelope key k1 -> k2 with a bounded dual-read window.
	window := 2 * time.Second
	if err := env.hub.Rewrap(ctx, ref, secret.RewrapOptions{
		NewKeyID:       "k2",
		NewKeyProvider: env.prov2,
		Policy: secret.TransitionPolicy{
			Mode:     secret.TransitionDuration,
			Duration: window,
		},
		RetireOldKey: true,
	}); err != nil {
		t.Fatalf("Rewrap: %v", err)
	}
	started := time.Now()

	// Latest cached entry is now sealed under k2 and remains usable.
	env.verify(t, ref, token2, claims2)

	// During the window, refreshing the pinned old version reads a k1-sealed
	// envelope from the backend and Hub dual-reads it with the retired key.
	if _, err := env.hub.Refresh(ctx, oldRef); err != nil {
		t.Fatalf("Refresh oldRef during window: %v", err)
	}
	env.verify(t, oldRef, token1, claims1)
	if elapsed := time.Since(started); elapsed >= window {
		t.Fatalf("window assertions took %v, already past %v window", elapsed, window)
	}

	// After the window expires, the retired envelope key is wiped: the old
	// backend version is still present, but Hub must fail closed.
	time.Sleep(window - time.Since(started) + 250*time.Millisecond)
	if _, err := env.hub.Refresh(ctx, oldRef); err != nil {
		t.Fatalf("Refresh oldRef after window: %v", err)
	}
	if out, err := env.hub.Execute(ctx, oldRef, jwt.VerifyOpName, token1); !errors.Is(err, secret.ErrKeyNotFound) || out != nil {
		t.Fatalf("Execute oldRef after window = (%s, %v), want nil + ErrKeyNotFound", out, err)
	}
	if got := env.store.versionCount(key); got != 2 {
		t.Fatalf("backend version count after rewrap = %d, want 2 (rewrap never deletes versions)", got)
	}
}

func TestEndToEndRelayVaultAndFakeAdaptor(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	// Direction 1: vault adaptor -> upstream fake adaptor.
	srcKey := "relay/vault-to-fake"
	srcRef := secret.Ref{Adaptor: hashicorp.RegistryName, Key: srcKey}
	if err := env.hub.Rotate(ctx, srcRef, staticGenerator(env.key1), hashicorp.RegistryName); err != nil {
		t.Fatalf("Rotate source vault: %v", err)
	}
	claims1 := []byte(`{"sub":"relay-from-vault"}`)
	token1 := env.sign(t, srcRef, claims1)

	sourceBlob, err := env.hub.Envelope(ctx, srcRef)
	if err != nil {
		t.Fatalf("Envelope source vault: %v", err)
	}
	if !bytes.HasPrefix(sourceBlob, []byte("spa1|")) {
		t.Fatalf("source backend did not store a spa1 envelope: %q", sourceBlob)
	}
	if bytes.Contains(sourceBlob, env.key1) {
		t.Fatal("backend envelope contains raw HMAC plaintext")
	}

	dstRef := secret.Ref{Adaptor: "fake", Key: srcKey}
	if err := env.hub.Relay(ctx, srcRef, dstRef); err != nil {
		t.Fatalf("Relay vault -> fake: %v", err)
	}
	relayedBlob, fakeVersion, ok := env.fake.LatestRaw(srcKey)
	if !ok || fakeVersion == "" {
		t.Fatalf("fake destination missing relayed secret (ok=%v version=%q)", ok, fakeVersion)
	}
	if !bytes.Equal(relayedBlob, sourceBlob) {
		t.Fatal("Relay did not copy the opaque ciphertext byte-identically")
	}
	env.verify(t, dstRef, token1, claims1)

	// Direction 2: upstream fake adaptor -> vault adaptor.
	fakeKey := "relay/fake-to-vault"
	fakeSrcRef := secret.Ref{Adaptor: "fake", Key: fakeKey}
	if err := env.hub.Rotate(ctx, fakeSrcRef, staticGenerator(env.key2), "fake"); err != nil {
		t.Fatalf("Rotate source fake: %v", err)
	}
	claims2 := []byte(`{"sub":"relay-from-fake"}`)
	token2 := env.sign(t, fakeSrcRef, claims2)
	fakeBlob, _, ok := env.fake.LatestRaw(fakeKey)
	if !ok {
		t.Fatal("fake source missing after Rotate")
	}

	vaultDstRef := secret.Ref{Adaptor: hashicorp.RegistryName, Key: fakeKey}
	if err := env.hub.Relay(ctx, fakeSrcRef, vaultDstRef); err != nil {
		t.Fatalf("Relay fake -> vault: %v", err)
	}
	vaultBlob, err := env.hub.Envelope(ctx, vaultDstRef)
	if err != nil {
		t.Fatalf("Envelope destination vault: %v", err)
	}
	if !bytes.Equal(vaultBlob, fakeBlob) {
		t.Fatal("Relay to vault did not store the opaque ciphertext byte-identically")
	}
	env.verify(t, vaultDstRef, token2, claims2)
	if v, err := env.vault.Version(ctx, vaultDstRef); err != nil || v != "1" {
		t.Fatalf("Version on relayed vault secret = (%q, %v), want \"1\"", v, err)
	}
}

// TestEndToEndHubPruneProtectsLatest exercises the upstream pruner contract
// through the real HashiCorp adaptor: KeepVersions removes versions outside
// the count window, MaxAge removes older versions, but the newest (latest)
// version is always protected from age-based deletion even when every version
// is older than MaxAge.
func TestEndToEndHubPruneProtectsLatest(t *testing.T) {
	store, srv := newFakeVault(t, "e2e-vault-token")
	adaptor, err := hashicorp.New(hashicorp.Config{
		Address:    srv.URL,
		Token:      "e2e-vault-token",
		HTTPClient: srv.Client(),
		RetentionPolicy: secret.RetentionPolicy{
			KeepVersions: 2,
			MaxAge:       time.Hour,
		},
	})
	if err != nil {
		t.Fatalf("hashicorp.New: %v", err)
	}
	hub, err := secret.New()
	if err != nil {
		t.Fatalf("secret.New: %v", err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	if err := hub.Register(adaptor); err != nil {
		t.Fatalf("hub.Register: %v", err)
	}

	ctx := context.Background()
	ref := secret.Ref{Adaptor: hashicorp.RegistryName, Key: "retention/prune-key"}
	for _, payload := range []string{"v1", "v2", "v3"} {
		buf, err := secret.NewBuffer([]byte(payload))
		if err != nil {
			t.Skipf("locked memory unavailable: %v", err)
		}
		putErr := adaptor.Put(ctx, ref, buf)
		_ = buf.Destroy()
		if putErr != nil {
			t.Fatalf("Put(%s): %v", payload, putErr)
		}
	}

	// All three versions are older than MaxAge, ordered oldest-first.
	base := time.Now().UTC().Add(-4 * time.Hour)
	store.setCreatedAt(ref.Key, map[int]time.Time{
		1: base,
		2: base.Add(time.Hour),
		3: base.Add(2 * time.Hour),
	})

	deleted, err := hub.Prune(ctx, ref)
	if err != nil {
		t.Fatalf("Hub.Prune: %v", err)
	}
	if len(deleted) != 2 || deleted[0] != "1" || deleted[1] != "2" {
		t.Fatalf("Hub.Prune deleted = %v, want [1 2] (v3 latest protected)", deleted)
	}

	remaining, err := adaptor.ListVersions(ctx, ref)
	if err != nil {
		t.Fatalf("ListVersions after prune: %v", err)
	}
	if len(remaining) != 1 || remaining[0].ID != "3" {
		t.Fatalf("remaining versions = %+v, want only v3", remaining)
	}
	latest, err := adaptor.Get(ctx, ref)
	if err != nil || !bytes.Equal(latest, []byte("v3")) {
		t.Fatalf("Get latest after prune = (%q, %v), want v3", latest, err)
	}
	oldRef := ref
	oldRef.Version = "1"
	if blob, err := adaptor.Get(ctx, oldRef); !errors.Is(err, hashicorp.ErrNotFound) || blob != nil {
		t.Fatalf("Get pruned v1 = (%q, %v), want nil + ErrNotFound", blob, err)
	}
}

var (
	_ secret.Adaptor   = (*hashicorp.Adaptor)(nil)
	_ secret.OpAdaptor = jwt.SignOp{}
	_ secret.OpAdaptor = jwt.VerifyOp{}

	// The real jwt ops declare their rotation requirements to the Hub.
	_ secret.SecretSpecProvider = jwt.SignOp{}
	_ secret.SecretSpecProvider = jwt.VerifyOp{}
)
