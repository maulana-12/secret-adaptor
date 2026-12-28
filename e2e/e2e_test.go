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
	hub          *secret.Hub
	verifyHub    *secret.Hub
	vault        *hashicorp.Adaptor
	fake         *adaptortest.FakeAdaptor
	store        *fakeVault
	prov1        *secret.FileKeyProvider
	prov2        *secret.FileKeyProvider
	key1         []byte
	key2         []byte
	signRunner   secret.OpRunner
	verifyRunner secret.OpRunner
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

	// The signer and verifier share one logical Ref (the HMAC key), and M7
	// enforces exclusive Ref ownership per Hub. Run them as separate Hubs
	// sharing the same vault and envelope key provider.
	signHub, err := secret.New(secret.WithKeyProvider(prov1))
	if err != nil {
		t.Fatalf("secret.New sign hub: %v", err)
	}
	t.Cleanup(func() { _ = signHub.Close() })
	if err := signHub.Register(vaultAdaptor); err != nil {
		t.Fatalf("sign hub Register(vault): %v", err)
	}
	if err := signHub.Register(fakeAdaptor); err != nil {
		t.Fatalf("sign hub Register(fake): %v", err)
	}
	if err := signHub.SetDefault(hashicorp.RegistryName); err != nil {
		t.Fatalf("sign hub SetDefault: %v", err)
	}
	signRunner, err := signHub.RegisterOp(jwt.SignOp{})
	if err != nil {
		t.Fatalf("sign hub RegisterOp(SignOp): %v", err)
	}

	verifyHub, err := secret.New(
		secret.WithKeyProvider(prov1),
		secret.WithCache(0, 0),
	)
	if err != nil {
		t.Fatalf("secret.New verify hub: %v", err)
	}
	t.Cleanup(func() { _ = verifyHub.Close() })
	if err := verifyHub.Register(vaultAdaptor); err != nil {
		t.Fatalf("verify hub Register(vault): %v", err)
	}
	if err := verifyHub.SetDefault(hashicorp.RegistryName); err != nil {
		t.Fatalf("verify hub SetDefault: %v", err)
	}
	verifyRunner, err := verifyHub.RegisterOp(jwt.VerifyOp{})
	if err != nil {
		t.Fatalf("verify hub RegisterOp(VerifyOp): %v", err)
	}

	return &testEnv{
		hub:          signHub,
		verifyHub:    verifyHub,
		vault:        vaultAdaptor,
		fake:         fakeAdaptor,
		store:        store,
		prov1:        prov1,
		prov2:        prov2,
		key1:         key1,
		key2:         key2,
		signRunner:   signRunner,
		verifyRunner: verifyRunner,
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

// newOpHub creates an isolated Hub with a single module adaptor, sharing the
// vault/fake adaptor and envelope key provider with the main test environment.
func newOpHub(t *testing.T, env *testEnv, adaptor secret.Adaptor, defaultName string, op secret.OpAdaptor) secret.OpRunner {
	t.Helper()
	hub, err := secret.New(
		secret.WithKeyProvider(env.prov1),
		secret.WithCache(0, 0),
	)
	if err != nil {
		t.Fatalf("secret.New op hub: %v", err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	if err := hub.Register(adaptor); err != nil {
		t.Fatalf("op hub Register: %v", err)
	}
	if err := hub.SetDefault(defaultName); err != nil {
		t.Fatalf("op hub SetDefault: %v", err)
	}
	runner, err := hub.RegisterOp(op)
	if err != nil {
		t.Fatalf("op hub RegisterOp(%s): %v", op.Name(), err)
	}
	return runner
}

func executeCall(t *testing.T, runner secret.OpRunner, in []byte) (secret.OpResult, error) {
	t.Helper()
	call := secret.NewOpCall(context.Background(), in)
	if err := runner.Exec(call); err != nil {
		return secret.OpResult{}, err
	}
	var (
		res    secret.OpResult
		outErr error
	)
	call.WatchResult(func(r secret.OpResult, err error) {
		res = r
		outErr = err
	})
	if outErr != nil {
		return secret.OpResult{}, outErr
	}
	return res, nil
}

func (e *testEnv) execute(t *testing.T, runner secret.OpRunner, in []byte) secret.OpResult {
	t.Helper()
	res, err := executeCall(t, runner, in)
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	return res
}

func (e *testEnv) sign(t *testing.T, claims []byte) []byte {
	t.Helper()
	res := e.execute(t, e.signRunner, claims)
	token := res.Out
	if !bytes.HasPrefix(token, []byte("eyJ")) {
		t.Fatalf("sign result does not look like a compact JWT: %q", token)
	}
	return token
}

func (e *testEnv) verify(t *testing.T, token, wantPayload []byte) {
	t.Helper()
	res := e.execute(t, e.verifyRunner, token)
	if !bytes.Equal(res.Out, wantPayload) {
		t.Fatalf("verify payload = %s, want %s", res.Out, wantPayload)
	}
}

func (e *testEnv) verifyInvalid(t *testing.T, token []byte) {
	t.Helper()
	res := e.execute(t, e.verifyRunner, token)
	if !bytes.Contains(res.Out, []byte(`"valid":false`)) {
		t.Fatalf("verify result = %s, want valid:false", res.Out)
	}
}

func signWithKey(t *testing.T, key, claims []byte) []byte {
	t.Helper()
	buf, err := secret.NewBuffer(bytes.Clone(key))
	if err != nil {
		t.Skipf("locked memory unavailable: %v", err)
	}
	defer func() { _ = buf.Destroy() }()
	token, err := (jwt.SignOp{}).Run(context.Background(), buf, claims)
	if err != nil {
		t.Fatalf("SignOp.Run: %v", err)
	}
	return token
}

// customVerifyOp wraps jwt.VerifyOp with an explicit Ref (and Name) so tests
// can target a pinned version or a non-default secret key without modifying
// the public JWT adaptor's default Ref.
type customVerifyOp struct {
	jwt.VerifyOp
	name    string
	key     string
	version string
}

func (o customVerifyOp) Name() string { return o.name }
func (o customVerifyOp) Ref() secret.Ref {
	return secret.Ref{Key: o.key, Version: o.version}
}

// keyLenProbe is a test-only module adaptor that records the plaintext length
// it sees (metadata only — never the material) so tests can assert the shape
// of secrets the Hub generated from a module's declared SecretSpec.
type keyLenProbe struct {
	mu     sync.Mutex
	sawLen int
}

func (p *keyLenProbe) Name() string { return "e2e-key-len-probe" }
func (p *keyLenProbe) Ref() secret.Ref {
	return secret.Ref{Key: jwt.DefaultRefKey}
}
func (p *keyLenProbe) SecretSpec() secret.SecretSpec {
	return secret.SecretSpec{EntropyBits: 256, Format: secret.SecretFormatRaw}
}
func (p *keyLenProbe) Lifecycle() secret.LifecyclePolicy {
	return secret.LifecyclePolicy{MaxKeep: 1}
}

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
// mandatory SecretSpec drives hub.RotateFor against the real HashiCorp vault:
// rotations without an explicit generator produce a 256-bit raw HMAC key
// (32 bytes), usable end to end by both JWT ops.
func TestEndToEndRotateForUsesModuleSecretSpec(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	key := jwt.DefaultRefKey
	ref := secret.Ref{Adaptor: hashicorp.RegistryName, Key: key}

	probe := &keyLenProbe{}
	probeRunner := newOpHub(t, env, env.vault, hashicorp.RegistryName, probe)

	// Rotating for the sign op without a generator must honor the module's
	// declared spec: 256 bits of raw entropy, written via initial Put.
	if err := env.hub.RotateFor(ctx, jwt.SignOpName, hashicorp.RegistryName); err != nil {
		t.Fatalf("RotateFor(%s): %v", jwt.SignOpName, err)
	}
	if got := env.store.versionCount(key); got != 1 {
		t.Fatalf("version count after RotateFor = %d, want 1", got)
	}
	if _, err := executeCall(t, probeRunner, nil); err != nil {
		t.Fatalf("execute probe after RotateFor: %v", err)
	}
	if got := probe.sawPlaintextLen(); got != 32 {
		t.Fatalf("stored secret len = %d, want 32 (256-bit raw spec of %s)", got, jwt.SignOpName)
	}

	// The spec-shaped key signs and verifies end to end.
	claims := []byte(`{"sub":"spec-probe"}`)
	token := env.sign(t, claims)
	env.verify(t, token, claims)

	// A second RotateFor writes a replacement version through Adaptor.Rotate.
	if err := env.hub.RotateFor(ctx, jwt.SignOpName, hashicorp.RegistryName); err != nil {
		t.Fatalf("second RotateFor(%s): %v", jwt.SignOpName, err)
	}
	if got := env.store.versionCount(key); got != 2 {
		t.Fatalf("version count after second RotateFor = %d, want 2", got)
	}
	if _, err := executeCall(t, probeRunner, nil); err != nil {
		t.Fatalf("execute probe after second RotateFor: %v", err)
	}
	if got := probe.sawPlaintextLen(); got != 32 {
		t.Fatalf("stored secret len after second RotateFor = %d, want 32", got)
	}

	// The old token fails against the rotated latest key, but still verifies
	// through the explicit old-version ref (grace period dual-ref pattern).
	env.verifyInvalid(t, token)
	pinnedRunner := newOpHub(t, env, env.vault, hashicorp.RegistryName, customVerifyOp{
		name:    "e2e-pinned-verify",
		key:     key,
		version: "1",
	})
	res, err := executeCall(t, pinnedRunner, token)
	if err != nil {
		t.Fatalf("pinned verify v1: %v", err)
	}
	if !bytes.Equal(res.Out, claims) {
		t.Fatalf("pinned verify payload = %s, want %s", res.Out, claims)
	}

	// Unknown op names fail closed and name the offending entry.
	err = env.hub.RotateFor(ctx, "ghost-op")
	if !errors.Is(err, secret.ErrOpNotFound) {
		t.Fatalf("RotateFor(ghost-op) error = %v, want ErrOpNotFound", err)
	}
	if !strings.Contains(err.Error(), `"ghost-op"`) {
		t.Fatalf("RotateFor error should name the unknown op, got %v", err)
	}
	_ = ref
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
	key := jwt.DefaultRefKey
	ref := secret.Ref{Adaptor: hashicorp.RegistryName, Key: key}

	events := make(chan secret.Event, 8)
	unsub := env.hub.Subscribe(ref, func(ev secret.Event) { events <- ev })
	defer unsub()

	// Provision the first HMAC key through Hub.RotateFor -> initial Put.
	claims1 := []byte(`{"sub":"legacy-client","iat":1516239022}`)
	if err := env.hub.RotateFor(ctx, jwt.SignOpName, hashicorp.RegistryName); err != nil {
		t.Fatalf("initial RotateFor: %v", err)
	}
	ev1 := nextEvent(t, events)
	if ev1.Ref.Adaptor != hashicorp.RegistryName || ev1.Ref.Key != key ||
		ev1.NewVersion != "1" || ev1.Reason != secret.EventRotatePush {
		t.Fatalf("initial event = %+v", ev1)
	}

	token1 := env.sign(t, claims1)
	if bytes.Contains(token1, env.key1) {
		t.Fatal("signed JWT leaked raw HMAC key bytes")
	}
	env.verify(t, token1, claims1)

	// Rotate the HMAC value: new version, event, grace reads of the old key.
	claims2 := []byte(`{"sub":"new-client","iat":1516239023}`)
	if err := env.hub.RotateFor(ctx, jwt.SignOpName, hashicorp.RegistryName); err != nil {
		t.Fatalf("second RotateFor: %v", err)
	}
	ev2 := nextEvent(t, events)
	if ev2.OldVersion != "1" || ev2.NewVersion != "2" || ev2.Reason != secret.EventRotatePush {
		t.Fatalf("second event = %+v, want old=1 new=2 rotate-push", ev2)
	}
	if got := env.store.versionCount(key); got != 2 {
		t.Fatalf("backend version count = %d, want 2 (old version retained)", got)
	}

	token2 := env.sign(t, claims2)
	env.verify(t, token2, claims2)

	// Latest key rejects the legacy token; dual-ref with the pinned old
	// version verifies it while the backend still retains version 1.
	env.verifyInvalid(t, token1)
	pinnedRunner := newOpHub(t, env, env.vault, hashicorp.RegistryName, customVerifyOp{
		name:    "e2e-pinned-verify",
		key:     key,
		version: "1",
	})
	res, err := executeCall(t, pinnedRunner, token1)
	if err != nil {
		t.Fatalf("pinned verify v1: %v", err)
	}
	if !bytes.Equal(res.Out, claims1) {
		t.Fatalf("pinned verify payload = %s, want %s", res.Out, claims1)
	}

	// Rewrap envelope key k1 -> k2 (upstream v0.2.1: persistent rewrap). The
	// re-encrypted envelope is written to the backend as a NEW version
	// (secret value unchanged) BEFORE the new key is promoted; a backend
	// write failure aborts the transition leaving the old state untouched.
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

	// The backend latest is now sealed under k2 (direct adaptor access is
	// operator/tooling territory, not a BE path).
	latestBlob, err := env.vault.Get(ctx, ref)
	if err != nil {
		t.Fatalf("Get latest after rewrap: %v", err)
	}
	if !bytes.Contains(latestBlob, []byte("|k2|")) {
		t.Fatalf("backend latest after rewrap = %q, want envelope sealed under k2", latestBlob)
	}

	// Secret VALUE is unchanged: signing the same claims before and after
	// the envelope-key rewrap yields the identical HMAC token.
	tokenAfterRewrap := env.sign(t, claims2)
	if !bytes.Equal(tokenAfterRewrap, token2) {
		t.Fatalf("sign after rewrap differs from pre-rewrap token: secret value must not change on rewrap")
	}

	// Retention ran as part of the rewrap: a new version was persisted and
	// the module Lifecycle (MaxKeep 2) pruned the oldest one.
	if got := env.store.versionCount(key); got != 2 {
		t.Fatalf("backend version count after rewrap = %d, want 2 (rewrap persisted a version; module MaxKeep=2 pruned the oldest)", got)
	}
	started := time.Now()

	// During the window the latest envelope (k2) serves normally through
	// Refresh + Exec; the retired k1 key stays dual-readable in the keyring
	// for any pinned old-version envelope still present.
	if _, err := env.hub.Refresh(ctx, ref); err != nil {
		t.Fatalf("Refresh during window: %v", err)
	}
	if _, err := executeCall(t, env.signRunner, claims2); err != nil {
		t.Fatalf("execute during dual-read window: %v", err)
	}
	if elapsed := time.Since(started); elapsed >= window {
		t.Fatalf("window assertions took %v, already past %v window", elapsed, window)
	}

	// After the window expires the retired k1 key is wiped from the keyring,
	// but the secret stays fully readable: the persisted k2 envelope is the
	// durable source of truth (upstream P0-1 fix — the old rewrap only
	// replaced the cache copy, so the value became unreadable once the old
	// key was retired).
	time.Sleep(window - time.Since(started) + 250*time.Millisecond)
	if _, err := env.hub.Refresh(ctx, ref); err != nil {
		t.Fatalf("Refresh after window: %v", err)
	}
	if _, err := executeCall(t, env.signRunner, claims2); err != nil {
		t.Fatalf("execute after window: %v", err)
	}
}

func TestEndToEndRelayVaultAndFakeAdaptor(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	key := jwt.DefaultRefKey

	// Direction 1: vault adaptor -> upstream fake adaptor.
	srcRef := secret.Ref{Adaptor: hashicorp.RegistryName, Key: key}
	if err := env.hub.RotateFor(ctx, jwt.SignOpName, hashicorp.RegistryName); err != nil {
		t.Fatalf("RotateFor source vault: %v", err)
	}
	claims1 := []byte(`{"sub":"relay-from-vault"}`)
	token1 := env.sign(t, claims1)

	sourceBlob, err := env.vault.Get(ctx, srcRef)
	if err != nil {
		t.Fatalf("Get source vault: %v", err)
	}
	if !bytes.HasPrefix(sourceBlob, []byte("spa1|")) {
		t.Fatalf("source backend did not store a spa1 envelope: %q", sourceBlob)
	}

	dstRef := secret.Ref{Adaptor: "fake", Key: key}
	if err := env.hub.Relay(ctx, srcRef, dstRef); err != nil {
		t.Fatalf("Relay vault -> fake: %v", err)
	}
	relayedBlob, fakeVersion, ok := env.fake.LatestRaw(key)
	if !ok || fakeVersion == "" {
		t.Fatalf("fake destination missing relayed secret (ok=%v version=%q)", ok, fakeVersion)
	}
	if !bytes.Equal(relayedBlob, sourceBlob) {
		t.Fatal("Relay did not copy the opaque ciphertext byte-identically")
	}
	fakeVerifyRunner := newOpHub(t, env, env.fake, "fake", jwt.VerifyOp{})
	res, err := executeCall(t, fakeVerifyRunner, token1)
	if err != nil {
		t.Fatalf("verify at fake destination: %v", err)
	}
	if !bytes.Equal(res.Out, claims1) {
		t.Fatalf("verify at fake destination payload = %s, want %s", res.Out, claims1)
	}

	// Direction 2: upstream fake adaptor -> vault adaptor.
	fakeKey := "relay/fake-to-vault"
	fakeSrcRef := secret.Ref{Adaptor: "fake", Key: fakeKey}
	if err := env.hub.Rotate(ctx, fakeSrcRef, staticGenerator(env.key2), "fake"); err != nil {
		t.Fatalf("Rotate source fake: %v", err)
	}
	claims2 := []byte(`{"sub":"relay-from-fake"}`)
	token2 := signWithKey(t, env.key2, claims2)
	fakeBlob, _, ok := env.fake.LatestRaw(fakeKey)
	if !ok {
		t.Fatal("fake source missing after Rotate")
	}

	vaultDstRef := secret.Ref{Adaptor: hashicorp.RegistryName, Key: fakeKey}
	if err := env.hub.Relay(ctx, fakeSrcRef, vaultDstRef); err != nil {
		t.Fatalf("Relay fake -> vault: %v", err)
	}
	vaultBlob, err := env.vault.Get(ctx, vaultDstRef)
	if err != nil {
		t.Fatalf("Get destination vault: %v", err)
	}
	if !bytes.Equal(vaultBlob, fakeBlob) {
		t.Fatal("Relay to vault did not store the opaque ciphertext byte-identically")
	}
	relayVerifyRunner := newOpHub(t, env, env.vault, hashicorp.RegistryName, customVerifyOp{
		name: "e2e-relay-verify",
		key:  fakeKey,
	})
	res, err = executeCall(t, relayVerifyRunner, token2)
	if err != nil {
		t.Fatalf("verify relayed fake -> vault: %v", err)
	}
	if !bytes.Equal(res.Out, claims2) {
		t.Fatalf("verify relayed payload = %s, want %s", res.Out, claims2)
	}
	versions, err := env.vault.ListVersions(ctx, vaultDstRef)
	if err != nil || len(versions) != 1 || versions[0].ID != "1" {
		t.Fatalf("ListVersions on relayed vault secret = (%+v, %v), want one version 1", versions, err)
	}
}

// TestEndToEndHubPruneProtectsLatest exercises the upstream M7 lifecycle
// policy through the real HashiCorp adaptor: the owning module's MaxKeep
// removes versions outside the count window, GraceTTL removes older versions,
// but the newest (latest) version is always protected.
func TestEndToEndHubPruneProtectsLatest(t *testing.T) {
	store, srv := newFakeVault(t, "e2e-vault-token")
	adaptor, err := hashicorp.New(hashicorp.Config{
		Address:    srv.URL,
		Token:      "e2e-vault-token",
		HTTPClient: srv.Client(),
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
	if err := hub.SetDefault(hashicorp.RegistryName); err != nil {
		t.Fatalf("hub.SetDefault: %v", err)
	}

	ctx := context.Background()
	ref := secret.Ref{Adaptor: hashicorp.RegistryName, Key: "retention/prune-key"}
	module := adaptortest.NewFakeOpAdaptor("e2e-prune-module", nil).
		SetRef(secret.Ref{Key: ref.Key}).
		SetLifecycle(secret.LifecyclePolicy{MaxKeep: 2, GraceTTL: time.Hour})
	if _, err := hub.RegisterOp(module); err != nil {
		t.Fatalf("hub.RegisterOp(prune module): %v", err)
	}

	for i, payload := range []string{"v1", "v2", "v3"} {
		buf, err := secret.NewBuffer([]byte(payload))
		if err != nil {
			t.Skipf("locked memory unavailable: %v", err)
		}
		if i == 0 {
			err = adaptor.Put(ctx, ref, buf)
		} else {
			_, err = adaptor.Rotate(ctx, ref, buf)
		}
		_ = buf.Destroy()
		if err != nil {
			t.Fatalf("write %s: %v", payload, err)
		}
	}

	// All three versions are older than GraceTTL, ordered oldest-first.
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
	if blob, err := adaptor.Get(ctx, oldRef); !errors.Is(err, hashicorp.ErrNotFound) || !errors.Is(err, secret.ErrSecretNotFound) || blob != nil {
		t.Fatalf("Get pruned v1 = (%q, %v), want nil + ErrNotFound wrapping ErrSecretNotFound", blob, err)
	}
}

var (
	_ secret.Adaptor      = (*hashicorp.Adaptor)(nil)
	_ secret.VersionStore = (*hashicorp.Adaptor)(nil)
	_ secret.OpAdaptor    = jwt.SignOp{}
	_ secret.OpAdaptor    = jwt.VerifyOp{}
)
