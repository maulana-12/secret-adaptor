package hashicorp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maulana-12/secret-plugable-adaptor/adaptortest"
	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

type fakeVersion struct {
	data      map[string]interface{}
	deleted   bool
	destroyed bool
	created   time.Time
}

type fakeSecret struct {
	versions map[int]*fakeVersion
	current  int
}

type fakeVault struct {
	t             *testing.T
	mu            sync.Mutex
	mounts        map[string]map[string]*fakeSecret
	expectedToken string
	deleteCalls   int
	requests      int
	tokens        []string
	namespaces    []string
	paths         []string
}

func newFakeVault(t *testing.T) (*fakeVault, *httptest.Server) {
	t.Helper()
	f := &fakeVault{
		t:      t,
		mounts: make(map[string]map[string]*fakeSecret),
	}
	srv := httptest.NewServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(srv.Close)
	return f, srv
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeVaultError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]interface{}{"errors": []string{message}})
}

func copyMap(in map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (f *fakeVault) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests++
	token := r.Header.Get("X-Vault-Token")
	namespace := r.Header.Get("X-Vault-Namespace")
	f.tokens = append(f.tokens, token)
	f.namespaces = append(f.namespaces, namespace)
	f.paths = append(f.paths, r.Method+" "+r.URL.RequestURI())
	expectedToken := f.expectedToken
	f.mu.Unlock()

	if expectedToken != "" && token != expectedToken {
		writeVaultError(w, http.StatusForbidden, "permission denied")
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/v1/") {
		writeVaultError(w, http.StatusNotFound, "unsupported path")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/v1/")
	mount, kind, key := "", "", ""
	for _, candidate := range []string{"data", "metadata", "delete"} {
		marker := "/" + candidate + "/"
		if idx := strings.Index(rest, marker); idx >= 0 {
			mount = rest[:idx]
			kind = candidate
			key = rest[idx+len(marker):]
			break
		}
	}
	if mount == "" || kind == "" || key == "" {
		writeVaultError(w, http.StatusNotFound, "unsupported path")
		return
	}

	switch r.Method {
	case http.MethodDelete:
		f.mu.Lock()
		f.deleteCalls++
		f.mu.Unlock()
		writeVaultError(w, http.StatusMethodNotAllowed, "delete not implemented in fake")
		return
	}

	switch kind {
	case "data":
		f.handleData(w, r, mount, key)
	case "metadata":
		f.handleMetadata(w, r, mount, key)
	case "delete":
		f.handleDelete(w, r, mount, key)
	default:
		writeVaultError(w, http.StatusNotFound, "unsupported path")
	}
}

// handleDelete implements the KV v2 soft-delete endpoint: POST
// /v1/<mount>/delete/<key> with {"versions": ["1", ...]}. Deleted versions
// keep their metadata (deletion_time set) but stop serving data.
func (f *fakeVault) handleDelete(w http.ResponseWriter, r *http.Request, mount, key string) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeVaultError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Versions []string `json:"versions"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeVaultError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(body.Versions) == 0 {
		writeVaultError(w, http.StatusBadRequest, "missing versions")
		return
	}

	f.mu.Lock()
	sec := f.mounts[mount][key]
	if sec == nil {
		f.mu.Unlock()
		writeVaultError(w, http.StatusNotFound, "secret not found")
		return
	}
	for _, raw := range body.Versions {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 || sec.versions[n] == nil {
			f.mu.Unlock()
			writeVaultError(w, http.StatusNotFound, "secret version not found")
			return
		}
	}
	for _, raw := range body.Versions {
		n, _ := strconv.Atoi(raw)
		sec.versions[n].deleted = true
	}
	f.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]interface{}{})
}

func (f *fakeVault) handleData(w http.ResponseWriter, r *http.Request, mount, key string) {
	switch r.Method {
	case http.MethodGet:
		version := 0
		if raw := r.URL.Query().Get("version"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed <= 0 {
				writeVaultError(w, http.StatusBadRequest, "invalid version")
				return
			}
			version = parsed
		}

		f.mu.Lock()
		sec := f.mounts[mount][key]
		if sec == nil {
			f.mu.Unlock()
			writeVaultError(w, http.StatusNotFound, "secret not found")
			return
		}
		if version == 0 {
			version = sec.current
		}
		ver := sec.versions[version]
		if ver == nil || ver.deleted || ver.destroyed {
			f.mu.Unlock()
			writeVaultError(w, http.StatusNotFound, "secret version not found")
			return
		}
		data := copyMap(ver.data)
		created := ver.created
		f.mu.Unlock()

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"data": map[string]interface{}{
				"data": data,
				"metadata": map[string]interface{}{
					"created_time":  created.UTC().Format(time.RFC3339Nano),
					"deletion_time": "",
					"destroyed":     false,
					"version":       version,
				},
			},
		})

	case http.MethodPost, http.MethodPut:
		var body struct {
			Data map[string]interface{} `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeVaultError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		rawValue, ok := body.Data["value"]
		if !ok {
			writeVaultError(w, http.StatusBadRequest, "missing data.value")
			return
		}
		value, ok := rawValue.(string)
		if !ok {
			writeVaultError(w, http.StatusBadRequest, "data.value must be a string")
			return
		}

		f.mu.Lock()
		if f.mounts[mount] == nil {
			f.mounts[mount] = make(map[string]*fakeSecret)
		}
		sec := f.mounts[mount][key]
		if sec == nil {
			sec = &fakeSecret{versions: make(map[int]*fakeVersion)}
			f.mounts[mount][key] = sec
		}
		sec.current++
		version := sec.current
		created := time.Now().UTC()
		sec.versions[version] = &fakeVersion{
			data:    map[string]interface{}{"value": value},
			created: created,
		}
		f.mu.Unlock()

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"data": map[string]interface{}{
				"created_time":  created.Format(time.RFC3339Nano),
				"deletion_time": "",
				"destroyed":     false,
				"version":       version,
			},
		})

	default:
		writeVaultError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (f *fakeVault) handleMetadata(w http.ResponseWriter, r *http.Request, mount, key string) {
	if r.Method != http.MethodGet {
		writeVaultError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	f.mu.Lock()
	sec := f.mounts[mount][key]
	if sec == nil {
		f.mu.Unlock()
		writeVaultError(w, http.StatusNotFound, "secret not found")
		return
	}
	versions := make(map[string]interface{}, len(sec.versions))
	for number, ver := range sec.versions {
		deletionTime := ""
		if ver.deleted {
			deletionTime = ver.created.UTC().Format(time.RFC3339Nano)
		}
		versions[strconv.Itoa(number)] = map[string]interface{}{
			"created_time":  ver.created.UTC().Format(time.RFC3339Nano),
			"deletion_time": deletionTime,
			"destroyed":     ver.destroyed,
			"version":       number,
		}
	}
	current := sec.current
	f.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"data": map[string]interface{}{
			"current_version": current,
			"max_versions":    0,
			"versions":        versions,
		},
	})
}

func (f *fakeVault) seedVersion(mount, key string, data map[string]interface{}) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mounts[mount] == nil {
		f.mounts[mount] = make(map[string]*fakeSecret)
	}
	sec := f.mounts[mount][key]
	if sec == nil {
		sec = &fakeSecret{versions: make(map[int]*fakeVersion)}
		f.mounts[mount][key] = sec
	}
	sec.current++
	sec.versions[sec.current] = &fakeVersion{
		data:    copyMap(data),
		created: time.Now().UTC(),
	}
	return sec.current
}

func (f *fakeVault) setVersionState(mount, key string, version int, deleted, destroyed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sec := f.mounts[mount][key]
	if sec == nil || sec.versions[version] == nil {
		f.t.Fatalf("fakeVault: no version %d for %s/%s", version, mount, key)
	}
	sec.versions[version].deleted = deleted
	sec.versions[version].destroyed = destroyed
}

func (f *fakeVault) versionNumbers(mount, key string) []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	sec := f.mounts[mount][key]
	if sec == nil {
		return nil
	}
	numbers := make([]int, 0, len(sec.versions))
	for n := range sec.versions {
		numbers = append(numbers, n)
	}
	return numbers
}

func (f *fakeVault) versionNumbersLocked(mount, key string) []int {
	sec := f.mounts[mount][key]
	if sec == nil {
		return nil
	}
	numbers := make([]int, 0, len(sec.versions))
	for n := range sec.versions {
		numbers = append(numbers, n)
	}
	return numbers
}

func (f *fakeVault) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests
}

func (f *fakeVault) deleteCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.deleteCalls
}

func (f *fakeVault) headers() (tokens, namespaces []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.tokens...), append([]string(nil), f.namespaces...)
}

func newAdaptor(t *testing.T, srv *httptest.Server) *Adaptor {
	t.Helper()
	a, err := New(Config{
		Address:    srv.URL,
		Token:      "test-token",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a
}

func putPayload(t *testing.T, a *Adaptor, ref secret.Ref, payload []byte) {
	t.Helper()
	buf, err := secret.NewBuffer(append([]byte(nil), payload...))
	if err != nil {
		t.Skipf("locked memory unavailable: %v", err)
	}
	defer func() { _ = buf.Destroy() }()
	if err := a.Put(context.Background(), ref, buf); err != nil {
		t.Fatalf("Put(%q, version=%q): %v", ref.Key, ref.Version, err)
	}
}

func rotatePayload(t *testing.T, a *Adaptor, ref secret.Ref, payload []byte) string {
	t.Helper()
	buf, err := secret.NewBuffer(append([]byte(nil), payload...))
	if err != nil {
		t.Skipf("locked memory unavailable: %v", err)
	}
	defer func() { _ = buf.Destroy() }()
	version, err := a.Rotate(context.Background(), ref, buf)
	if err != nil {
		t.Fatalf("Rotate(%q, version=%q): %v", ref.Key, ref.Version, err)
	}
	return version
}

func TestVersionStoreListAndDelete(t *testing.T) {
	f, srv := newFakeVault(t)
	a := newAdaptor(t, srv)
	ctx := context.Background()
	ref := secret.Ref{Adaptor: a.Name(), Key: "db/password"}

	putPayload(t, a, ref, []byte("one"))
	putPayload(t, a, ref, []byte("two"))
	putPayload(t, a, ref, []byte("three"))

	versions, err := a.ListVersions(ctx, ref)
	if err != nil {
		t.Fatalf("ListVersions: %v", err)
	}
	if len(versions) != 3 || versions[0].ID != "1" || versions[1].ID != "2" || versions[2].ID != "3" {
		t.Fatalf("ListVersions = %v, want [1 2 3]", versions)
	}
	for _, info := range versions {
		if info.CreatedAt.IsZero() {
			t.Fatalf("ListVersions version %q has no creation time", info.ID)
		}
	}

	if err := a.DeleteVersion(ctx, ref, "1"); err != nil {
		t.Fatalf("DeleteVersion(1): %v", err)
	}
	after, err := a.ListVersions(ctx, ref)
	if err != nil {
		t.Fatalf("ListVersions after delete: %v", err)
	}
	if len(after) != 2 || after[0].ID != "2" || after[1].ID != "3" {
		t.Fatalf("ListVersions after delete = %v, want [2 3]", after)
	}

	// A pinned read of the soft-deleted version fails closed.
	blob, err := a.Get(ctx, secret.Ref{Adaptor: a.Name(), Key: ref.Key, Version: "1"})
	if err == nil {
		t.Fatal("Get of a deleted version must fail")
	}
	if blob != nil {
		t.Fatal("Get of a deleted version must not return a payload")
	}
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get of a deleted version err = %v, want ErrNotFound", err)
	}

	// Unknown versions and invalid ids fail without side effects.
	if err := a.DeleteVersion(ctx, ref, "99"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteVersion(99) err = %v, want ErrNotFound", err)
	}
	if err := a.DeleteVersion(ctx, ref, "0x1"); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("DeleteVersion(0x1) err = %v, want ErrInvalidRef", err)
	}
	absent := secret.Ref{Adaptor: a.Name(), Key: "definitely-absent"}
	if got, err := a.ListVersions(ctx, absent); err == nil {
		t.Fatal("ListVersions on an absent key must fail")
	} else if got != nil {
		t.Fatal("ListVersions on an absent key must return a nil slice")
	} else if !errors.Is(err, secret.ErrSecretNotFound) {
		t.Fatalf("ListVersions absent err = %v, want secret.ErrSecretNotFound", err)
	}

	// Destroyed versions are omitted from the listing as well.
	f.setVersionState("secret", ref.Key, 2, false, true)
	destroyed, err := a.ListVersions(ctx, ref)
	if err != nil {
		t.Fatalf("ListVersions after destroy: %v", err)
	}
	if len(destroyed) != 1 || destroyed[0].ID != "3" {
		t.Fatalf("ListVersions after destroy = %v, want [3]", destroyed)
	}
}

func TestConformance(t *testing.T) {
	f, srv := newFakeVault(t)
	f.expectedToken = "test-token"
	a := newAdaptor(t, srv)
	if got := a.Name(); got != RegistryName {
		t.Fatalf("Name = %q, want %q", got, RegistryName)
	}
	adaptortest.Conformance(t, a)
	if got := f.deleteCallCount(); got != 0 {
		t.Fatalf("adaptor issued %d delete calls, want 0", got)
	}
}

func TestPutGetVersionAndGrace(t *testing.T) {
	f, srv := newFakeVault(t)
	f.expectedToken = "test-token"
	a := newAdaptor(t, srv)
	ctx := context.Background()
	ref := secret.Ref{Adaptor: a.Name(), Key: "service/jwt-key"}

	oldPayload := []byte("spa1|1|grace-old|opaque-ciphertext-old")
	putPayload(t, a, ref, oldPayload)
	versions, err := a.ListVersions(ctx, ref)
	if err != nil || len(versions) != 1 || versions[0].ID != "1" {
		t.Fatalf("ListVersions after first Put = (%+v, %v), want ID 1", versions, err)
	}
	v1 := versions[0].ID
	got, err := a.Get(ctx, ref)
	if err != nil || !bytes.Equal(got, oldPayload) {
		t.Fatalf("Get after first Put = (%x, %v), want %x", got, err, oldPayload)
	}

	// Binary envelope bytes must round-trip byte-identically through base64.
	newPayload := make([]byte, 256)
	for i := range newPayload {
		newPayload[i] = byte(i)
	}
	v2 := rotatePayload(t, a, ref, newPayload)
	if v2 != "2" || v2 == v1 {
		t.Fatalf("Rotate returned version %q, want \"2\"", v2)
	}
	got, err = a.Get(ctx, ref)
	if err != nil || !bytes.Equal(got, newPayload) {
		t.Fatalf("Get latest = (%x, %v), want %x", got, err, newPayload)
	}

	// Grace period: explicitly pinned old version remains readable.
	oldRef := secret.Ref{Adaptor: a.Name(), Key: ref.Key, Version: v1}
	gotOld, err := a.Get(ctx, oldRef)
	if err != nil || !bytes.Equal(gotOld, oldPayload) {
		t.Fatalf("Get pinned v%s = (%x, %v), want %x", v1, gotOld, err, oldPayload)
	}

	// A re-sealed ciphertext becomes another new version; prior versions stay.
	rewrapped := []byte("spa1|1|grace-rewrapped|different-ciphertext")
	v3 := rotatePayload(t, a, ref, rewrapped)
	if v3 != "3" {
		t.Fatalf("Rotate returned version %q, want \"3\"", v3)
	}
	gotNew, err := a.Get(ctx, ref)
	if err != nil || !bytes.Equal(gotNew, rewrapped) {
		t.Fatalf("Get latest after rewrap = (%x, %v), want %x", gotNew, err, rewrapped)
	}
	gotOld, err = a.Get(ctx, oldRef)
	if err != nil || !bytes.Equal(gotOld, oldPayload) {
		t.Fatalf("Get pinned v%s after rewrap = (%x, %v), want %x", v1, gotOld, err, oldPayload)
	}
	gotV2, err := a.Get(ctx, secret.Ref{Adaptor: a.Name(), Key: ref.Key, Version: v2})
	if err != nil || !bytes.Equal(gotV2, newPayload) {
		t.Fatalf("Get pinned v%s = (%x, %v), want %x", v2, gotV2, err, newPayload)
	}

	if got := f.versionNumbers(DefaultMount, ref.Key); len(got) != 3 {
		t.Fatalf("fake Vault retained versions %v, want 3 versions", got)
	}
	if got := f.deleteCallCount(); got != 0 {
		t.Fatalf("Put issued %d delete calls, want 0", got)
	}
}

func TestDeletedVersionDoesNotFallbackToLatest(t *testing.T) {
	f, srv := newFakeVault(t)
	a := newAdaptor(t, srv)
	ctx := context.Background()
	ref := secret.Ref{Adaptor: a.Name(), Key: "service/deleted-version"}

	oldPayload := []byte("spa1|1|old|old-value")
	newPayload := []byte("spa1|1|new|new-value")
	latestPayload := []byte("spa1|1|latest|latest-value")
	putPayload(t, a, ref, oldPayload)
	putPayload(t, a, ref, newPayload)
	putPayload(t, a, ref, latestPayload)

	f.setVersionState(DefaultMount, ref.Key, 1, true, false)
	for _, version := range []string{"1", "99"} {
		pinned := secret.Ref{Adaptor: a.Name(), Key: ref.Key, Version: version}
		got, err := a.Get(ctx, pinned)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("Get pinned v%s err = %v, want ErrNotFound", version, err)
		}
		if got != nil {
			t.Fatalf("Get pinned v%s payload = %x, want nil (no fallback to latest)", version, got)
		}
	}

	f.setVersionState(DefaultMount, ref.Key, 2, false, true)
	pinned := secret.Ref{Adaptor: a.Name(), Key: ref.Key, Version: "2"}
	got, err := a.Get(ctx, pinned)
	if !errors.Is(err, ErrNotFound) || got != nil {
		t.Fatalf("Get destroyed v2 = (%x, %v), want nil + ErrNotFound", got, err)
	}

	latest, err := a.Get(ctx, ref)
	if err != nil || !bytes.Equal(latest, latestPayload) {
		t.Fatalf("Get latest after old-version removal = (%x, %v), want %x", latest, err, latestPayload)
	}
	versions, err := a.ListVersions(ctx, ref)
	if err != nil || len(versions) != 1 || versions[0].ID != "3" {
		t.Fatalf("ListVersions after removals = (%+v, %v), want ID 3", versions, err)
	}
}

func TestNotFoundErrors(t *testing.T) {
	_, srv := newFakeVault(t)
	a := newAdaptor(t, srv)
	ctx := context.Background()
	ref := secret.Ref{Adaptor: a.Name(), Key: "absent/key"}

	if got, err := a.Get(ctx, ref); !errors.Is(err, ErrNotFound) || !errors.Is(err, secret.ErrSecretNotFound) || got != nil {
		t.Fatalf("Get absent = (%x, %v), want nil + ErrNotFound wrapping secret.ErrSecretNotFound", got, err)
	}
	if got, err := a.Get(ctx, secret.Ref{Adaptor: a.Name(), Key: ref.Key, Version: "1"}); !errors.Is(err, ErrNotFound) || got != nil {
		t.Fatalf("Get absent pinned = (%x, %v), want nil + ErrNotFound", got, err)
	}
	if got, err := a.ListVersions(ctx, ref); !errors.Is(err, ErrNotFound) || !errors.Is(err, secret.ErrSecretNotFound) || got != nil {
		t.Fatalf("ListVersions absent = (%+v, %v), want nil + ErrNotFound wrapping secret.ErrSecretNotFound", got, err)
	}
}

func TestInvalidStoredPayload(t *testing.T) {
	f, srv := newFakeVault(t)
	a := newAdaptor(t, srv)
	ctx := context.Background()

	cases := []struct {
		name string
		key  string
		data map[string]interface{}
	}{
		{name: "missing value", key: "bad/missing", data: map[string]interface{}{}},
		{name: "non-string value", key: "bad/type", data: map[string]interface{}{"value": 123}},
		{name: "invalid base64", key: "bad/base64", data: map[string]interface{}{"value": "***not-base64***"}},
	}
	for _, tc := range cases {
		f.seedVersion(DefaultMount, tc.key, tc.data)
		got, err := a.Get(ctx, secret.Ref{Adaptor: a.Name(), Key: tc.key})
		if !errors.Is(err, ErrInvalidPayload) {
			t.Fatalf("%s: Get err = %v, want ErrInvalidPayload", tc.name, err)
		}
		if got != nil {
			t.Fatalf("%s: Get payload = %x, want nil", tc.name, got)
		}
	}
}

func TestEmptyPayloadRoundTrip(t *testing.T) {
	_, srv := newFakeVault(t)
	a := newAdaptor(t, srv)
	ctx := context.Background()
	ref := secret.Ref{Adaptor: a.Name(), Key: "service/empty"}

	buf, err := secret.NewBuffer([]byte{})
	if err != nil {
		t.Skipf("locked memory unavailable: %v", err)
	}
	defer func() { _ = buf.Destroy() }()
	if err := a.Put(ctx, ref, buf); err != nil {
		t.Fatalf("Put empty: %v", err)
	}
	got, err := a.Get(ctx, ref)
	if err != nil {
		t.Fatalf("Get empty: %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Fatalf("Get empty = %#v, want non-nil empty slice", got)
	}
}

func TestConfigValidation(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("New with empty Address must fail")
	}
	if _, err := New(Config{Address: "http://example.com", Mount: "a/../b"}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("New with invalid mount err = %v, want ErrInvalidRef", err)
	}
	if _, err := New(Config{Address: "http://example.com", Mount: "/"}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("New with empty mount after trim err = %v, want ErrInvalidRef", err)
	}
	if _, err := New(Config{Address: "://bad-url"}); err == nil {
		t.Fatal("New with malformed Address must fail")
	}
}

func TestCustomMountPath(t *testing.T) {
	f, srv := newFakeVault(t)
	a, err := New(Config{
		Address:    srv.URL,
		Token:      "test-token",
		Mount:      "/team/kv/",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ref := secret.Ref{Adaptor: a.Name(), Key: "app/secret"}
	payload := []byte("spa1|1|mount|opaque")
	putPayload(t, a, ref, payload)
	got, err := a.Get(context.Background(), ref)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("Get via custom mount = (%x, %v), want %x", got, err, payload)
	}
	f.mu.Lock()
	numbers := f.versionNumbersLocked("team/kv", ref.Key)
	f.mu.Unlock()
	if len(numbers) != 1 {
		t.Fatalf("custom mount versions = %v, want one version", numbers)
	}
}

func TestConfigIsolatesEnvironmentCredentials(t *testing.T) {
	t.Setenv("VAULT_ADDR", "http://127.0.0.1:1")
	t.Setenv("VAULT_TOKEN", "env-token")
	t.Setenv("VAULT_NAMESPACE", "env-ns")

	f, srv := newFakeVault(t)
	f.expectedToken = "cfg-token"
	a, err := New(Config{
		Address:    srv.URL,
		Token:      "cfg-token",
		Namespace:  "cfg-ns",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	putPayload(t, a, secret.Ref{Adaptor: a.Name(), Key: "env/check"}, []byte("spa1|1|x|y"))

	a2, err := New(Config{
		Address:    srv.URL,
		Token:      "cfg-token",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("New without namespace: %v", err)
	}
	putPayload(t, a2, secret.Ref{Adaptor: a2.Name(), Key: "env/check-no-ns"}, []byte("spa1|1|z|w"))

	tokens, namespaces := f.headers()
	if len(tokens) == 0 || len(tokens) != len(namespaces) {
		t.Fatalf("recorded headers tokens=%d namespaces=%d", len(tokens), len(namespaces))
	}
	firstCount := 0
	for i, tok := range tokens {
		if tok != "cfg-token" {
			t.Fatalf("request %d token = %q, want cfg-token", i, tok)
		}
		if namespaces[i] == "cfg-ns" {
			firstCount = i + 1
		}
		if namespaces[i] != "cfg-ns" && namespaces[i] != "" {
			t.Fatalf("request %d namespace = %q, expected cfg-ns or empty", i, namespaces[i])
		}
	}
	if firstCount == 0 {
		t.Fatal("no request carried configured X-Vault-Namespace")
	}
	if namespaces[len(namespaces)-1] != "" {
		t.Fatalf("request without config namespace carried %q, want empty", namespaces[len(namespaces)-1])
	}
}

type countingTransport struct {
	base  http.RoundTripper
	calls atomic.Int64
}

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return c.base.RoundTrip(r)
}

func TestCustomHTTPClientIsUsed(t *testing.T) {
	_, srv := newFakeVault(t)
	transport := &countingTransport{base: srv.Client().Transport}
	if transport.base == nil {
		transport.base = http.DefaultTransport
	}
	client := &http.Client{Transport: transport}
	a, err := New(Config{
		Address:    srv.URL,
		Token:      "test-token",
		HTTPClient: client,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	putPayload(t, a, secret.Ref{Adaptor: a.Name(), Key: "http/client"}, []byte("spa1|1|client|value"))
	if transport.calls.Load() == 0 {
		t.Fatal("custom HTTPClient was not used")
	}
}

func TestInvalidRefsDoNotCallBackend(t *testing.T) {
	f, srv := newFakeVault(t)
	a := newAdaptor(t, srv)
	ctx := context.Background()
	before := f.requestCount()

	invalidRefs := []secret.Ref{
		{Key: ""},
		{Key: "/leading"},
		{Key: "trailing/"},
		{Key: "a//b"},
		{Key: "a/./b"},
		{Key: "a/../b"},
		{Key: "bad\x00key"},
		{Key: "bad\nkey"},
		{Key: "valid", Version: "0"},
		{Key: "valid", Version: "-1"},
		{Key: "valid", Version: "abc"},
		{Key: "valid", Version: "01"},
		{Key: "valid", Version: "1.0"},
	}
	for _, ref := range invalidRefs {
		if got, err := a.Get(ctx, ref); !errors.Is(err, ErrInvalidRef) || got != nil {
			t.Fatalf("Get(%+v) = (%x, %v), want nil + ErrInvalidRef", ref, got, err)
		}
		if _, err := a.ListVersions(ctx, ref); !errors.Is(err, ErrInvalidRef) {
			t.Fatalf("ListVersions(%+v) err = %v, want ErrInvalidRef", ref, err)
		}
		if err := a.Put(ctx, ref, nil); !errors.Is(err, ErrInvalidRef) {
			t.Fatalf("Put(%+v) err = %v, want ErrInvalidRef", ref, err)
		}
		if _, err := a.Rotate(ctx, ref, nil); !errors.Is(err, ErrInvalidRef) {
			t.Fatalf("Rotate(%+v) err = %v, want ErrInvalidRef", ref, err)
		}
	}
	if after := f.requestCount(); after != before {
		t.Fatalf("invalid refs issued %d backend requests, want 0", after-before)
	}
}

func TestDestroyedBufferAndCanceledContext(t *testing.T) {
	f, srv := newFakeVault(t)
	a := newAdaptor(t, srv)
	ref := secret.Ref{Adaptor: a.Name(), Key: "buffer/check"}

	before := f.requestCount()
	if err := a.Put(context.Background(), ref, nil); !errors.Is(err, secret.ErrBufferDestroyed) {
		t.Fatalf("Put nil buffer err = %v, want ErrBufferDestroyed", err)
	}
	destroyed, err := secret.NewBuffer([]byte("spa1|1|destroyed|value"))
	if err != nil {
		t.Skipf("locked memory unavailable: %v", err)
	}
	if err := destroyed.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if err := a.Put(context.Background(), ref, destroyed); !errors.Is(err, secret.ErrBufferDestroyed) {
		t.Fatalf("Put destroyed buffer err = %v, want ErrBufferDestroyed", err)
	}
	if _, err := a.Rotate(context.Background(), ref, nil); !errors.Is(err, secret.ErrBufferDestroyed) {
		t.Fatalf("Rotate nil buffer err = %v, want ErrBufferDestroyed", err)
	}
	if _, err := a.Rotate(context.Background(), ref, destroyed); !errors.Is(err, secret.ErrBufferDestroyed) {
		t.Fatalf("Rotate destroyed buffer err = %v, want ErrBufferDestroyed", err)
	}
	if got := f.requestCount(); got != before {
		t.Fatalf("destroyed buffer Put/Rotate issued %d requests, want 0", got-before)
	}

	buf, err := secret.NewBuffer([]byte("spa1|1|canceled|value"))
	if err != nil {
		t.Skipf("locked memory unavailable: %v", err)
	}
	defer func() { _ = buf.Destroy() }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.Put(ctx, ref, buf); !errors.Is(err, context.Canceled) {
		t.Fatalf("Put canceled ctx err = %v, want context.Canceled", err)
	}
	if _, err := a.Rotate(ctx, ref, buf); !errors.Is(err, context.Canceled) {
		t.Fatalf("Rotate canceled ctx err = %v, want context.Canceled", err)
	}
	if buf.IsDestroyed() {
		t.Fatal("Put/Rotate must not destroy caller's buffer")
	}
	if got, err := a.Get(ctx, ref); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatalf("Get canceled ctx = (%x, %v), want nil + context.Canceled", got, err)
	}
}

func TestConcurrentPutGet(t *testing.T) {
	f, srv := newFakeVault(t)
	a := newAdaptor(t, srv)
	const workers = 8
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			key := fmt.Sprintf("concurrent/key-%d", i)
			ref := secret.Ref{Adaptor: a.Name(), Key: key}
			payload := []byte(fmt.Sprintf("spa1|1|worker-%d|opaque", i))
			buf, err := secret.NewBuffer(append([]byte(nil), payload...))
			if err != nil {
				errCh <- fmt.Errorf("worker %d NewBuffer: %w", i, err)
				return
			}
			defer func() { _ = buf.Destroy() }()
			ctx := context.Background()
			if err := a.Put(ctx, ref, buf); err != nil {
				errCh <- fmt.Errorf("worker %d Put: %w", i, err)
				return
			}
			got, err := a.Get(ctx, ref)
			if err != nil {
				errCh <- fmt.Errorf("worker %d Get: %w", i, err)
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- fmt.Errorf("worker %d Get = %x, want %x", i, got, payload)
				return
			}
			versions, err := a.ListVersions(ctx, ref)
			if err != nil || len(versions) != 1 || versions[0].ID != "1" {
				errCh <- fmt.Errorf("worker %d ListVersions = (%+v, %v), want ID 1", i, versions, err)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
	if got := f.requestCount(); got != workers*3 {
		t.Fatalf("backend requests = %d, want %d", got, workers*3)
	}
}

func TestPositiveInt(t *testing.T) {
	cases := []struct {
		in   interface{}
		want int
		ok   bool
	}{
		{in: json.Number("3"), want: 3, ok: true},
		{in: json.Number("0"), ok: false},
		{in: float64(4), want: 4, ok: true},
		{in: float64(4.5), ok: false},
		{in: 5, want: 5, ok: true},
		{in: int64(6), want: 6, ok: true},
		{in: "7", want: 7, ok: true},
		{in: "abc", ok: false},
		{in: nil, ok: false},
	}
	for _, tc := range cases {
		got, ok := positiveInt(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("positiveInt(%#v) = (%d, %v), want (%d, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestTokenFuncUsesFreshTokenPerRequest(t *testing.T) {
	f, srv := newFakeVault(t)
	var calls int32
	a, err := New(Config{
		Address: srv.URL,
		Token:   "static-ignored",
		TokenFunc: func(ctx context.Context) (string, error) {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			n := atomic.AddInt32(&calls, 1)
			return fmt.Sprintf("dynamic-%d", n), nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ref := secret.Ref{Adaptor: a.Name(), Key: "token-func/key"}

	putPayload(t, a, ref, []byte("first"))
	if got, err := a.Get(context.Background(), ref); err != nil || !bytes.Equal(got, []byte("first")) {
		t.Fatalf("Get = (%q, %v), want first", got, err)
	}
	if got := rotatePayload(t, a, ref, []byte("second")); got != "2" {
		t.Fatalf("Rotate version = %q, want 2", got)
	}

	f.mu.Lock()
	tokens := append([]string(nil), f.tokens...)
	f.mu.Unlock()
	if len(tokens) != 3 {
		t.Fatalf("backend requests = %d, want 3", len(tokens))
	}
	for i, token := range tokens {
		want := fmt.Sprintf("dynamic-%d", i+1)
		if token != want {
			t.Fatalf("request %d token = %q, want %q", i+1, token, want)
		}
	}
}

func TestTokenFuncErrorsFailClosed(t *testing.T) {
	f, srv := newFakeVault(t)
	a, err := New(Config{
		Address: srv.URL,
		TokenFunc: func(context.Context) (string, error) {
			return "", errors.New("token backend unavailable")
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ref := secret.Ref{Adaptor: a.Name(), Key: "token-func/error"}
	if got, err := a.Get(context.Background(), ref); err == nil || got != nil {
		t.Fatalf("Get = (%q, %v), want error + nil", got, err)
	}
	if _, err := a.ListVersions(context.Background(), ref); err == nil {
		t.Fatal("ListVersions succeeded despite token error")
	}
	buf, err := secret.NewBuffer([]byte("value"))
	if err != nil {
		t.Skipf("locked memory unavailable: %v", err)
	}
	defer func() { _ = buf.Destroy() }()
	if err := a.Put(context.Background(), ref, buf); err == nil {
		t.Fatal("Put succeeded despite token error")
	}
	if _, err := a.Rotate(context.Background(), ref, buf); err == nil {
		t.Fatal("Rotate succeeded despite token error")
	}
	if f.requests != 0 {
		t.Fatalf("backend requests = %d, want 0", f.requests)
	}

	empty, err := New(Config{
		Address: srv.URL,
		TokenFunc: func(context.Context) (string, error) {
			return "   ", nil
		},
	})
	if err != nil {
		t.Fatalf("New empty token func: %v", err)
	}
	if got, err := empty.Get(context.Background(), ref); err == nil || got != nil {
		t.Fatalf("Get with empty token = (%q, %v), want error + nil", got, err)
	}
}

func TestTokenFuncConcurrentRequests(t *testing.T) {
	f, srv := newFakeVault(t)
	f.expectedToken = "shared-dynamic-token"
	a, err := New(Config{
		Address: srv.URL,
		TokenFunc: func(context.Context) (string, error) {
			return "shared-dynamic-token", nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ref := secret.Ref{Adaptor: a.Name(), Key: "token-func/concurrent"}
	putPayload(t, a, ref, []byte("value"))

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got, err := a.Get(context.Background(), ref); err != nil || !bytes.Equal(got, []byte("value")) {
				t.Errorf("Get = (%q, %v), want value", got, err)
			}
		}()
	}
	wg.Wait()
}
