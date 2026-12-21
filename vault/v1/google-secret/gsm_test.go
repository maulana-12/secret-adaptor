package gsm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/googleapis/gax-go/v2"
	"github.com/maulana-12/secret-plugable-adaptor/adaptortest"
	"github.com/maulana-12/secret-plugable-adaptor/secret"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// fakeClient is an in-memory Secret Manager implementation covering the
// subset used by the adaptor (access/add/get-version/create). It stores the
// exact bytes passed to AddSecretVersion, mirroring the proto bytes contract.
// fakeVersion mirrors one Secret Manager secret version.
type fakeVersion struct {
	payload []byte
	created time.Time
	state   secretmanagerpb.SecretVersion_State
}

type fakeSecret struct {
	versions []*fakeVersion
}

type fakeClient struct {
	mu          sync.Mutex
	project     string
	secrets     map[string]*fakeSecret
	accessCalls []string
	addCalls    int
	createCalls int
	replication *secretmanagerpb.Replication
}

func newFakeClient(project string) *fakeClient {
	return &fakeClient{project: project, secrets: make(map[string]*fakeSecret)}
}

func (f *fakeClient) ctxErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func parseSecretVersionName(name string) (project, key, version string, err error) {
	parts := strings.Split(name, "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "secrets" || parts[4] != "versions" {
		return "", "", "", fmt.Errorf("invalid secret version name %q", name)
	}
	if parts[1] == "" || parts[3] == "" || parts[5] == "" {
		return "", "", "", fmt.Errorf("invalid secret version name %q", name)
	}
	return parts[1], parts[3], parts[5], nil
}

func parseSecretParent(parent string) (project, key string, err error) {
	parts := strings.Split(parent, "/")
	if len(parts) != 4 || parts[0] != "projects" || parts[2] != "secrets" {
		return "", "", fmt.Errorf("invalid secret parent %q", parent)
	}
	if parts[1] == "" || parts[3] == "" {
		return "", "", fmt.Errorf("invalid secret parent %q", parent)
	}
	return parts[1], parts[3], nil
}

func parseProjectName(parent string) (string, error) {
	parts := strings.Split(parent, "/")
	if len(parts) != 2 || parts[0] != "projects" || parts[1] == "" {
		return "", fmt.Errorf("invalid project parent %q", parent)
	}
	return parts[1], nil
}

// resolveVersion must be called with f.mu held. It returns the numeric
// version ID and the stored version entry.
func (f *fakeClient) resolveVersion(secretKey, version string) (string, *fakeVersion, error) {
	sec, ok := f.secrets[secretKey]
	if !ok || len(sec.versions) == 0 {
		return "", nil, status.Error(codes.NotFound, "secret not found")
	}
	if version == "latest" || version == "" {
		id := strconv.Itoa(len(sec.versions))
		return id, sec.versions[len(sec.versions)-1], nil
	}
	n, err := strconv.Atoi(version)
	if err != nil || n < 1 || n > len(sec.versions) {
		return "", nil, status.Error(codes.NotFound, "secret version not found")
	}
	return version, sec.versions[n-1], nil
}

func (f *fakeClient) AccessSecretVersion(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest, _ ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	if err := f.ctxErr(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accessCalls = append(f.accessCalls, req.GetName())
	project, key, version, err := parseSecretVersionName(req.GetName())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if project != f.project {
		return nil, status.Error(codes.NotFound, "project not found")
	}
	id, ver, err := f.resolveVersion(key, version)
	if err != nil {
		return nil, err
	}
	switch ver.state {
	case secretmanagerpb.SecretVersion_DESTROYED:
		return nil, status.Error(codes.NotFound, "secret version destroyed")
	case secretmanagerpb.SecretVersion_DISABLED:
		return nil, status.Error(codes.FailedPrecondition, "secret version disabled")
	}
	payload := append([]byte(nil), ver.payload...)
	if payload == nil {
		payload = []byte{}
	}
	return &secretmanagerpb.AccessSecretVersionResponse{
		Name:    fmt.Sprintf("projects/%s/secrets/%s/versions/%s", project, key, id),
		Payload: &secretmanagerpb.SecretPayload{Data: payload},
	}, nil
}

func (f *fakeClient) AddSecretVersion(ctx context.Context, req *secretmanagerpb.AddSecretVersionRequest, _ ...gax.CallOption) (*secretmanagerpb.SecretVersion, error) {
	if err := f.ctxErr(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addCalls++
	project, key, err := parseSecretParent(req.GetParent())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if project != f.project {
		return nil, status.Error(codes.NotFound, "project not found")
	}
	sec, ok := f.secrets[key]
	if !ok {
		return nil, status.Error(codes.NotFound, "secret not found")
	}
	payload := append([]byte(nil), req.GetPayload().GetData()...)
	sec.versions = append(sec.versions, &fakeVersion{
		payload: payload,
		created: time.Now().UTC(),
		state:   secretmanagerpb.SecretVersion_ENABLED,
	})
	id := strconv.Itoa(len(sec.versions))
	return &secretmanagerpb.SecretVersion{
		Name:  fmt.Sprintf("projects/%s/secrets/%s/versions/%s", project, key, id),
		State: secretmanagerpb.SecretVersion_ENABLED,
	}, nil
}

func (f *fakeClient) GetSecretVersion(ctx context.Context, req *secretmanagerpb.GetSecretVersionRequest, _ ...gax.CallOption) (*secretmanagerpb.SecretVersion, error) {
	if err := f.ctxErr(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	project, key, version, err := parseSecretVersionName(req.GetName())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if project != f.project {
		return nil, status.Error(codes.NotFound, "project not found")
	}
	id, ver, err := f.resolveVersion(key, version)
	if err != nil {
		return nil, err
	}
	return &secretmanagerpb.SecretVersion{
		Name:  fmt.Sprintf("projects/%s/secrets/%s/versions/%s", project, key, id),
		State: ver.state,
	}, nil
}

func (f *fakeClient) CreateSecret(ctx context.Context, req *secretmanagerpb.CreateSecretRequest, _ ...gax.CallOption) (*secretmanagerpb.Secret, error) {
	if err := f.ctxErr(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.createCalls++
	project, err := parseProjectName(req.GetParent())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if project != f.project {
		return nil, status.Error(codes.NotFound, "project not found")
	}
	if req.GetSecretId() == "" || !isValidSecretID(req.GetSecretId()) {
		return nil, status.Error(codes.InvalidArgument, "invalid secret id")
	}
	if _, exists := f.secrets[req.GetSecretId()]; exists {
		return nil, status.Error(codes.AlreadyExists, "secret already exists")
	}
	f.replication = req.GetSecret().GetReplication()
	f.secrets[req.GetSecretId()] = &fakeSecret{}
	return &secretmanagerpb.Secret{
		Name: fmt.Sprintf("projects/%s/secrets/%s", project, req.GetSecretId()),
	}, nil
}

func (f *fakeClient) destroy(key, version string) {
	f.setState(key, version, secretmanagerpb.SecretVersion_DESTROYED)
}

func (f *fakeClient) disable(key, version string) {
	f.setState(key, version, secretmanagerpb.SecretVersion_DISABLED)
}

func (f *fakeClient) setState(key, version string, state secretmanagerpb.SecretVersion_State) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, _ := strconv.Atoi(version)
	if sec, ok := f.secrets[key]; ok && n >= 1 && n <= len(sec.versions) {
		sec.versions[n-1].state = state
	}
}

// ListVersions implements VersionRetention, returning every non-DESTROYED
// version resource of the parent secret with creation times, oldest first.
func (f *fakeClient) ListVersions(ctx context.Context, parent string) ([]*secretmanagerpb.SecretVersion, error) {
	if err := f.ctxErr(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	project, key, err := parseSecretParent(parent)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if project != f.project {
		return nil, status.Error(codes.NotFound, "project not found")
	}
	sec, ok := f.secrets[key]
	if !ok {
		return nil, status.Error(codes.NotFound, "secret not found")
	}
	var versions []*secretmanagerpb.SecretVersion
	for i, ver := range sec.versions {
		if ver.state == secretmanagerpb.SecretVersion_DESTROYED {
			continue
		}
		name := fmt.Sprintf("projects/%s/secrets/%s/versions/%d", f.project, key, i+1)
		sv := &secretmanagerpb.SecretVersion{Name: name, State: ver.state}
		if !ver.created.IsZero() {
			sv.CreateTime = timestamppb.New(ver.created)
		}
		versions = append(versions, sv)
	}
	return versions, nil
}

// DestroyVersion implements VersionRetention, irreversibly destroying one
// version. Unknown or already-destroyed versions fail with NotFound.
func (f *fakeClient) DestroyVersion(ctx context.Context, name string) error {
	if err := f.ctxErr(ctx); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	project, key, version, err := parseSecretVersionName(name)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if project != f.project {
		return status.Error(codes.NotFound, "project not found")
	}
	_, ver, err := f.resolveVersion(key, version)
	if err != nil {
		return err
	}
	if ver.state == secretmanagerpb.SecretVersion_DESTROYED {
		return status.Error(codes.NotFound, "secret version already destroyed")
	}
	ver.state = secretmanagerpb.SecretVersion_DESTROYED
	return nil
}

func (f *fakeClient) stored(key string) [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	sec, ok := f.secrets[key]
	if !ok {
		return nil
	}
	out := make([][]byte, 0, len(sec.versions))
	for _, v := range sec.versions {
		if v.state == secretmanagerpb.SecretVersion_DESTROYED {
			continue
		}
		out = append(out, append([]byte(nil), v.payload...))
	}
	return out
}

func newTestAdaptor(t *testing.T) (*Adaptor, *fakeClient) {
	t.Helper()
	fc := newFakeClient("test-project")
	a, err := New(context.Background(), Config{ProjectID: "test-project", Client: fc})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a, fc
}

func put(t *testing.T, a *Adaptor, ref secret.Ref, payload []byte) {
	t.Helper()
	buf, err := secret.NewBuffer(append([]byte(nil), payload...))
	if err != nil {
		t.Skipf("locked memory unavailable: %v", err)
	}
	defer func() { _ = buf.Destroy() }()
	if err := a.Put(context.Background(), ref, buf); err != nil {
		t.Fatalf("Put(%q): %v", ref.Key, err)
	}
}

func TestConformance(t *testing.T) {
	a, _ := newTestAdaptor(t)
	adaptortest.Conformance(t, a)
}

func TestPrunerListAndDelete(t *testing.T) {
	a, _ := newTestAdaptor(t)
	ctx := context.Background()
	ref := secret.Ref{Adaptor: a.Name(), Key: "db/password"}

	put(t, a, ref, []byte("one"))
	put(t, a, ref, []byte("two"))
	put(t, a, ref, []byte("three"))

	versions, err := a.ListVersions(ctx, ref)
	if err != nil {
		t.Fatalf("ListVersions: %v", err)
	}
	if len(versions) != 3 || versions[0].ID != "1" || versions[1].ID != "2" || versions[2].ID != "3" {
		t.Fatalf("ListVersions = %v, want [1 2 3]", versions)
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

	// A pinned read of the destroyed version fails closed with a nil payload.
	blob, err := a.Get(ctx, secret.Ref{Adaptor: a.Name(), Key: ref.Key, Version: "1"})
	if err == nil {
		t.Fatal("Get of a destroyed version must fail")
	}
	if blob != nil {
		t.Fatal("Get of a destroyed version must not return a payload")
	}
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get of a destroyed version err = %v, want ErrNotFound", err)
	}

	// Unknown versions and absent keys fail without side effects.
	if err := a.DeleteVersion(ctx, ref, "99"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteVersion(99) err = %v, want ErrNotFound", err)
	}
	if err := a.DeleteVersion(ctx, ref, "no/such"); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("DeleteVersion(no/such) err = %v, want ErrInvalidRef", err)
	}
	absent := secret.Ref{Adaptor: a.Name(), Key: "definitely-absent"}
	if got, err := a.ListVersions(ctx, absent); err == nil {
		t.Fatal("ListVersions on an absent key must fail")
	} else if got != nil {
		t.Fatal("ListVersions on an absent key must return a nil slice")
	} else if !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListVersions absent err = %v, want ErrNotFound", err)
	}

	// Numeric ordering survives double-digit versions: 1..13 ascending.
	for i := 4; i <= 13; i++ {
		put(t, a, ref, []byte(strconv.Itoa(i)))
	}
	ordered, err := a.ListVersions(ctx, ref)
	if err != nil {
		t.Fatalf("ListVersions 13: %v", err)
	}
	for i, info := range ordered {
		if info.ID != strconv.Itoa(i+2) { // v1 destroyed, so ids start at 2
			t.Fatalf("ListVersions[%d].ID = %q, want %q", i, info.ID, strconv.Itoa(i+2))
		}
		if info.CreatedAt.IsZero() {
			t.Fatalf("ListVersions[%d] has no creation time", i)
		}
	}
}

func TestRetentionPolicyConfig(t *testing.T) {
	a, err := New(context.Background(), Config{
		ProjectID:       "test-project",
		Client:          newFakeClient("test-project"),
		RetentionPolicy: secret.RetentionPolicy{KeepVersions: 2, MaxAge: time.Hour},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got := a.RetentionPolicy()
	if got.KeepVersions != 2 || got.MaxAge != time.Hour {
		t.Fatalf("RetentionPolicy = %+v, want keep=2 maxAge=1h", got)
	}
}

func TestName(t *testing.T) {
	a, _ := newTestAdaptor(t)
	if got := a.Name(); got != "gsm" {
		t.Fatalf("Name = %q, want gsm", got)
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(context.Background(), Config{}); err == nil {
		t.Fatal("New without ProjectID must fail")
	}
	if _, err := New(context.Background(), Config{ProjectID: "bad/project", Client: newFakeClient("bad/project")}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("New invalid project error = %v, want ErrInvalidRef", err)
	}
}

func TestSecretIDMapping(t *testing.T) {
	cases := []struct {
		key  string
		want string
	}{
		{"my-secret", "my-secret"},
		{"svc_jwt_1", "svc_jwt_1"},
		{"adaptortest/conformance-writer", "spa-YWRhcHRvcnRlc3QvY29uZm9ybWFuY2Utd3JpdGVy"},
		{"has space", "spa-aGFzIHNwYWNl"},
		{"spa-abc", "spa-c3BhLWFiYw"},
	}
	for _, tc := range cases {
		got, err := SecretID(tc.key)
		if err != nil {
			t.Fatalf("SecretID(%q): %v", tc.key, err)
		}
		if got != tc.want {
			t.Fatalf("SecretID(%q) = %q, want %q", tc.key, got, tc.want)
		}
	}
	if _, err := SecretID(""); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("SecretID(empty) error = %v, want ErrInvalidRef", err)
	}
	long := strings.Repeat("a", 256)
	if _, err := SecretID(long); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("SecretID(long) error = %v, want ErrInvalidRef", err)
	}
}

func TestGetMissingKey(t *testing.T) {
	a, _ := newTestAdaptor(t)
	blob, err := a.Get(context.Background(), secret.Ref{Adaptor: "gsm", Key: "absent"})
	if err == nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get absent error = %v, want ErrNotFound", err)
	}
	if blob != nil {
		t.Fatalf("Get absent payload = %v, want nil", blob)
	}
}

func TestGetUsesVersionAndMapping(t *testing.T) {
	a, fc := newTestAdaptor(t)
	ref := secret.Ref{Adaptor: "gsm", Key: "svc/key"}
	put(t, a, ref, []byte("version-one"))
	put(t, a, ref, []byte("version-two"))

	got, err := a.Get(context.Background(), ref)
	if err != nil || string(got) != "version-two" {
		t.Fatalf("Get latest = (%q, %v), want version-two", got, err)
	}
	got, err = a.Get(context.Background(), secret.Ref{Adaptor: "gsm", Key: "svc/key", Version: "1"})
	if err != nil || string(got) != "version-one" {
		t.Fatalf("Get v1 = (%q, %v), want version-one", got, err)
	}
	id, err := SecretID("svc/key")
	if err != nil {
		t.Fatal(err)
	}
	fc.mu.Lock()
	calls := append([]string(nil), fc.accessCalls...)
	fc.mu.Unlock()
	wantLatest := "projects/test-project/secrets/" + id + "/versions/latest"
	wantV1 := "projects/test-project/secrets/" + id + "/versions/1"
	if len(calls) != 2 || calls[0] != wantLatest || calls[1] != wantV1 {
		t.Fatalf("AccessSecretVersion calls = %v, want [%s %s]", calls, wantLatest, wantV1)
	}
}

func TestPutRoundTripAndNoDestroy(t *testing.T) {
	a, fc := newTestAdaptor(t)
	ref := secret.Ref{Adaptor: "gsm", Key: "plain-name"}
	old := []byte("spa1|v1|ciphertext-old")
	put(t, a, ref, old)
	put(t, a, ref, []byte("spa1|v2|ciphertext-new"))

	stored := fc.stored("plain-name")
	if len(stored) != 2 {
		t.Fatalf("stored versions = %d, want 2 (Put must not remove old versions)", len(stored))
	}
	if !bytes.Equal(stored[0], old) {
		t.Fatalf("stored version 1 = %q, want %q", stored[0], old)
	}
	latest, err := a.Get(context.Background(), ref)
	if err != nil || !bytes.Equal(latest, []byte("spa1|v2|ciphertext-new")) {
		t.Fatalf("Get latest = (%q, %v)", latest, err)
	}
	if fc.createCalls != 1 {
		t.Fatalf("CreateSecret calls = %d, want 1", fc.createCalls)
	}
}

func TestPutDestroyedBuffer(t *testing.T) {
	a, _ := newTestAdaptor(t)
	ref := secret.Ref{Adaptor: "gsm", Key: "k"}
	if err := a.Put(context.Background(), ref, nil); !errors.Is(err, secret.ErrBufferDestroyed) {
		t.Fatalf("Put(nil) error = %v, want ErrBufferDestroyed", err)
	}
	buf, err := secret.NewBuffer([]byte("opaque"))
	if err != nil {
		t.Skipf("locked memory unavailable: %v", err)
	}
	_ = buf.Destroy()
	if err := a.Put(context.Background(), ref, buf); !errors.Is(err, secret.ErrBufferDestroyed) {
		t.Fatalf("Put(destroyed) error = %v, want ErrBufferDestroyed", err)
	}
}

func TestVersionTracksRotation(t *testing.T) {
	a, _ := newTestAdaptor(t)
	ref := secret.Ref{Adaptor: "gsm", Key: "rotating-key"}
	put(t, a, ref, []byte("v1"))
	v1, err := a.Version(context.Background(), ref)
	if err != nil || v1 == "" {
		t.Fatalf("Version v1 = (%q, %v)", v1, err)
	}
	put(t, a, ref, []byte("v2"))
	v2, err := a.Version(context.Background(), ref)
	if err != nil || v2 == "" || v2 == v1 {
		t.Fatalf("Version v2 = (%q, %v), want change from %q", v2, err, v1)
	}
	old, err := a.Version(context.Background(), secret.Ref{Adaptor: "gsm", Key: "rotating-key", Version: "1"})
	if err != nil || old != v1 {
		t.Fatalf("Version explicit v1 = (%q, %v), want %q", old, err, v1)
	}
	if _, err := a.Version(context.Background(), secret.Ref{Adaptor: "gsm", Key: "absent"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Version absent error = %v, want ErrNotFound", err)
	}
}

func TestGracePeriodAndDestroyedVersion(t *testing.T) {
	a, fc := newTestAdaptor(t)
	ref := secret.Ref{Adaptor: "gsm", Key: "grace-key"}
	oldPayload := []byte("spa1|old-envelope")
	newPayload := []byte("spa1|new-envelope")
	put(t, a, ref, oldPayload)
	put(t, a, ref, newPayload)

	// The old version stays readable during the grace window; explicit
	// version pinning must not fall back to latest.
	got, err := a.Get(context.Background(), secret.Ref{Adaptor: "gsm", Key: "grace-key", Version: "1"})
	if err != nil || !bytes.Equal(got, oldPayload) {
		t.Fatalf("Get old version = (%q, %v), want %q", got, err, oldPayload)
	}

	// Once the backend destroys the old version, reads fail closed with a nil
	// payload instead of silently serving latest.
	fc.destroy("grace-key", "1")
	got, err = a.Get(context.Background(), secret.Ref{Adaptor: "gsm", Key: "grace-key", Version: "1"})
	if !errors.Is(err, ErrNotFound) || got != nil {
		t.Fatalf("Get destroyed version = (%q, %v), want nil + ErrNotFound", got, err)
	}
	got, err = a.Get(context.Background(), ref)
	if err != nil || !bytes.Equal(got, newPayload) {
		t.Fatalf("Get latest after old destroyed = (%q, %v), want %q", got, err, newPayload)
	}
	if _, err := a.Version(context.Background(), secret.Ref{Adaptor: "gsm", Key: "grace-key", Version: "1"}); !errors.Is(err, ErrVersionDestroyed) {
		t.Fatalf("Version destroyed = %v, want ErrVersionDestroyed", err)
	}
}

func TestVersionRejectsDisabledVersion(t *testing.T) {
	a, fc := newTestAdaptor(t)
	ref := secret.Ref{Adaptor: "gsm", Key: "disabled-key"}
	put(t, a, ref, []byte("v1"))
	fc.disable("disabled-key", "1")
	if _, err := a.Version(context.Background(), secret.Ref{Adaptor: "gsm", Key: "disabled-key", Version: "1"}); !errors.Is(err, ErrVersionDisabled) {
		t.Fatalf("Version disabled = %v, want ErrVersionDisabled", err)
	}
	if _, err := a.Get(context.Background(), secret.Ref{Adaptor: "gsm", Key: "disabled-key", Version: "1"}); err == nil {
		t.Fatal("Get disabled version succeeded, want backend error")
	}
}

func TestPutUsesConfiguredReplication(t *testing.T) {
	fc := newFakeClient("test-project")
	a, err := New(context.Background(), Config{ProjectID: "test-project", Client: fc})
	if err != nil {
		t.Fatalf("New default: %v", err)
	}
	put(t, a, secret.Ref{Adaptor: "gsm", Key: "auto-repl"}, []byte("v1"))
	fc.mu.Lock()
	got := fc.replication
	fc.mu.Unlock()
	if got.GetAutomatic() == nil {
		t.Fatalf("default replication = %v, want automatic", got)
	}

	custom := &secretmanagerpb.Replication{
		Replication: &secretmanagerpb.Replication_UserManaged_{
			UserManaged: &secretmanagerpb.Replication_UserManaged{
				Replicas: []*secretmanagerpb.Replication_UserManaged_Replica{{
					Location: "asia-southeast1",
					CustomerManagedEncryption: &secretmanagerpb.CustomerManagedEncryption{
						KmsKeyName: "projects/p/locations/asia-southeast1/keyRings/r/cryptoKeys/k",
					},
				}},
			},
		},
	}
	fc2 := newFakeClient("test-project")
	a2, err := New(context.Background(), Config{
		ProjectID:   "test-project",
		Client:      fc2,
		Replication: custom,
	})
	if err != nil {
		t.Fatalf("New custom: %v", err)
	}
	put(t, a2, secret.Ref{Adaptor: "gsm", Key: "cmek-repl"}, []byte("v1"))
	fc2.mu.Lock()
	gotCustom := fc2.replication
	fc2.mu.Unlock()
	if gotCustom.GetUserManaged().GetReplicas()[0].GetLocation() != "asia-southeast1" {
		t.Fatalf("custom replication = %v", gotCustom)
	}
	if gotCustom.GetUserManaged().GetReplicas()[0].GetCustomerManagedEncryption().GetKmsKeyName() == "" {
		t.Fatal("custom replication did not keep CMEK config")
	}
}

func TestContextCanceled(t *testing.T) {
	a, fc := newTestAdaptor(t)
	put(t, a, secret.Ref{Adaptor: "gsm", Key: "ctx-key"}, []byte("payload"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.Get(ctx, secret.Ref{Adaptor: "gsm", Key: "ctx-key"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Get canceled error = %v, want context.Canceled", err)
	}
	if _, err := a.Version(ctx, secret.Ref{Adaptor: "gsm", Key: "ctx-key"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Version canceled error = %v, want context.Canceled", err)
	}
	buf, err := secret.NewBuffer([]byte("payload"))
	if err != nil {
		t.Skipf("locked memory unavailable: %v", err)
	}
	defer func() { _ = buf.Destroy() }()
	if err := a.Put(ctx, secret.Ref{Adaptor: "gsm", Key: "ctx-key"}, buf); !errors.Is(err, context.Canceled) {
		t.Fatalf("Put canceled error = %v, want context.Canceled", err)
	}
	_ = fc
}

func TestInvalidRef(t *testing.T) {
	a, _ := newTestAdaptor(t)
	if _, err := a.Get(context.Background(), secret.Ref{Key: ""}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("Get empty key error = %v, want ErrInvalidRef", err)
	}
	if _, err := a.Get(context.Background(), secret.Ref{Key: "k", Version: "../1"}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("Get bad version error = %v, want ErrInvalidRef", err)
	}
}

func TestConcurrentReadsAndWrites(t *testing.T) {
	a, _ := newTestAdaptor(t)
	ref := secret.Ref{Adaptor: "gsm", Key: "concurrent-key"}
	put(t, a, ref, []byte("seed"))

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				payload := []byte(fmt.Sprintf("value-%d-%d", i, j))
				buf, err := secret.NewBuffer(append([]byte(nil), payload...))
				if err != nil {
					return
				}
				_ = a.Put(context.Background(), ref, buf)
				_ = buf.Destroy()
				if _, err := a.Get(context.Background(), ref); err != nil {
					t.Errorf("Get: %v", err)
				}
				if _, err := a.Version(context.Background(), ref); err != nil {
					t.Errorf("Version: %v", err)
				}
			}
		}(i)
	}
	wg.Wait()
}

// Keep the SDK import referenced so the compile-time assertion below proves
// *secretmanager.Client satisfies Client.
var _ Client = (*secretmanager.Client)(nil)

// fakeReceiver is a NotificationReceiver driven directly by tests.
type fakeReceiver struct {
	mu       sync.Mutex
	sub      string
	handle   func(context.Context, map[string]string, []byte)
	calls    int
	gen      int
	failures int
	started  chan struct{}
}

func newFakeReceiver() *fakeReceiver {
	return &fakeReceiver{started: make(chan struct{}, 8)}
}

func (f *fakeReceiver) Receive(ctx context.Context, subscription string, handle func(context.Context, map[string]string, []byte)) error {
	f.mu.Lock()
	f.sub = subscription
	f.handle = handle
	f.calls++
	f.gen++
	gen := f.gen
	fail := f.failures > 0
	if fail {
		f.failures--
	}
	f.mu.Unlock()

	select {
	case f.started <- struct{}{}:
	default:
	}
	if fail {
		f.mu.Lock()
		if f.gen == gen {
			f.handle = nil
		}
		f.mu.Unlock()
		return errors.New("simulated receive failure")
	}
	<-ctx.Done()

	f.mu.Lock()
	if f.gen == gen {
		f.handle = nil
	}
	f.mu.Unlock()
	return nil
}

func (f *fakeReceiver) failNext(n int) {
	f.mu.Lock()
	f.failures = n
	f.mu.Unlock()
}

func (f *fakeReceiver) waitStarted(t *testing.T) {
	t.Helper()
	select {
	case <-f.started:
	case <-time.After(2 * time.Second):
		t.Fatal("notification receiver did not start")
	}
}

func (f *fakeReceiver) subscription() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sub
}

func (f *fakeReceiver) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeReceiver) emit(attrs map[string]string, data []byte) {
	f.mu.Lock()
	handle := f.handle
	f.mu.Unlock()
	if handle != nil {
		handle(context.Background(), attrs, data)
	}
}

func newWatcherAdaptor(t *testing.T, subscription string) (*Adaptor, *fakeClient, *fakeReceiver) {
	t.Helper()
	fc := newFakeClient("test-project")
	fr := newFakeReceiver()
	a, err := New(context.Background(), Config{
		ProjectID:    "test-project",
		Client:       fc,
		Subscription: subscription,
		Receiver:     fr,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a, fc, fr
}

func versionAddedAttrs(secretResource, version string, extra map[string]string) map[string]string {
	attrs := map[string]string{
		"eventType":  "SECRET_VERSION_ADD",
		"dataFormat": "JSON_API_V1",
		"secretId":   secretResource,
		"versionId":  secretResource + "/versions/" + version,
		"timestamp":  "2026-12-17T00:00:00Z",
	}
	for k, v := range extra {
		attrs[k] = v
	}
	return attrs
}

func waitEvent(t *testing.T, events <-chan secret.Event) secret.Event {
	t.Helper()
	select {
	case ev := <-events:
		return ev
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for watcher event")
		return secret.Event{}
	}
}

func expectNoEvent(t *testing.T, events <-chan secret.Event) {
	t.Helper()
	select {
	case ev := <-events:
		t.Fatalf("unexpected event: %+v", ev)
	case <-time.After(50 * time.Millisecond):
	}
}

func waitClosed(t *testing.T, events <-chan secret.Event) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-events:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("watcher events channel was not closed")
		}
	}
}

func TestParseSubscription(t *testing.T) {
	project, id, err := parseSubscription("projects/other-project/subscriptions/my-sub", "default")
	if err != nil || project != "other-project" || id != "my-sub" {
		t.Fatalf("parse full = (%q, %q, %v)", project, id, err)
	}
	project, id, err = parseSubscription("short-sub", "default")
	if err != nil || project != "default" || id != "short-sub" {
		t.Fatalf("parse short = (%q, %q, %v)", project, id, err)
	}
	for _, bad := range []string{"", "projects/p/topics/t", "projects//subscriptions/s", "projects/p/subscriptions/", "a/b"} {
		if _, _, err := parseSubscription(bad, "default"); !errors.Is(err, ErrInvalidSubscription) {
			t.Fatalf("parseSubscription(%q) error = %v, want ErrInvalidSubscription", bad, err)
		}
	}
}

func TestNewInvalidSubscription(t *testing.T) {
	fc := newFakeClient("test-project")
	_, err := New(context.Background(), Config{
		ProjectID:    "test-project",
		Client:       fc,
		Subscription: "projects/test-project/topics/not-a-sub",
		Receiver:     newFakeReceiver(),
	})
	if !errors.Is(err, ErrInvalidSubscription) {
		t.Fatalf("New invalid subscription error = %v, want ErrInvalidSubscription", err)
	}
}

func TestWatcherDisabledIsIdle(t *testing.T) {
	a, _ := newTestAdaptor(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, stop, err := a.Watch(ctx, secret.Ref{Adaptor: "gsm", Key: "idle-key"})
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	if events == nil || stop == nil {
		t.Fatal("Watch must return a channel and stop function")
	}
	expectNoEvent(t, events)
	if err := stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := stop(); err != nil {
		t.Fatalf("second stop: %v", err)
	}
	waitClosed(t, events)
}

func TestWatcherMetadataEvents(t *testing.T) {
	a, _, fr := newWatcherAdaptor(t, "projects/test-project/subscriptions/notif-sub")
	ref := secret.Ref{Adaptor: "gsm", Key: "watcher/key"}
	put(t, a, ref, []byte("spa1|v1"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, stop, err := a.Watch(ctx, ref)
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	fr.waitStarted(t)
	if got := fr.subscription(); got != "notif-sub" {
		t.Fatalf("subscription = %q, want notif-sub", got)
	}

	sid, err := SecretID(ref.Key)
	if err != nil {
		t.Fatal(err)
	}
	secretRes := "projects/test-project/secrets/" + sid

	// Unrelated secret and other event types must be ignored.
	fr.emit(versionAddedAttrs("projects/test-project/secrets/other", "9", nil), nil)
	fr.emit(versionAddedAttrs(secretRes, "2", map[string]string{"eventType": "SECRET_VERSION_DESTROY"}), nil)
	fr.emit(versionAddedAttrs(secretRes, "2", map[string]string{"eventType": "SECRET_ROTATE"}), nil)
	fr.emit(map[string]string{"eventType": "SECRET_VERSION_ADD", "secretId": "projects/wrong/secrets/" + sid, "versionId": "projects/wrong/secrets/" + sid + "/versions/2"}, nil)
	fr.emit(map[string]string{"eventType": "SECRET_VERSION_ADD", "secretId": secretRes, "versionId": secretRes + "/versions/"}, nil)
	expectNoEvent(t, events)

	fr.emit(versionAddedAttrs(secretRes, "2", nil), []byte(`{"name":"metadata-only"}`))
	ev := waitEvent(t, events)
	if ev.Ref != ref {
		t.Fatalf("event ref = %+v, want %+v", ev.Ref, ref)
	}
	if ev.OldVersion != "1" || ev.NewVersion != "2" || ev.Reason != secret.EventNotify {
		t.Fatalf("event = %+v, want old=1 new=2 notify", ev)
	}

	fr.emit(versionAddedAttrs(secretRes, "3", nil), nil)
	ev = waitEvent(t, events)
	if ev.OldVersion != "2" || ev.NewVersion != "3" || ev.Reason != secret.EventNotify {
		t.Fatalf("second event = %+v, want old=2 new=3 notify", ev)
	}

	if err := stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := stop(); err != nil {
		t.Fatalf("second stop: %v", err)
	}
	waitClosed(t, events)
	fr.emit(versionAddedAttrs(secretRes, "4", nil), nil) // must not panic or deliver
}

func TestWatcherSharedReceiveAndFanout(t *testing.T) {
	a, _, fr := newWatcherAdaptor(t, "shared-sub")
	refA := secret.Ref{Adaptor: "gsm", Key: "key-a"}
	refB := secret.Ref{Adaptor: "gsm", Key: "key-b"}
	put(t, a, refA, []byte("a1"))
	put(t, a, refB, []byte("b1"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eventsA, stopA, err := a.Watch(ctx, refA)
	if err != nil {
		t.Fatalf("Watch A: %v", err)
	}
	fr.waitStarted(t)
	eventsB, stopB, err := a.Watch(ctx, refB)
	if err != nil {
		t.Fatalf("Watch B: %v", err)
	}
	if got := fr.callCount(); got != 1 {
		t.Fatalf("Receive calls = %d, want 1 shared loop", got)
	}

	sidA, _ := SecretID(refA.Key)
	sidB, _ := SecretID(refB.Key)
	fr.emit(versionAddedAttrs("projects/test-project/secrets/"+sidB, "2", nil), nil)
	evB := waitEvent(t, eventsB)
	if evB.Ref.Key != refB.Key || evB.OldVersion != "1" || evB.NewVersion != "2" {
		t.Fatalf("event B = %+v", evB)
	}
	expectNoEvent(t, eventsA)

	// Stopping one watcher must not disturb the shared receive loop.
	if err := stopA(); err != nil {
		t.Fatalf("stop A: %v", err)
	}
	waitClosed(t, eventsA)
	fr.emit(versionAddedAttrs("projects/test-project/secrets/"+sidA, "2", nil), nil)
	expectNoEvent(t, eventsB)
	fr.emit(versionAddedAttrs("projects/test-project/secrets/"+sidB, "3", nil), nil)
	evB = waitEvent(t, eventsB)
	if evB.OldVersion != "2" || evB.NewVersion != "3" {
		t.Fatalf("event B second = %+v", evB)
	}
	if err := stopB(); err != nil {
		t.Fatalf("stop B: %v", err)
	}
	waitClosed(t, eventsB)
}

func TestWatcherContextCancel(t *testing.T) {
	a, _, fr := newWatcherAdaptor(t, "ctx-sub")
	ref := secret.Ref{Adaptor: "gsm", Key: "ctx-watch"}
	put(t, a, ref, []byte("v1"))

	ctx, cancel := context.WithCancel(context.Background())
	events, stop, err := a.Watch(ctx, ref)
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	fr.waitStarted(t)
	cancel()
	waitClosed(t, events)
	if err := stop(); err != nil {
		t.Fatalf("stop after cancel: %v", err)
	}

	if _, _, err := a.Watch(context.Background(), secret.Ref{Adaptor: "gsm", Key: ""}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("Watch empty key error = %v, want ErrInvalidRef", err)
	}
}

func TestWatcherRetriesAfterReceiveError(t *testing.T) {
	fc := newFakeClient("test-project")
	fr := newFakeReceiver()
	fr.failNext(1)
	errCh := make(chan error, 4)
	a, err := New(context.Background(), Config{
		ProjectID:    "test-project",
		Client:       fc,
		Subscription: "retry-sub",
		Receiver:     fr,
		OnWatchError: func(err error) { errCh <- err },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ref := secret.Ref{Adaptor: "gsm", Key: "retry-key"}
	put(t, a, ref, []byte("spa1|v1"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, stop, err := a.Watch(ctx, ref)
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	defer func() { _ = stop() }()

	fr.waitStarted(t)
	select {
	case got := <-errCh:
		if got == nil {
			t.Fatal("OnWatchError got nil error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnWatchError was not called")
	}
	// The shared receive loop must restart after the transient failure.
	fr.waitStarted(t)
	if got := fr.callCount(); got < 2 {
		t.Fatalf("Receive calls = %d, want retry after failure", got)
	}

	sid, _ := SecretID(ref.Key)
	secretRes := "projects/test-project/secrets/" + sid
	fr.emit(versionAddedAttrs(secretRes, "2", nil), nil)
	ev := waitEvent(t, events)
	if ev.OldVersion != "1" || ev.NewVersion != "2" || ev.Reason != secret.EventNotify {
		t.Fatalf("event after retry = %+v", ev)
	}
}
