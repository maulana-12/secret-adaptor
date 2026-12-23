// Package gsm implements a secret.Adaptor for Google Secret Manager.
//
// Secrets are stored as opaque envelope ciphertext: Get returns the payload
// bytes verbatim and Put/Rotate write the bytes handed over by the Hub without
// interpreting them. The adaptor never sees plaintext and never holds an
// envelope key.
package gsm

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/googleapis/gax-go/v2"
	"github.com/maulana-12/secret-plugable-adaptor/secret"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// RegistryName is the adaptor name registered with the Hub.
const RegistryName = "gsm"

// Sentinel errors returned by the adaptor.
var (
	// ErrNotFound is wrapped when a secret or secret version does not exist
	// (or has been destroyed/expired). It also wraps secret.ErrSecretNotFound
	// so the Hub can distinguish an absent key from an operational failure.
	ErrNotFound = fmt.Errorf("gsm: secret not found: %w", secret.ErrSecretNotFound)
	// ErrInvalidRef is returned for a Ref with an empty or malformed key or
	// version.
	ErrInvalidRef = errors.New("gsm: invalid ref")
)

// Client is the subset of *secretmanager.Client used by the adaptor. It is an
// interface so tests (and callers with an emulator) can inject a client.
type Client interface {
	AccessSecretVersion(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest, opts ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error)
	AddSecretVersion(ctx context.Context, req *secretmanagerpb.AddSecretVersionRequest, opts ...gax.CallOption) (*secretmanagerpb.SecretVersion, error)
	CreateSecret(ctx context.Context, req *secretmanagerpb.CreateSecretRequest, opts ...gax.CallOption) (*secretmanagerpb.Secret, error)
}

// Config configures the GSM adaptor.
type Config struct {
	// ProjectID is the Google Cloud project that owns the secrets.
	ProjectID string
	// Client is an optional Secret Manager client. When nil, New creates one
	// using Application Default Credentials. The adaptor closes a client it
	// created itself.
	Client Client
	// Retention optionally overrides the Secret Manager subset used by
	// VersionStore (ListVersions/DestroyVersion). When nil, an injected
	// Client that also implements VersionRetention is used, and a client
	// created by New is wrapped with NewSDKRetention automatically.
	Retention VersionRetention
	// Replication controls the replication policy used when Put auto-creates a
	// missing secret. Nil defaults to automatic replication. Set this to a
	// user-managed replication (for example with CMEK) when project policy
	// requires it; the adaptor does not mutate the value.
	Replication *secretmanagerpb.Replication
}

// VersionRetention is the Secret Manager subset used by the VersionStore
// capability: listing version resources of a secret (pagination and
// DESTROYED-version filtering are owned by the implementation) and destroying
// one version resource.
type VersionRetention interface {
	ListVersions(ctx context.Context, parent string) ([]*secretmanagerpb.SecretVersion, error)
	DestroyVersion(ctx context.Context, name string) error
}

// Adaptor is a secret backend adaptor for Google Secret Manager.
// It implements secret.Adaptor and secret.VersionStore.
type Adaptor struct {
	projectID   string
	client      Client
	retention   VersionRetention
	replication *secretmanagerpb.Replication
	closers     []func() error
}

// New constructs a GSM adaptor. If cfg.Client is nil it creates a client with
// Application Default Credentials; the adaptor then owns the client and Close
// should be called on shutdown.
func New(ctx context.Context, cfg Config) (*Adaptor, error) {
	if strings.TrimSpace(cfg.ProjectID) == "" {
		return nil, errors.New("gsm: ProjectID is required")
	}
	if strings.ContainsAny(cfg.ProjectID, "/\x00\r\n") {
		return nil, fmt.Errorf("%w: invalid project id %q", ErrInvalidRef, cfg.ProjectID)
	}
	replication := cfg.Replication
	if replication == nil {
		replication = &secretmanagerpb.Replication{
			Replication: &secretmanagerpb.Replication_Automatic_{
				Automatic: &secretmanagerpb.Replication_Automatic{},
			},
		}
	}
	a := &Adaptor{
		projectID:   cfg.ProjectID,
		replication: replication,
	}
	if cfg.Client != nil {
		a.client = cfg.Client
		if rc, ok := cfg.Client.(VersionRetention); ok {
			a.retention = rc
		}
	} else {
		client, err := secretmanager.NewClient(ctx)
		if err != nil {
			return nil, fmt.Errorf("gsm: create client: %w", err)
		}
		a.client = client
		a.retention = NewSDKRetention(client)
		a.closers = append(a.closers, client.Close)
	}
	if cfg.Retention != nil {
		a.retention = cfg.Retention
	}
	return a, nil
}

// Name implements secret.Adaptor. It is the registry key used by Ref.Adaptor
// and Hub.SetDefault.
func (a *Adaptor) Name() string { return RegistryName }

// Close releases SDK clients created by New. It is a no-op for injected
// clients.
func (a *Adaptor) Close() error {
	if a == nil {
		return nil
	}
	closers := a.closers
	a.closers = nil
	var first error
	for _, closer := range closers {
		if closer == nil {
			continue
		}
		if err := closer(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Get implements secret.Adaptor. It reads the opaque envelope ciphertext for
// ref and returns the payload bytes verbatim. A missing secret or version
// returns a nil payload and an error wrapping ErrNotFound (and
// secret.ErrSecretNotFound).
func (a *Adaptor) Get(ctx context.Context, ref secret.Ref) ([]byte, error) {
	if err := validateRef(ref); err != nil {
		return nil, err
	}
	key, err := SecretID(ref.Key)
	if err != nil {
		return nil, err
	}
	resp, err := a.client.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{
		Name: a.versionName(key, ref.Version),
	})
	if err != nil {
		return nil, a.wrapError("get", ref, err)
	}
	data := resp.GetPayload().GetData()
	if len(data) == 0 {
		return []byte{}, nil
	}
	return append([]byte(nil), data...), nil
}

// Put implements secret.Adaptor for initial creation of ref. It stores the
// opaque ciphertext as a new secret version without destroying or modifying
// any previous version.
//
// The secret is created automatically when it does not exist yet (matching
// the conformance contract for a fresh key). The payload is sent to the
// backend byte-identical; the SDK takes care of the API's base64 JSON
// encoding.
func (a *Adaptor) Put(ctx context.Context, ref secret.Ref, value *secret.Buffer) error {
	if err := validateRef(ref); err != nil {
		return err
	}
	key, err := SecretID(ref.Key)
	if err != nil {
		return err
	}
	payload, err := revealPayload(value)
	if err != nil {
		return err
	}
	defer clear(payload)

	req := &secretmanagerpb.AddSecretVersionRequest{
		Parent:  a.secretParent(key),
		Payload: &secretmanagerpb.SecretPayload{Data: payload},
	}
	_, err = a.client.AddSecretVersion(ctx, req)
	if err == nil {
		return nil
	}
	if status.Code(err) != codes.NotFound {
		return a.wrapError("put", ref, err)
	}

	// The secret itself does not exist yet: create it, then retry adding the
	// version. AlreadyExists is tolerated for races with another writer.
	_, cerr := a.client.CreateSecret(ctx, &secretmanagerpb.CreateSecretRequest{
		Parent:   a.projectName(),
		SecretId: key,
		Secret: &secretmanagerpb.Secret{
			Replication: a.replication,
		},
	})
	if cerr != nil && status.Code(cerr) != codes.AlreadyExists {
		return a.wrapError("create", ref, cerr)
	}
	if _, err = a.client.AddSecretVersion(ctx, req); err != nil {
		return a.wrapError("put", ref, err)
	}
	return nil
}

// Rotate implements secret.Adaptor. It stores the opaque ciphertext as a new
// secret version and returns the numeric version ID it created. Previous
// versions are never destroyed or modified.
func (a *Adaptor) Rotate(ctx context.Context, ref secret.Ref, value *secret.Buffer) (string, error) {
	if err := validateRef(ref); err != nil {
		return "", err
	}
	key, err := SecretID(ref.Key)
	if err != nil {
		return "", err
	}
	payload, err := revealPayload(value)
	if err != nil {
		return "", err
	}
	defer clear(payload)

	resp, err := a.client.AddSecretVersion(ctx, &secretmanagerpb.AddSecretVersionRequest{
		Parent:  a.secretParent(key),
		Payload: &secretmanagerpb.SecretPayload{Data: payload},
	})
	if err != nil {
		return "", a.wrapError("rotate", ref, err)
	}
	id := versionID(resp.GetName())
	if id == "" {
		return "", fmt.Errorf("gsm: rotate %q: backend returned an empty version name", ref.Key)
	}
	return id, nil
}

// revealPayload copies the opaque buffer out of the Reveal scope so the raw
// slice is never retained after the closure returns.
func revealPayload(value *secret.Buffer) ([]byte, error) {
	if value == nil || value.IsDestroyed() {
		return nil, secret.ErrBufferDestroyed
	}
	var payload []byte
	if err := value.Reveal(func(raw []byte) error {
		payload = append([]byte(nil), raw...)
		return nil
	}); err != nil {
		return nil, err
	}
	return payload, nil
}

// ListVersions implements secret.VersionStore. It reports the numeric version
// IDs of ref with their backend creation times, oldest first and newest last,
// omitting DESTROYED versions. A missing secret returns a nil slice and an
// error wrapping ErrNotFound (and secret.ErrSecretNotFound).
func (a *Adaptor) ListVersions(ctx context.Context, ref secret.Ref) ([]secret.VersionInfo, error) {
	if err := validateRef(ref); err != nil {
		return nil, err
	}
	key, err := SecretID(ref.Key)
	if err != nil {
		return nil, err
	}
	if a.retention == nil {
		return nil, fmt.Errorf("gsm: list-versions %q: no retention client configured", ref.Key)
	}
	versions, err := a.retention.ListVersions(ctx, a.secretParent(key))
	if err != nil {
		return nil, a.wrapError("list-versions", ref, err)
	}
	type numbered struct {
		id   int
		info secret.VersionInfo
	}
	parsed := make([]numbered, 0, len(versions))
	for _, sv := range versions {
		id := versionID(sv.GetName())
		if id == "" {
			return nil, fmt.Errorf("gsm: list-versions %q: backend returned an unparsable version name %q", ref.Key, sv.GetName())
		}
		n, err := strconv.Atoi(id)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("gsm: list-versions %q: unparsable version id %q", ref.Key, id)
		}
		var createdAt time.Time
		if ts := sv.GetCreateTime(); ts != nil {
			createdAt = ts.AsTime().UTC()
		}
		parsed = append(parsed, numbered{id: n, info: secret.VersionInfo{ID: id, CreatedAt: createdAt}})
	}
	sort.Slice(parsed, func(i, j int) bool { return parsed[i].id < parsed[j].id })
	out := make([]secret.VersionInfo, len(parsed))
	for i, p := range parsed {
		out[i] = p.info
	}
	return out, nil
}

// DeleteVersion implements secret.VersionStore. It destroys one version of
// ref (irreversible, matching Secret Manager semantics); destroyed versions
// are omitted by ListVersions and pinned reads fail closed. A missing secret
// or version fails without side effects.
func (a *Adaptor) DeleteVersion(ctx context.Context, ref secret.Ref, version string) error {
	if err := validateRef(ref); err != nil {
		return err
	}
	if err := validateVersionToken(version); err != nil {
		return err
	}
	key, err := SecretID(ref.Key)
	if err != nil {
		return err
	}
	if a.retention == nil {
		return fmt.Errorf("gsm: delete %q: no retention client configured", ref.Key)
	}
	if err := a.retention.DestroyVersion(ctx, a.versionName(key, version)); err != nil {
		return a.wrapError("delete", ref, err)
	}
	return nil
}

// validateVersionToken applies the same format rules as ref.Version to an
// explicit version parameter.
func validateVersionToken(version string) error {
	if version == "" || version == "." || version == ".." || strings.ContainsAny(version, "/\x00\r\n") {
		return fmt.Errorf("%w: version %q", ErrInvalidRef, version)
	}
	return nil
}

func (a *Adaptor) projectName() string {
	return "projects/" + a.projectID
}

func (a *Adaptor) secretParent(key string) string {
	return a.projectName() + "/secrets/" + key
}

func (a *Adaptor) versionName(key, version string) string {
	if version == "" {
		version = "latest"
	}
	return a.secretParent(key) + "/versions/" + version
}

func (a *Adaptor) wrapError(op string, ref secret.Ref, err error) error {
	if status.Code(err) == codes.NotFound {
		return fmt.Errorf("%w: gsm: %s %q: %w", ErrNotFound, op, ref.Key, err)
	}
	return fmt.Errorf("gsm: %s %q: %w", op, ref.Key, err)
}

func validateRef(ref secret.Ref) error {
	if ref.Key == "" {
		return fmt.Errorf("%w: empty key", ErrInvalidRef)
	}
	if ref.Version != "" && (ref.Version == "." || ref.Version == ".." || strings.ContainsAny(ref.Version, "/\x00\r\n")) {
		return fmt.Errorf("%w: version %q", ErrInvalidRef, ref.Version)
	}
	return nil
}

// secretIDPrefix marks encoded secret IDs. Plain GSM secret IDs may only
// contain letters, digits, '-' and '_'; logical keys containing anything else
// (for example the slash in conformance keys), or starting with this reserved
// prefix, are stored as prefix + base64url(key) so the mapping is reversible
// and collision-free.
const secretIDPrefix = "spa-"

// SecretID maps a logical Ref.Key to the GSM secret ID used in resource names.
// Keys that are already valid GSM secret IDs (and do not start with "spa-")
// are used verbatim; all other keys are stored under "spa-" +
// base64url(no padding). Secret IDs are limited to 255 characters by GSM.
func SecretID(key string) (string, error) {
	if key == "" {
		return "", fmt.Errorf("%w: empty key", ErrInvalidRef)
	}
	if isValidSecretID(key) && !strings.HasPrefix(key, secretIDPrefix) {
		return key, nil
	}
	id := secretIDPrefix + base64.RawURLEncoding.EncodeToString([]byte(key))
	if len(id) > 255 {
		return "", fmt.Errorf("%w: key too long for a GSM secret id", ErrInvalidRef)
	}
	return id, nil
}

func isValidSecretID(s string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func versionID(name string) string {
	if i := strings.LastIndexByte(name, '/'); i >= 0 && i+1 < len(name) {
		return name[i+1:]
	}
	return ""
}
