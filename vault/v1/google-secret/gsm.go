// Package gsm implements a secret.Adaptor for Google Secret Manager.
//
// Secrets are stored as opaque envelope ciphertext: Get returns the payload
// bytes verbatim and Put writes the bytes handed over by the Hub without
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

	pubsub "cloud.google.com/go/pubsub/v2"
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
	// (or has been destroyed/expired).
	ErrNotFound = errors.New("gsm: secret not found")
	// ErrInvalidRef is returned for a Ref with an empty or malformed key or
	// version.
	ErrInvalidRef = errors.New("gsm: invalid ref")
	// ErrVersionDestroyed is returned by Version when the reported version is
	// in the DESTROYED state.
	ErrVersionDestroyed = errors.New("gsm: secret version destroyed")
	// ErrVersionDisabled is returned by Version when the reported version is
	// in the DISABLED state (AccessSecretVersion would fail with
	// FAILED_PRECONDITION).
	ErrVersionDisabled = errors.New("gsm: secret version disabled")
	// ErrInvalidSubscription is returned when Config.Subscription is neither a
	// subscription ID nor a projects/<project>/subscriptions/<id> resource name.
	ErrInvalidSubscription = errors.New("gsm: invalid subscription")
)

// Client is the subset of *secretmanager.Client used by the adaptor. It is an
// interface so tests (and callers with an emulator) can inject a client.
type Client interface {
	AccessSecretVersion(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest, opts ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error)
	AddSecretVersion(ctx context.Context, req *secretmanagerpb.AddSecretVersionRequest, opts ...gax.CallOption) (*secretmanagerpb.SecretVersion, error)
	GetSecretVersion(ctx context.Context, req *secretmanagerpb.GetSecretVersionRequest, opts ...gax.CallOption) (*secretmanagerpb.SecretVersion, error)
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
	// Retention optionally overrides the Secret Manager subset used by the
	// Pruner capability (ListVersions/DeleteVersion). When nil, an injected
	// Client that also implements VersionRetention is used, and a client
	// created by New is wrapped with NewSDKRetention automatically.
	Retention VersionRetention
	// RetentionPolicy declares this module adaptor's Hub-enforced version
	// retention policy (KeepVersions count and/or MaxAge TTL). Zero disables
	// Hub pruning (fail-safe); the Hub evaluates and deletes through the
	// Pruner primitives, never via GSM lifecycle/date fields.
	RetentionPolicy secret.RetentionPolicy
	// Subscription enables the optional Pub/Sub Watcher capability. It may be
	// a short subscription ID (resolved in ProjectID) or a full resource name
	// "projects/<project>/subscriptions/<id>". When empty, Watch returns an
	// idle channel and emits no events (Hub falls back to Versioner polling).
	Subscription string
	// Receiver overrides the Pub/Sub notification source. It is intended for
	// tests; when nil and Subscription is set, New creates a Pub/Sub client
	// using Application Default Credentials.
	Receiver NotificationReceiver
	// Replication controls the replication policy used when Put auto-creates a
	// missing secret. Nil defaults to automatic replication. Set this to a
	// user-managed replication (for example with CMEK) when project policy
	// requires it; the adaptor does not mutate the value.
	Replication *secretmanagerpb.Replication
	// OnWatchError is an optional observability hook invoked whenever the
	// shared Pub/Sub receive loop returns an error and is about to retry. The
	// callback runs synchronously on the receive-loop goroutine, so it must
	// return quickly and must not block or call Watch/stop.
	OnWatchError func(error)
}

// VersionRetention is the Secret Manager subset used by the Pruner
// capability: listing version resources of a secret (pagination and
// DESTROYED-version filtering are owned by the implementation) and
// destroying one version resource.
type VersionRetention interface {
	ListVersions(ctx context.Context, parent string) ([]*secretmanagerpb.SecretVersion, error)
	DestroyVersion(ctx context.Context, name string) error
}

// Adaptor is a secret backend adaptor for Google Secret Manager.
// It implements secret.Adaptor, secret.Writer, secret.Versioner,
// secret.Watcher, and secret.Pruner.
type Adaptor struct {
	projectID       string
	client          Client
	retention       VersionRetention
	retentionPolicy secret.RetentionPolicy
	receiver        NotificationReceiver
	subscription    string
	replication     *secretmanagerpb.Replication
	onWatchError    func(error)
	watch           *watchState
	closers         []func() error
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
		projectID:       cfg.ProjectID,
		retentionPolicy: cfg.RetentionPolicy,
		replication:     replication,
		onWatchError:    cfg.OnWatchError,
		watch:           newWatchState(),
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
	if cfg.Subscription != "" {
		subProject, subID, err := parseSubscription(cfg.Subscription, cfg.ProjectID)
		if err != nil {
			_ = a.Close()
			return nil, err
		}
		a.subscription = subID
		if cfg.Receiver != nil {
			a.receiver = cfg.Receiver
		} else {
			pubsubClient, err := pubsub.NewClient(ctx, subProject)
			if err != nil {
				_ = a.Close()
				return nil, fmt.Errorf("gsm: create pubsub client: %w", err)
			}
			a.receiver = &pubsubReceiver{client: pubsubClient}
			a.closers = append(a.closers, pubsubClient.Close)
		}
	}
	return a, nil
}

// Name implements secret.Adaptor. It is the registry key used by Ref.Adaptor
// and Hub.SetDefault.
func (a *Adaptor) Name() string { return RegistryName }

// Close releases SDK clients created by New (Secret Manager and Pub/Sub). It
// is a no-op for injected clients.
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
// returns a nil payload and an error wrapping ErrNotFound.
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

// Version implements secret.Versioner. It reports the numeric version ID of
// ref (latest when ref.Version is empty). The identifier changes whenever a
// new secret version is added via Put.
func (a *Adaptor) Version(ctx context.Context, ref secret.Ref) (string, error) {
	if err := validateRef(ref); err != nil {
		return "", err
	}
	key, err := SecretID(ref.Key)
	if err != nil {
		return "", err
	}
	resp, err := a.client.GetSecretVersion(ctx, &secretmanagerpb.GetSecretVersionRequest{
		Name: a.versionName(key, ref.Version),
	})
	if err != nil {
		return "", a.wrapError("version", ref, err)
	}
	switch resp.GetState() {
	case secretmanagerpb.SecretVersion_DESTROYED:
		return "", fmt.Errorf("%w: gsm: version %q", ErrVersionDestroyed, ref.Key)
	case secretmanagerpb.SecretVersion_DISABLED:
		return "", fmt.Errorf("%w: gsm: version %q", ErrVersionDisabled, ref.Key)
	}
	id := versionID(resp.GetName())
	if id == "" {
		return "", fmt.Errorf("gsm: version %q: backend returned an empty version name", ref.Key)
	}
	return id, nil
}

// Put implements secret.Writer. It stores the opaque ciphertext as a new
// secret version without destroying or modifying any previous version.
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
	if value == nil || value.IsDestroyed() {
		return secret.ErrBufferDestroyed
	}
	var payload []byte
	if err := value.Reveal(func(raw []byte) error {
		// Copy out of the reveal scope before the network call; never retain
		// raw after the callback returns.
		payload = append([]byte(nil), raw...)
		return nil
	}); err != nil {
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

// RetentionPolicy implements secret.Pruner, returning the policy this module
// adaptor declares for Hub-enforced version retention.
func (a *Adaptor) RetentionPolicy() secret.RetentionPolicy {
	return a.retentionPolicy
}

// ListVersions implements secret.Pruner. It reports the numeric version IDs
// of ref with their backend creation times, oldest first and newest last,
// omitting DESTROYED versions. A missing secret returns a nil slice and an
// error wrapping ErrNotFound.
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

// DeleteVersion implements secret.Pruner. It destroys one version of ref
// (irreversible, matching Secret Manager semantics); destroyed versions are
// omitted by ListVersions and pinned reads fail closed. A missing secret or
// version fails without side effects.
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
