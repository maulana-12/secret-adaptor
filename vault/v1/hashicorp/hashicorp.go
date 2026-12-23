// Package hashicorp implements a secret.Adaptor for HashiCorp Vault's KV v2
// secrets engine.
//
// Payloads are opaque envelope ciphertext: Get returns the stored bytes
// verbatim and Put/Rotate write the bytes handed over by the Hub without
// interpreting them. The base64 encoding in the Vault "value" field only
// preserves arbitrary binary payloads across Vault's JSON API.
package hashicorp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	vault "github.com/hashicorp/vault/api"
	"github.com/maulana-12/secret-plugable-adaptor/secret"
)

// RegistryName is the adaptor name registered with the Hub.
const RegistryName = "vault"

// DefaultMount is the KV v2 mount path used when Config.Mount is empty.
const DefaultMount = "secret"

// Sentinel errors returned by the adaptor.
var (
	// ErrNotFound is wrapped when a secret or pinned version does not exist
	// (or has been deleted, destroyed, or expired). It also wraps
	// secret.ErrSecretNotFound so the Hub can distinguish an absent key from
	// an operational failure.
	ErrNotFound = fmt.Errorf("vault: secret not found: %w", secret.ErrSecretNotFound)
	// ErrInvalidRef is returned for an invalid key, version, or mount path.
	ErrInvalidRef = errors.New("vault: invalid ref")
	// ErrInvalidPayload is returned when a stored KV v2 entry does not have
	// the expected base64 "value" field or metadata has no usable version.
	ErrInvalidPayload = errors.New("vault: invalid payload")
)

// Config configures the Vault adaptor. Credentials and namespace are taken
// only from Config, never implicitly from VAULT_TOKEN or VAULT_NAMESPACE.
type Config struct {
	// Address is the Vault server URL, e.g. "https://vault.example.com".
	Address string
	// Token is the Vault token used for requests. It may be empty only for
	// deployments that allow unauthenticated access. When TokenFunc is set,
	// TokenFunc is used instead (the static Token is ignored).
	Token string
	// TokenFunc optionally supplies a token for each request. Use it with
	// short-lived or renewable tokens: the adaptor calls it for every Get,
	// Put, Rotate, ListVersions, and DeleteVersion and applies the returned
	// token to a per-call client clone without mutating shared client state.
	// Returning an error or an empty/whitespace token fails the operation
	// before contacting Vault.
	TokenFunc func(ctx context.Context) (string, error)
	// Namespace is the optional Vault Enterprise namespace.
	Namespace string
	// Mount is the KV v2 mount path. Empty selects DefaultMount ("secret").
	Mount string
	// HTTPClient overrides the SDK HTTP client (for example for custom TLS,
	// proxies, or tests).
	HTTPClient *http.Client
}

// Adaptor is a secret backend adaptor for HashiCorp Vault KV v2.
// It implements secret.Adaptor and secret.VersionStore.
type Adaptor struct {
	client    *vault.Client
	mount     string
	tokenFunc func(ctx context.Context) (string, error)
}

// New constructs a Vault KV v2 adaptor.
func New(cfg Config) (*Adaptor, error) {
	if strings.TrimSpace(cfg.Address) == "" {
		return nil, errors.New("vault: Address is required")
	}
	mount, err := normalizeMount(cfg.Mount)
	if err != nil {
		return nil, err
	}
	client, err := vault.NewClient(&vault.Config{
		Address:    cfg.Address,
		HttpClient: cfg.HTTPClient,
	})
	if err != nil {
		return nil, fmt.Errorf("vault: create client: %w", err)
	}
	// Set these explicitly so an empty Config value still overrides any
	// process environment picked up while constructing the SDK client.
	client.SetToken(cfg.Token)
	if cfg.Namespace != "" {
		client.SetNamespace(cfg.Namespace)
	} else {
		client.ClearNamespace()
	}
	return &Adaptor{
		client:    client,
		mount:     mount,
		tokenFunc: cfg.TokenFunc,
	}, nil
}

// Name implements secret.Adaptor.
func (a *Adaptor) Name() string { return RegistryName }

// Get implements secret.Adaptor. It reads the latest version when
// ref.Version is empty, or the explicitly pinned KV v2 version otherwise.
// A missing/deleted/destroyed version returns a nil payload and an error
// wrapping ErrNotFound (and secret.ErrSecretNotFound); it never falls back
// to the latest version.
func (a *Adaptor) Get(ctx context.Context, ref secret.Ref) ([]byte, error) {
	if err := validateRef(ref); err != nil {
		return nil, err
	}
	client, err := a.clientFor(ctx)
	if err != nil {
		return nil, err
	}
	path := a.path("data", ref.Key)
	var resp *vault.Secret
	if ref.Version == "" {
		resp, err = client.Logical().ReadWithContext(ctx, path)
	} else {
		resp, err = client.Logical().ReadWithDataWithContext(ctx, path, map[string][]string{
			"version": {ref.Version},
		})
	}
	if err != nil {
		return nil, a.wrapError("get", ref, err)
	}
	if resp == nil || resp.Data == nil {
		return nil, fmt.Errorf("%w: vault: get %q", ErrNotFound, ref.Key)
	}

	rawData, ok := resp.Data["data"]
	if !ok || rawData == nil {
		return nil, fmt.Errorf("%w: vault: get %q", ErrNotFound, ref.Key)
	}
	data, ok := rawData.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("%w: vault: get %q: data is not an object", ErrInvalidPayload, ref.Key)
	}
	rawValue, ok := data["value"]
	if !ok {
		return nil, fmt.Errorf("%w: vault: get %q: missing value field", ErrInvalidPayload, ref.Key)
	}
	encoded, ok := rawValue.(string)
	if !ok {
		return nil, fmt.Errorf("%w: vault: get %q: value field is not a string", ErrInvalidPayload, ref.Key)
	}
	payload, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: vault: get %q: decode value: %w", ErrInvalidPayload, ref.Key, err)
	}
	if len(payload) == 0 {
		return []byte{}, nil
	}
	return payload, nil
}

// Put implements secret.Adaptor for initial creation of ref. It writes a new
// KV v2 version with the envelope ciphertext stored byte-identically as
// base64 in the "value" field. Previous versions are never deleted or
// modified.
func (a *Adaptor) Put(ctx context.Context, ref secret.Ref, value *secret.Buffer) error {
	_, err := a.writeSealed(ctx, ref, value, "put")
	return err
}

// Rotate implements secret.Adaptor. It writes the envelope ciphertext as a
// new KV v2 version and returns the version ID created by Vault. Previous
// versions are never deleted or modified.
func (a *Adaptor) Rotate(ctx context.Context, ref secret.Ref, value *secret.Buffer) (string, error) {
	version, err := a.writeSealed(ctx, ref, value, "rotate")
	if err != nil {
		return "", err
	}
	if version != "" {
		return version, nil
	}
	// Some Vault-compatible servers omit data.version on write responses;
	// fall back to reading current_version from metadata.
	client, err := a.clientFor(ctx)
	if err != nil {
		return "", err
	}
	resp, err := client.Logical().ReadWithContext(ctx, a.path("metadata", ref.Key))
	if err != nil {
		return "", a.wrapError("rotate", ref, err)
	}
	if resp == nil || resp.Data == nil {
		return "", fmt.Errorf("vault: rotate %q: backend returned no version metadata", ref.Key)
	}
	current, ok := positiveInt(resp.Data["current_version"])
	if !ok {
		return "", fmt.Errorf("%w: vault: rotate %q: invalid current_version %v", ErrInvalidPayload, ref.Key, resp.Data["current_version"])
	}
	return strconv.Itoa(current), nil
}

func (a *Adaptor) writeSealed(ctx context.Context, ref secret.Ref, value *secret.Buffer, op string) (string, error) {
	if err := validateRef(ref); err != nil {
		return "", err
	}
	if value == nil || value.IsDestroyed() {
		return "", secret.ErrBufferDestroyed
	}
	var payload []byte
	if err := value.Reveal(func(raw []byte) error {
		// Copy out of the reveal scope; never retain raw after the callback.
		payload = append([]byte(nil), raw...)
		return nil
	}); err != nil {
		return "", err
	}
	defer clear(payload)

	encoded := base64.StdEncoding.EncodeToString(payload)
	clear(payload)
	payload = nil

	client, err := a.clientFor(ctx)
	if err != nil {
		return "", err
	}
	resp, err := client.Logical().WriteWithContext(ctx, a.path("data", ref.Key), map[string]interface{}{
		"data": map[string]interface{}{
			"value": encoded,
		},
	})
	if err != nil {
		return "", a.wrapError(op, ref, err)
	}
	if resp == nil {
		return "", fmt.Errorf("vault: %s %q: backend returned an empty response", op, ref.Key)
	}
	if resp.Data != nil {
		if version, ok := positiveInt(resp.Data["version"]); ok {
			return strconv.Itoa(version), nil
		}
	}
	return "", nil
}

// clientFor returns the base client for static-token configurations, or a
// per-call clone with a freshly obtained token when Config.TokenFunc is set.
func (a *Adaptor) clientFor(ctx context.Context) (*vault.Client, error) {
	if a.tokenFunc == nil {
		return a.client, nil
	}
	token, err := a.tokenFunc(ctx)
	if err != nil {
		return nil, fmt.Errorf("vault: obtain token: %w", err)
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("vault: token func returned an empty token")
	}
	client, err := a.client.Clone()
	if err != nil {
		return nil, fmt.Errorf("vault: clone client: %w", err)
	}
	client.SetToken(token)
	return client, nil
}

// ListVersions implements secret.VersionStore. It reads KV v2 metadata and
// reports the versions of ref with their creation times, oldest first,
// omitting versions that are already deleted (deletion_time set) or destroyed.
// A missing secret returns a nil slice and an error wrapping ErrNotFound (and
// secret.ErrSecretNotFound).
// Versions without a parsable creation time are reported with a zero
// CreatedAt (the Hub treats unknown age as unexpired, fail-safe).
func (a *Adaptor) ListVersions(ctx context.Context, ref secret.Ref) ([]secret.VersionInfo, error) {
	if err := validateRef(ref); err != nil {
		return nil, err
	}
	client, err := a.clientFor(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := client.Logical().ReadWithContext(ctx, a.path("metadata", ref.Key))
	if err != nil {
		return nil, a.wrapError("list-versions", ref, err)
	}
	if resp == nil || resp.Data == nil {
		return nil, fmt.Errorf("%w: vault: list-versions %q", ErrNotFound, ref.Key)
	}
	rawVersions, ok := resp.Data["versions"]
	if !ok || rawVersions == nil {
		return nil, fmt.Errorf("%w: vault: list-versions %q: missing versions map", ErrInvalidPayload, ref.Key)
	}
	entries, ok := rawVersions.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("%w: vault: list-versions %q: versions is not an object", ErrInvalidPayload, ref.Key)
	}
	type numbered struct {
		id   int
		info secret.VersionInfo
	}
	parsed := make([]numbered, 0, len(entries))
	for id, entry := range entries {
		n, err := strconv.Atoi(id)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("%w: vault: list-versions %q: invalid version id %q", ErrInvalidPayload, ref.Key, id)
		}
		m, _ := entry.(map[string]interface{})
		if m != nil && kvVersionGone(m) {
			continue
		}
		var createdAt time.Time
		if m != nil {
			if raw, err := time.Parse(time.RFC3339Nano, stringish(m["created_time"])); err == nil {
				createdAt = raw.UTC()
			}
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

// DeleteVersion implements secret.VersionStore via the KV v2 soft-delete
// endpoint, so a mistaken retention window stays recoverable until the
// backend destroys the version. Unknown or already-deleted versions fail
// without side effects.
func (a *Adaptor) DeleteVersion(ctx context.Context, ref secret.Ref, version string) error {
	if err := validateRef(ref); err != nil {
		return err
	}
	n, err := strconv.Atoi(version)
	if err != nil || n <= 0 || strconv.Itoa(n) != version {
		return fmt.Errorf("%w: version %q must be a positive decimal integer", ErrInvalidRef, version)
	}
	existing, err := a.ListVersions(ctx, ref)
	if err != nil {
		return err
	}
	found := false
	for _, info := range existing {
		if info.ID == version {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("%w: vault: delete %q version %q", ErrNotFound, ref.Key, version)
	}
	client, err := a.clientFor(ctx)
	if err != nil {
		return err
	}
	if _, err := client.Logical().WriteWithContext(ctx, a.path("delete", ref.Key), map[string]interface{}{
		"versions": []string{version},
	}); err != nil {
		return a.wrapError("delete", ref, err)
	}
	return nil
}

// kvVersionGone reports whether a KV v2 metadata version entry is destroyed
// or already deleted (deletion_time set).
func kvVersionGone(entry map[string]interface{}) bool {
	if d, ok := entry["destroyed"]; ok {
		if b, ok := d.(bool); ok && b {
			return true
		}
	}
	return stringish(entry["deletion_time"]) != ""
}

// stringish extracts a string value that the Vault SDK may decode as a plain
// string or a json.Number.
func stringish(v interface{}) string {
	switch s := v.(type) {
	case string:
		return s
	case json.Number:
		return s.String()
	default:
		return ""
	}
}

func (a *Adaptor) path(kind, key string) string {
	return a.mount + "/" + kind + "/" + escapePath(key)
}

func (a *Adaptor) wrapError(op string, ref secret.Ref, err error) error {
	var respErr *vault.ResponseError
	if errors.As(err, &respErr) && respErr.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: vault: %s %q: %w", ErrNotFound, op, ref.Key, err)
	}
	return fmt.Errorf("vault: %s %q: %w", op, ref.Key, err)
}

func normalizeMount(mount string) (string, error) {
	if mount == "" {
		mount = DefaultMount
	}
	mount = strings.Trim(mount, "/")
	if err := validatePath(mount); err != nil {
		return "", fmt.Errorf("%w: mount %q: %v", ErrInvalidRef, mount, err)
	}
	return escapePath(mount), nil
}

func validateRef(ref secret.Ref) error {
	if err := validatePath(ref.Key); err != nil {
		return fmt.Errorf("%w: key %q: %v", ErrInvalidRef, ref.Key, err)
	}
	if ref.Version != "" {
		version, err := strconv.Atoi(ref.Version)
		if err != nil || version <= 0 || strconv.Itoa(version) != ref.Version {
			return fmt.Errorf("%w: version %q must be a positive decimal integer", ErrInvalidRef, ref.Version)
		}
	}
	return nil
}

func validatePath(name string) error {
	if name == "" {
		return errors.New("empty path")
	}
	if strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
		return errors.New("path must not start or end with '/'")
	}
	if strings.ContainsAny(name, "\x00\r\n") {
		return errors.New("path contains control characters")
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return errors.New("path contains an empty, '.' or '..' segment")
		}
	}
	return nil
}

// escapePath escapes each path segment while preserving '/' separators.
func escapePath(name string) string {
	segments := strings.Split(name, "/")
	for i := range segments {
		segments[i] = url.PathEscape(segments[i])
	}
	return strings.Join(segments, "/")
}

// positiveInt extracts a positive integer from JSON-decoded Vault metadata.
// The Vault SDK decodes JSON numbers as json.Number.
func positiveInt(v interface{}) (int, bool) {
	switch n := v.(type) {
	case json.Number:
		i, err := strconv.Atoi(n.String())
		return i, err == nil && i > 0
	case float64:
		if n <= 0 || n != float64(int(n)) {
			return 0, false
		}
		return int(n), true
	case int:
		return n, n > 0
	case int64:
		return int(n), n > 0
	case string:
		i, err := strconv.Atoi(n)
		return i, err == nil && i > 0
	default:
		return 0, false
	}
}
