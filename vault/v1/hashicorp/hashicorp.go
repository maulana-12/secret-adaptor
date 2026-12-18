// Package hashicorp implements a secret.Adaptor for HashiCorp Vault's KV v2
// secrets engine.
//
// Payloads are opaque envelope ciphertext: Get returns the stored bytes
// verbatim and Put writes the bytes handed over by the Hub without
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
	"strconv"
	"strings"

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
	// (or has been deleted, destroyed, or expired).
	ErrNotFound = errors.New("vault: secret not found")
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
	// Version, and Put and applies the returned token to a per-call client
	// clone without mutating shared client state. Returning an error or an
	// empty/whitespace token fails the operation before contacting Vault.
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
// It implements secret.Adaptor, secret.Versioner, and secret.Writer. It does
// not implement Watcher or Rotator: KV v2 has no native push notifications
// and does not generate rotated values itself.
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
	return &Adaptor{client: client, mount: mount, tokenFunc: cfg.TokenFunc}, nil
}

// Name implements secret.Adaptor.
func (a *Adaptor) Name() string { return RegistryName }

// Get implements secret.Adaptor. It reads the latest version when
// ref.Version is empty, or the explicitly pinned KV v2 version otherwise.
// A missing/deleted/destroyed version returns a nil payload and an error
// wrapping ErrNotFound; it never falls back to the latest version.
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

// Version implements secret.Versioner. It reads the secret metadata and
// returns data.current_version as a decimal string. It intentionally ignores
// ref.Version and always reports the backend's current version, which is what
// Hub polling compares across reads.
func (a *Adaptor) Version(ctx context.Context, ref secret.Ref) (string, error) {
	if err := validateRef(ref); err != nil {
		return "", err
	}
	client, err := a.clientFor(ctx)
	if err != nil {
		return "", err
	}
	resp, err := client.Logical().ReadWithContext(ctx, a.path("metadata", ref.Key))
	if err != nil {
		return "", a.wrapError("version", ref, err)
	}
	if resp == nil || resp.Data == nil {
		return "", fmt.Errorf("%w: vault: version %q", ErrNotFound, ref.Key)
	}
	current, ok := resp.Data["current_version"]
	if !ok {
		return "", fmt.Errorf("%w: vault: version %q: missing current_version", ErrInvalidPayload, ref.Key)
	}
	version, ok := positiveInt(current)
	if !ok {
		return "", fmt.Errorf("%w: vault: version %q: invalid current_version %v", ErrInvalidPayload, ref.Key, current)
	}
	return strconv.Itoa(version), nil
}

// Put implements secret.Writer. It writes a new KV v2 version with the
// envelope ciphertext stored byte-identically as base64 in the "value" field.
// Previous versions are never deleted or modified.
func (a *Adaptor) Put(ctx context.Context, ref secret.Ref, value *secret.Buffer) error {
	if err := validateRef(ref); err != nil {
		return err
	}
	if value == nil || value.IsDestroyed() {
		return secret.ErrBufferDestroyed
	}
	var payload []byte
	if err := value.Reveal(func(raw []byte) error {
		// Copy out of the reveal scope; never retain raw after the callback.
		payload = append([]byte(nil), raw...)
		return nil
	}); err != nil {
		return err
	}
	defer clear(payload)

	encoded := base64.StdEncoding.EncodeToString(payload)
	clear(payload)
	payload = nil

	client, err := a.clientFor(ctx)
	if err != nil {
		return err
	}
	resp, err := client.Logical().WriteWithContext(ctx, a.path("data", ref.Key), map[string]interface{}{
		"data": map[string]interface{}{
			"value": encoded,
		},
	})
	if err != nil {
		return a.wrapError("put", ref, err)
	}
	if resp == nil {
		return fmt.Errorf("vault: put %q: backend returned an empty response", ref.Key)
	}
	return nil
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
