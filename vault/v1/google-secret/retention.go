package gsm

import (
	"context"
	"errors"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/api/iterator"
)

// sdkRetention adapts the real Secret Manager client to VersionRetention.
// Pagination is owned here: ListVersions drains every page and omits
// DESTROYED versions, which no longer hold data and cannot be destroyed
// again.
type sdkRetention struct {
	client *secretmanager.Client
}

// NewSDKRetention wraps a real Secret Manager client with the VersionStore
// subset used by the adaptor's ListVersions/DeleteVersion implementation.
func NewSDKRetention(client *secretmanager.Client) VersionRetention {
	return sdkRetention{client: client}
}

// ListVersions returns every non-DESTROYED version resource of parent
// ("projects/<p>/secrets/<id>"), in backend listing order (the numeric
// sort happens in the adaptor).
func (s sdkRetention) ListVersions(ctx context.Context, parent string) ([]*secretmanagerpb.SecretVersion, error) {
	it := s.client.ListSecretVersions(ctx, &secretmanagerpb.ListSecretVersionsRequest{Parent: parent})
	var versions []*secretmanagerpb.SecretVersion
	for {
		sv, err := it.Next()
		if errors.Is(err, iterator.Done) {
			return versions, nil
		}
		if err != nil {
			return nil, err
		}
		if sv.GetState() == secretmanagerpb.SecretVersion_DESTROYED {
			continue
		}
		versions = append(versions, sv)
	}
}

// DestroyVersion irreversibly destroys one version resource name.
func (s sdkRetention) DestroyVersion(ctx context.Context, name string) error {
	_, err := s.client.DestroySecretVersion(ctx, &secretmanagerpb.DestroySecretVersionRequest{Name: name})
	return err
}
