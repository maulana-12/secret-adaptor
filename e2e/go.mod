module github.com/maulana-12/secret-adaptor/e2e

go 1.27.5

require (
	github.com/maulana-12/secret-adaptor/module/v1/jwt v0.0.0
	github.com/maulana-12/secret-adaptor/vault/v1/hashicorp v0.0.0
	github.com/maulana-12/secret-plugable-adaptor v0.1.1-0.20261221060534-3fac4300188f
)

require (
	github.com/cenkalti/backoff/v4 v4.3.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.5 // indirect
	github.com/hashicorp/errwrap v1.1.0 // indirect
	github.com/hashicorp/go-cleanhttp v0.5.2 // indirect
	github.com/hashicorp/go-multierror v1.1.1 // indirect
	github.com/hashicorp/go-retryablehttp v0.7.8 // indirect
	github.com/hashicorp/go-rootcerts v1.0.2 // indirect
	github.com/hashicorp/go-secure-stdlib/parseutil v0.2.0 // indirect
	github.com/hashicorp/go-secure-stdlib/strutil v0.1.2 // indirect
	github.com/hashicorp/go-sockaddr v1.0.7 // indirect
	github.com/hashicorp/hcl v1.0.1-vault-7 // indirect
	github.com/hashicorp/vault/api v1.23.0 // indirect
	github.com/mitchellh/go-homedir v1.1.0 // indirect
	github.com/mitchellh/mapstructure v1.5.0 // indirect
	github.com/ryanuber/go-glob v1.0.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.16.0 // indirect
)

replace (
	github.com/maulana-12/secret-adaptor/module/v1/jwt => ../module/v1/jwt
	github.com/maulana-12/secret-adaptor/vault/v1/hashicorp => ../vault/v1/hashicorp
)
