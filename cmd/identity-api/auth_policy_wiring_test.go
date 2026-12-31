package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

type testPolicyStore struct{}

func (testPolicyStore) GetAuthPolicy(context.Context, string) (identity.AuthPolicy, error) {
	return identity.AuthPolicy{}, nil
}

func (testPolicyStore) PutAuthPolicy(context.Context, string, string, string, identity.AuthPolicyChange) (identity.AuthPolicy, error) {
	return identity.AuthPolicy{}, nil
}

func TestConfigureAuthPolicyFailsClosed(t *testing.T) {
	sum := sha256.Sum256([]byte("management-cert"))
	pin := hex.EncodeToString(sum[:])
	authorize := func(*http.Request, string, string) (string, error) { return "admin-a", nil }
	cases := []struct {
		name string
		opts *identity.Options
		deps PolicyManagementDependencies
	}{
		{"nil-options", nil, PolicyManagementDependencies{Store: testPolicyStore{}, Authorize: authorize, ManagementPins: []string{pin}}},
		{"no-store", &identity.Options{}, PolicyManagementDependencies{Authorize: authorize, ManagementPins: []string{pin}}},
		{"no-authorizer", &identity.Options{}, PolicyManagementDependencies{Store: testPolicyStore{}, ManagementPins: []string{pin}}},
		{"no-pins", &identity.Options{}, PolicyManagementDependencies{Store: testPolicyStore{}, Authorize: authorize}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := configureAuthPolicy(tc.opts, tc.deps); err != identity.ErrPolicyUnavailable {
				t.Fatalf("expected ErrPolicyUnavailable, got %v", err)
			}
		})
	}
}

func TestConfigureAuthPolicyInstallsRoutes(t *testing.T) {
	sum := sha256.Sum256([]byte("management-cert"))
	opts := &identity.Options{}
	deps := PolicyManagementDependencies{
		Store:          testPolicyStore{},
		Authorize:      func(*http.Request, string, string) (string, error) { return "admin-a", nil },
		ManagementPins: []string{hex.EncodeToString(sum[:])},
	}
	if err := configureAuthPolicy(opts, deps); err != nil {
		t.Fatal(err)
	}
	if opts.Operations[identity.GetAuthPolicyOperation] == nil || opts.Operations[identity.PutAuthPolicyOperation] == nil {
		t.Fatal("policy handlers not installed")
	}
	if opts.Internal == nil {
		t.Fatal("internal authorizer not installed")
	}
}
