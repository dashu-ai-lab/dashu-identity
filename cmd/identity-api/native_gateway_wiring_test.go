package main

import (
	"context"
	"errors"
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

type nativeGatewayBackendStub struct{}

func (nativeGatewayBackendStub) ExchangeNativeGatewayToken(context.Context, identity.NativeGatewayInput) (identity.GatewayToken, error) {
	return identity.GatewayToken{}, nil
}

func TestConfigureNativeGatewayExchange(t *testing.T) {
	if err := configureNativeGatewayExchange(nil, nativeGatewayBackendStub{}, "https://identity.example.invalid"); !errors.Is(err, identity.ErrInvalidLogin) {
		t.Fatalf("expected fail-closed, got %v", err)
	}
	if err := configureNativeGatewayExchange(&identity.Options{}, nil, "https://identity.example.invalid"); !errors.Is(err, identity.ErrInvalidLogin) {
		t.Fatalf("expected fail-closed, got %v", err)
	}
	opts := &identity.Options{}
	if err := configureNativeGatewayExchange(opts, nativeGatewayBackendStub{}, "https://identity.example.invalid"); err != nil {
		t.Fatal(err)
	}
	if opts.Operations[identity.ExchangeNativeGatewayTokenOp] == nil {
		t.Fatal("native exchange handler not installed")
	}
	// duplicate install rejected
	if err := configureNativeGatewayExchange(opts, nativeGatewayBackendStub{}, "https://identity.example.invalid"); err == nil {
		t.Fatal("duplicate install should fail")
	}
}
