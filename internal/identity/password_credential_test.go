package identity

import (
	"errors"
	"strings"
	"testing"
)

func TestPasswordCredential(t *testing.T) {
	password := []byte("仅用于测试-Example 123 ")
	material, err := HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	other, err := HashPassword(password)
	if err != nil || other == material {
		t.Fatal("hash must use an independent random salt")
	}
	for _, tc := range []struct {
		name     string
		input    []byte
		material string
		match    bool
		wantErr  error
	}{
		{"valid password", password, material, true, nil},
		{"wrong password", []byte("incorrect"), material, false, nil},
		{"no trimming", []byte(strings.TrimSpace(string(password))), material, false, nil},
		{"second salt", password, other, true, nil},
		{"empty password", nil, material, false, ErrInvalidLogin},
		{"oversized password", make([]byte, passwordMaxBytes+1), material, false, ErrInvalidLogin},
		{"empty material", password, "", false, ErrPasswordMaterial},
		{"excessive memory", password, strings.Replace(material, "m=65536", "m=999999999", 1), false,
			ErrPasswordMaterial},
		{"unsupported algorithm", password, strings.Replace(material, "argon2id", "argon2i", 1), false,
			ErrPasswordMaterial},
		{"invalid version", password, strings.Replace(material, "v=19", "v=16", 1), false, ErrPasswordMaterial},
		{"trailing data", password, material + "$", false, ErrPasswordMaterial},
		{"wrong salt size", password, passwordPHCPrefix + "AA$" + strings.Repeat("A", 43), false,
			ErrPasswordMaterial},
		{"noncanonical hash", password, material[:len(material)-1] + "!", false, ErrPasswordMaterial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			match, err := VerifyPassword(tc.input, tc.material)
			if match != tc.match || !errors.Is(err, tc.wantErr) {
				t.Fatalf("password match=%t err=%v", match, err)
			}
		})
	}
}

func TestHashPasswordInputBounds(t *testing.T) {
	for _, tc := range []struct {
		name    string
		length  int
		wantErr error
	}{
		{"empty", 0, ErrInvalidLogin},
		{"maximum", passwordMaxBytes, nil},
		{"oversized", passwordMaxBytes + 1, ErrInvalidLogin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := HashPassword([]byte(strings.Repeat("a", tc.length)))
			if !errors.Is(err, tc.wantErr) || (out == "") != (tc.wantErr != nil) {
				t.Fatalf("password input bound: %v", err)
			}
		})
	}
}
