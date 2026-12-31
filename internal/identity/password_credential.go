package identity

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Use one explicit, bounded candidate profile. Changing its cost requires a
// reviewed credential upgrade and deployment capacity test, not DB-supplied
// arbitrary Argon2 parameters. Callers must bound concurrent derivations.
const (
	passwordMemoryKiB   = 64 * 1024
	passwordIterations  = 3
	passwordParallelism = 1
	passwordSaltBytes   = 16
	passwordHashBytes   = 32
	passwordMaxBytes    = 1024
	passwordPHCPrefix   = "$argon2id$v=19$m=65536,t=3,p=1$"
)

// PasswordCredentialParameters is the JSON metadata corresponding to the
// only supported PHC profile. Storage must reject inconsistent metadata.
const PasswordCredentialParameters = `{"version":19,"memory_kib":65536,"iterations":3,"parallelism":1}`

var (
	ErrPasswordMaterial = errors.New("invalid password verification material")
	passwordEncoding    = base64.RawStdEncoding.Strict()
)

// HashPassword produces salted, irreversible PHC verification material.
// The input is not normalized: password bytes are compared exactly as entered.
// The caller owns input lifetimes and must never log the returned material.
func HashPassword(password []byte) (string, error) {
	if len(password) == 0 || len(password) > passwordMaxBytes {
		return "", ErrInvalidLogin
	}
	salt := make([]byte, passwordSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := derivePassword(password, salt)
	defer clear(hash)
	return passwordPHCPrefix + passwordEncoding.EncodeToString(salt) + "$" + passwordEncoding.EncodeToString(hash), nil
}

// VerifyPassword compares a candidate against the stored profile in constant
// time after derivation. Malformed or unsupported material fails closed before
// allocating Argon2 memory. The login backend must mask errors from callers
// and do equivalent bounded work for unknown accounts to avoid enumeration.
func VerifyPassword(password []byte, material string) (bool, error) {
	if len(password) == 0 || len(password) > passwordMaxBytes {
		return false, ErrInvalidLogin
	}
	salt, expected, err := parsePasswordMaterial(material)
	if err != nil {
		return false, err
	}
	defer clear(expected)
	actual := derivePassword(password, salt)
	defer clear(actual)
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}

// Reject ambiguous encodings and unexpected costs instead of accepting an
// attacker-controlled memory, time or parallelism parameter from storage.
func parsePasswordMaterial(material string) ([]byte, []byte, error) {
	rest, ok := strings.CutPrefix(material, passwordPHCPrefix)
	encodedLength := passwordEncoding.EncodedLen(passwordSaltBytes) + 1 + passwordEncoding.EncodedLen(passwordHashBytes)
	if !ok || len(rest) != encodedLength {
		return nil, nil, ErrPasswordMaterial
	}
	saltText, hashText, ok := strings.Cut(rest, "$")
	if !ok {
		return nil, nil, ErrPasswordMaterial
	}
	salt, saltErr := passwordEncoding.DecodeString(saltText)
	hash, hashErr := passwordEncoding.DecodeString(hashText)
	if saltErr != nil || hashErr != nil || len(salt) != passwordSaltBytes || len(hash) != passwordHashBytes ||
		passwordEncoding.EncodeToString(salt) != saltText || passwordEncoding.EncodeToString(hash) != hashText {
		clear(hash)
		return nil, nil, ErrPasswordMaterial
	}
	return salt, hash, nil
}

func derivePassword(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, passwordIterations, passwordMemoryKiB, passwordParallelism, passwordHashBytes)
}
