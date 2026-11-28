package passwords

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	MaxLength   = 128
	memoryKiB   = 19 * 1024
	iterations  = 2
	parallelism = 1
	keyLength = 32
)

func Hash(password string) (string, error) {
	if utf8.RuneCountInString(password) > MaxLength {
		return "", fmt.Errorf("password must not exceed %d characters", MaxLength)
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	derivedKey := argon2.IDKey([]byte(password), salt, iterations, memoryKiB, parallelism, keyLength)
	argonHash := argon2idHash{
		version:     argon2.Version,
		memoryKiB:   19 * 1024,
		iterations:  2,
		parallelism: 1,
		salt:        salt,
		derivedKey:  derivedKey,
	}
	encoded := encodeArgon2idHash(argonHash)
	return encoded, nil
}

func Verify(password, encodedHash string) bool {
	if utf8.RuneCountInString(password) > MaxLength {
		return false
	}
	expectedHash, ok := decodeLegacyHash(encodedHash)
	if !ok {
		argonHash, ok := parseArgon2idHash(encodedHash)
		if !ok || argonHash.version != argon2.Version {
			return false
		}
		derivedKey := argon2.IDKey([]byte(password), argonHash.salt, iterations, memoryKiB, parallelism, keyLength)
		return subtle.ConstantTimeCompare(derivedKey, argonHash.derivedKey) == 1
	}
	candidateHash := sha256.Sum256([]byte(password))
	return subtle.ConstantTimeCompare(candidateHash[:], expectedHash) == 1
}

func NeedsRehash(encodedHash string) bool {
	_, ok := decodeLegacyHash(encodedHash)
	if !ok {
		argonHash, ok := parseArgon2idHash(encodedHash)
		if !ok {
			return false
		}
		if argonHash.version != argon2.Version || len(argonHash.derivedKey) != keyLength || argonHash.iterations != iterations || argonHash.memoryKiB != memoryKiB || argonHash.parallelism != parallelism {
			return true
		}
		return false
	}
	return true
}
