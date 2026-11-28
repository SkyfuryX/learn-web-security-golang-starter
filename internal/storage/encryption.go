package storage

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
)

type EncryptedPayload struct {
	Nonce      []byte
	AuthTag    []byte
	Ciphertext []byte
}

func Encrypt(plaintext []byte, key [32]byte) (EncryptedPayload, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return EncryptedPayload{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return EncryptedPayload{}, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return EncryptedPayload{}, err
	}
	sealed := aead.Seal(nil, nonce, plaintext, nil)

	cipherText := make([]byte, len(sealed)-16)
	copy(cipherText, sealed[:len(sealed)-16])
	authTag := make([]byte, 16)
	copy(authTag, sealed[len(sealed)-16:])

	payload := EncryptedPayload{
		Nonce:      nonce,
		AuthTag:    authTag,
		Ciphertext: cipherText,
	}
	return payload, nil
}

func Decrypt(payload EncryptedPayload, key [32]byte) ([]byte, error) {
	if len(payload.Nonce) != 12 || len(payload.AuthTag) != 16 {
		return []byte{}, errors.New("Invalid payload")
	}
	sealed := append(payload.Ciphertext, payload.AuthTag...)

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return []byte{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return []byte{}, err
	}
	unsealed, err := aead.Open(nil, payload.Nonce, sealed, nil)
	if err != nil {
		return []byte{}, err
	}
	return unsealed, nil
}
