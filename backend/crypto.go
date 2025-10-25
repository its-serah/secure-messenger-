package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"math/big"
)

// KeyPair represents a Diffie-Hellman key pair (from scratch implementation)
type KeyPair struct {
	DHKeyPair *DHKeyPair // Our from-scratch DH implementation
}

// SessionKey represents a derived shared key with metadata
type SessionKey struct {
	Key       []byte
	KeyHash   []byte // SHA256 hash for verification
	Timestamp int64
}

// EncryptedMessage represents an encrypted message with metadata
type EncryptedMessage struct {
	Ciphertext []byte
	Nonce      []byte
	AuthTag    []byte // GCM authentication tag
	Timestamp  int64
}

// GenerateKeyPair generates a new DH key pair using from-scratch implementation
func GenerateKeyPair() (*KeyPair, error) {
	dhKeyPair, err := GenerateDHKeyPair(StandardDHParams)
	if err != nil {
		return nil, fmt.Errorf("failed to generate DH key pair: %w", err)
	}

	return &KeyPair{
		DHKeyPair: dhKeyPair,
	}, nil
}

// DeriveSharedKey performs DH key exchange using from-scratch implementation
func DeriveSharedKey(ourKeyPair *KeyPair, theirPublicKey *big.Int) (*SessionKey, error) {
	// Perform DH key exchange using our from-scratch implementation
	sharedSecret, err := ComputeDHSharedSecret(
		ourKeyPair.DHKeyPair.PrivateKey,
		theirPublicKey,
		StandardDHParams,
	)
	if err != nil {
		return nil, fmt.Errorf("DH key exchange failed: %w", err)
	}

	// Create verification hash of the derived key material
	verificationHash := sha256.Sum256(sharedSecret.KeyMaterial)
	
	return &SessionKey{
		Key:     sharedSecret.KeyMaterial, // 32-byte AES key
		KeyHash: verificationHash[:],
	}, nil
}

// EncryptMessage encrypts a plaintext message using AES-GCM
func EncryptMessage(plaintext []byte, sessionKey *SessionKey) (*EncryptedMessage, error) {
	block, err := aes.NewCipher(sessionKey.Key)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}

	// Create GCM mode
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	// Generate random nonce
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	// Encrypt and authenticate
	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	return &EncryptedMessage{
		Ciphertext: ciphertext,
		Nonce:      nonce,
		AuthTag:    ciphertext[len(ciphertext)-gcm.Overhead():], // GCM appends auth tag
	}, nil
}

// DecryptMessage decrypts a ciphertext using AES-GCM
func DecryptMessage(encMsg *EncryptedMessage, sessionKey *SessionKey) ([]byte, error) {
	block, err := aes.NewCipher(sessionKey.Key)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	// Decrypt and verify authentication
	plaintext, err := gcm.Open(nil, encMsg.Nonce, encMsg.Ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decryption failed (authentication failed): %w", err)
	}

	return plaintext, nil
}

// PublicKeyToBytes serializes a DH public key to bytes for transmission
func PublicKeyToBytes(keyPair *KeyPair) []byte {
	return DHPublicKeyToBytes(keyPair.DHKeyPair.PublicKey)
}

// PublicKeyFromBytes deserializes a DH public key from bytes
func PublicKeyFromBytes(keyBytes []byte) (*big.Int, error) {
	return DHPublicKeyFromBytes(keyBytes, StandardDHParams)
}

// VerifyKeyHash verifies that a session key hash matches the expected value
func VerifyKeyHash(sessionKey *SessionKey, expectedHash []byte) bool {
	if len(sessionKey.KeyHash) != len(expectedHash) {
		return false
	}
	
	// Constant time comparison to prevent timing attacks
	result := byte(0)
	for i := 0; i < len(sessionKey.KeyHash); i++ {
		result |= sessionKey.KeyHash[i] ^ expectedHash[i]
	}
	
	return result == 0
}

// GenerateEphemeralKey generates a new ephemeral DH key pair for forward secrecy
func GenerateEphemeralKey() (*KeyPair, error) {
	return GenerateKeyPair() // Same as regular key generation
}
