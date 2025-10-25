package main

import (
	"crypto/aes"
	"crypto/cipher"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"fmt"
	"math/big"
	"math/rand"
	"time"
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
	if _, err := cryptorand.Read(nonce); err != nil {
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

// GenerateKeyFingerprint creates a human-readable fingerprint for public key verification
// This helps prevent man-in-the-middle attacks by allowing users to verify keys
func GenerateKeyFingerprint(publicKeyBytes []byte, userID string) string {
	// Create data to hash: userID + publicKey for context binding
	data := append([]byte(userID), publicKeyBytes...)
	hash := sha256.Sum256(data)
	
	// Convert to readable fingerprint format (like SSH fingerprints)
	fingerprint := ""
	for i, b := range hash[:16] { // Use first 128 bits
		if i > 0 {
			fingerprint += ":"
		}
		fingerprint += fmt.Sprintf("%02x", b)
	}
	
	return fingerprint
}

// VerifyKeyFingerprint verifies a public key against its expected fingerprint
func VerifyKeyFingerprint(publicKeyBytes []byte, userID string, expectedFingerprint string) bool {
	actualFingerprint := GenerateKeyFingerprint(publicKeyBytes, userID)
	return actualFingerprint == expectedFingerprint
}

// GenerateEphemeralKey generates a new ephemeral DH key pair for forward secrecy
func GenerateEphemeralKey() (*KeyPair, error) {
	return GenerateKeyPair() // Same as regular key generation
}

// DeniableMessage represents a message with deniable authentication
// The message can be encrypted but lacks non-repudiable signatures
type DeniableMessage struct {
	Ciphertext    []byte
	Nonce         []byte
	AuthTag       []byte
	EphemeralPub  []byte // Ephemeral public key for this message
	Timestamp     int64
	Padding       []byte // Random padding for metadata protection
}

// CreateDeniableMessage encrypts a message with deniable authentication
// Uses ephemeral keys to provide plausible deniability
func CreateDeniableMessage(plaintext []byte, recipientPubKey *big.Int) (*DeniableMessage, error) {
	// Generate ephemeral key pair for this message only
	ephemeralKey, err := GenerateEphemeralKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate ephemeral key: %w", err)
	}
	
	// Derive session key using ephemeral key
	sessionKey, err := DeriveSharedKey(ephemeralKey, recipientPubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to derive session key: %w", err)
	}
	
	// Add random padding to obscure message length (metadata protection)
	padding := make([]byte, 16+rand.Intn(32)) // 16-48 bytes random padding
	rand.Read(padding)
	paddedPlaintext := append(plaintext, padding...)
	
	// Encrypt with AES-GCM
	encryptedMsg, err := EncryptMessage(paddedPlaintext, sessionKey)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt message: %w", err)
	}
	
	// Securely delete session key material (forward secrecy)
	for i := range sessionKey.Key {
		sessionKey.Key[i] = 0
	}
	
	return &DeniableMessage{
		Ciphertext:   encryptedMsg.Ciphertext,
		Nonce:        encryptedMsg.Nonce,
		AuthTag:      encryptedMsg.AuthTag,
		EphemeralPub: PublicKeyToBytes(ephemeralKey),
		Timestamp:    time.Now().Unix(),
		Padding:      padding,
	}, nil
}

// DecryptDeniableMessage decrypts a deniable message
func DecryptDeniableMessage(deniableMsg *DeniableMessage, ourPrivateKey *KeyPair) ([]byte, error) {
	// Reconstruct ephemeral public key
	ephemeralPub, err := PublicKeyFromBytes(deniableMsg.EphemeralPub)
	if err != nil {
		return nil, fmt.Errorf("invalid ephemeral public key: %w", err)
	}
	
	// Derive session key
	sessionKey, err := DeriveSharedKey(ourPrivateKey, ephemeralPub)
	if err != nil {
		return nil, fmt.Errorf("failed to derive session key: %w", err)
	}
	
	// Decrypt message
	encryptedMsg := &EncryptedMessage{
		Ciphertext: deniableMsg.Ciphertext,
		Nonce:      deniableMsg.Nonce,
		AuthTag:    deniableMsg.AuthTag,
		Timestamp:  deniableMsg.Timestamp,
	}
	
	paddedPlaintext, err := DecryptMessage(encryptedMsg, sessionKey)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}
	
	// Remove padding (simple approach: assume padding is at the end)
	if len(paddedPlaintext) > len(deniableMsg.Padding) {
		plaintext := paddedPlaintext[:len(paddedPlaintext)-len(deniableMsg.Padding)]
		return plaintext, nil
	}
	
	return paddedPlaintext, nil
}
