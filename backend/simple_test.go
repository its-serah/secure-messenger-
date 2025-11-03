package main

import (
	"bytes"
	"testing"
	"time"
)

// Test core encryption/decryption functionality
func TestCoreEncryption(t *testing.T) {
	t.Run("BasicEncryptionDecryption", func(t *testing.T) {
		// Generate key pair (for testing key generation)
		_, err := GenerateKeyPair()
		if err != nil {
			t.Fatalf("Failed to generate key pair: %v", err)
		}

		// Create session key
		sessionKey := &SessionKey{Key: make([]byte, 32)}
		copy(sessionKey.Key, "test-key-32-bytes-long-exactly!")

		// Test message
		originalMessage := []byte("Hello, secure world!")

		// Encrypt
		encrypted, err := EncryptMessage(originalMessage, sessionKey)
		if err != nil {
			t.Fatalf("Encryption failed: %v", err)
		}

		if encrypted == nil || len(encrypted.Ciphertext) == 0 {
			t.Fatal("Encrypted message is empty")
		}

		// Decrypt
		decrypted, err := DecryptMessage(encrypted, sessionKey)
		if err != nil {
			t.Fatalf("Decryption failed: %v", err)
		}

		// Verify
		if !bytes.Equal(originalMessage, decrypted) {
			t.Errorf("Decrypted message doesn't match original. Got: %s, Expected: %s", 
				string(decrypted), string(originalMessage))
		}
	})
}

// Test key generation functionality
func TestKeyGeneration(t *testing.T) {
	t.Run("GenerateKeyPair", func(t *testing.T) {
		keyPair, err := GenerateKeyPair()
		if err != nil {
			t.Fatalf("Failed to generate key pair: %v", err)
		}

		if keyPair == nil {
			t.Fatal("Generated key pair is nil")
		}

		if keyPair.DHKeyPair == nil {
			t.Fatal("DH key pair is nil")
		}

		if keyPair.DHKeyPair.PrivateKey == nil {
			t.Fatal("Private key is nil")
		}

		if keyPair.DHKeyPair.PublicKey == nil {
			t.Fatal("Public key is nil")
		}
	})

	t.Run("SharedKeyDerivation", func(t *testing.T) {
		// Generate two key pairs
		aliceKeyPair, err := GenerateKeyPair()
		if err != nil {
			t.Fatalf("Failed to generate Alice's key pair: %v", err)
		}

		bobKeyPair, err := GenerateKeyPair()
		if err != nil {
			t.Fatalf("Failed to generate Bob's key pair: %v", err)
		}

		// Derive shared secrets
		aliceSecret, err := DeriveSharedKey(aliceKeyPair, bobKeyPair.DHKeyPair.PublicKey)
		if err != nil {
			t.Fatalf("Failed to derive Alice's shared secret: %v", err)
		}

		bobSecret, err := DeriveSharedKey(bobKeyPair, aliceKeyPair.DHKeyPair.PublicKey)
		if err != nil {
			t.Fatalf("Failed to derive Bob's shared secret: %v", err)
		}

		// Verify shared secrets match
		if !bytes.Equal(aliceSecret.Key, bobSecret.Key) {
			t.Error("Shared secrets don't match")
		}
	})
}

// Test storage functionality
func TestStorage(t *testing.T) {
	t.Run("CreateStorageManager", func(t *testing.T) {
		storage, err := NewStorageManager("test.db", "test-password")
		if err != nil {
			t.Fatalf("Failed to create storage manager: %v", err)
		}
		defer storage.Close()

		if storage == nil {
			t.Fatal("Storage manager is nil")
		}
	})

	t.Run("StoreAndRetrieveContact", func(t *testing.T) {
		storage, err := NewStorageManager("test_contact.db", "test-password")
		if err != nil {
			t.Fatalf("Failed to create storage manager: %v", err)
		}
		defer storage.Close()

		// Create test contact
		contact := &Contact{
			UserID:    "alice",
			PublicKey: []byte("test-public-key"),
			Nickname:  "Alice",
			Added:     time.Now().Unix(),
		}

		// Store contact
		err = storage.StoreContact(contact)
		if err != nil {
			t.Fatalf("Failed to store contact: %v", err)
		}

		// Retrieve contact
		retrieved, err := storage.GetContact("alice")
		if err != nil {
			t.Fatalf("Failed to retrieve contact: %v", err)
		}

		// Verify
		if retrieved.UserID != contact.UserID {
			t.Errorf("UserID mismatch. Got: %s, Expected: %s", retrieved.UserID, contact.UserID)
		}

		if retrieved.Nickname != contact.Nickname {
			t.Errorf("Nickname mismatch. Got: %s, Expected: %s", retrieved.Nickname, contact.Nickname)
		}

		if !bytes.Equal(retrieved.PublicKey, contact.PublicKey) {
			t.Error("Public key mismatch")
		}
	})
}

// Test metadata protection
func TestMetadataProtection(t *testing.T) {
	t.Run("ApplyAndRemoveProtection", func(t *testing.T) {
		mp := &MetadataProtection{
			MinPadding:    16,
			MaxPadding:    256,
			TimingJitter:  time.Millisecond * 10,
			DummyTraffic:  true,
			NormalizeSize: false,
		}

		originalMessage := []byte("Test message for metadata protection")

		// Apply protection
		protected, err := mp.ApplyMetadataProtection(originalMessage)
		if err != nil {
			t.Fatalf("Failed to apply metadata protection: %v", err)
		}

		if len(protected) <= len(originalMessage) {
			t.Error("Protected message should be longer than original")
		}

		// Remove protection
		recovered, err := mp.RemoveMetadataProtection(protected)
		if err != nil {
			t.Fatalf("Failed to remove metadata protection: %v", err)
		}

		// Verify
		if !bytes.Equal(originalMessage, recovered) {
			t.Error("Recovered message doesn't match original")
		}
	})

	t.Run("DummyTrafficGeneration", func(t *testing.T) {
		mp := &MetadataProtection{
			MinPadding:   16,
			MaxPadding:   256,
			DummyTraffic: true,
		}

		dummy := mp.GenerateDummyTraffic()
		if dummy == nil {
			t.Error("Dummy traffic should not be nil when enabled")
		}

		if len(dummy) < mp.MinPadding {
			t.Errorf("Dummy traffic length %d is less than minimum %d", len(dummy), mp.MinPadding)
		}

		if len(dummy) > mp.MaxPadding {
			t.Errorf("Dummy traffic length %d is greater than maximum %d", len(dummy), mp.MaxPadding)
		}
	})
}

// Test security monitoring
func TestSecurityMonitoring(t *testing.T) {
	t.Run("CreateSecurityMonitor", func(t *testing.T) {
		monitor := NewSecurityMonitor()
		if monitor == nil {
			t.Fatal("Security monitor should not be nil")
		}

		if monitor.metrics == nil {
			t.Error("Security metrics should not be nil")
		}

		if monitor.threatDetector == nil {
			t.Error("Threat detector should not be nil")
		}
	})
}

// Test Double Ratchet basic functionality
func TestDoubleRatchetBasic(t *testing.T) {
	t.Run("CreateDoubleRatchetState", func(t *testing.T) {
		// Generate key pairs
		aliceKeyPair, err := GenerateKeyPair()
		if err != nil {
			t.Fatalf("Failed to generate Alice's key pair: %v", err)
		}

		bobKeyPair, err := GenerateKeyPair()
		if err != nil {
			t.Fatalf("Failed to generate Bob's key pair: %v", err)
		}

		// Derive shared secret
		sharedSecret, err := DeriveSharedKey(aliceKeyPair, bobKeyPair.DHKeyPair.PublicKey)
		if err != nil {
			t.Fatalf("Failed to derive shared secret: %v", err)
		}

		// Create Double Ratchet state
		aliceState := NewDoubleRatchetState("session1", "bob", sharedSecret.Key, bobKeyPair.DHKeyPair.PublicKey)
		if aliceState == nil {
			t.Fatal("Double Ratchet state should not be nil")
		}

		if aliceState.SessionID != "session1" {
			t.Errorf("Session ID mismatch. Got: %s, Expected: session1", aliceState.SessionID)
		}

		if aliceState.RemoteUserID != "bob" {
			t.Errorf("Remote user ID mismatch. Got: %s, Expected: bob", aliceState.RemoteUserID)
		}
	})

	t.Run("EncryptMessage", func(t *testing.T) {
		// Setup
		aliceKeyPair, _ := GenerateKeyPair()
		bobKeyPair, _ := GenerateKeyPair()
		sharedSecret, _ := DeriveSharedKey(aliceKeyPair, bobKeyPair.DHKeyPair.PublicKey)
		
		aliceState := NewDoubleRatchetState("session1", "bob", sharedSecret.Key, bobKeyPair.DHKeyPair.PublicKey)

		// Encrypt message
		plaintext := []byte("Hello from Double Ratchet!")
		message, err := aliceState.Encrypt(plaintext, nil)
		if err != nil {
			t.Fatalf("Encryption failed: %v", err)
		}

		if message == nil {
			t.Fatal("Encrypted message should not be nil")
		}

		if len(message.Ciphertext) == 0 {
			t.Error("Ciphertext should not be empty")
		}

		if message.Header == nil {
			t.Error("Message header should not be nil")
		}
	})
}

// Performance benchmark tests
func BenchmarkEncryption(b *testing.B) {
	sessionKey := &SessionKey{Key: make([]byte, 32)}
	copy(sessionKey.Key, "benchmark-key-32-bytes-exactly!")
	message := []byte("This is a benchmark message for encryption performance testing")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := EncryptMessage(message, sessionKey)
		if err != nil {
			b.Fatalf("Encryption failed: %v", err)
		}
	}
}

func BenchmarkKeyGeneration(b *testing.B) {
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := GenerateKeyPair()
		if err != nil {
			b.Fatalf("Key generation failed: %v", err)
		}
	}
}
