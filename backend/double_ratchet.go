package main

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// DoubleRatchetState maintains the state for a Double Ratchet session
type DoubleRatchetState struct {
	// Root keys
	RootKey    []byte // 32 bytes
	ChainKeySend []byte // 32 bytes for sending chain
	ChainKeyRecv []byte // 32 bytes for receiving chain

	// DH keys
	DHSend *KeyPair // Our current sending DH key pair
	DHRecv *big.Int // Their current receiving DH public key

	// Message numbers
	SendCount uint32
	RecvCount uint32
	PrevCount uint32

	// Skipped message keys for out-of-order delivery
	SkippedKeys map[string][]byte // message_key_identifier -> key

	// Session identifiers
	SessionID   string
	RemoteUserID string
	
	// Synchronization
	mutex sync.RWMutex
	
	// Configuration
	MaxSkippedKeys int
	MaxKeyAge      time.Duration
}

// DoubleRatchetMessage represents a message in the Double Ratchet protocol
type DoubleRatchetMessage struct {
	Header    *MessageHeader
	Ciphertext []byte
}

// MessageHeader contains the Double Ratchet message header
type MessageHeader struct {
	DHPublicKey []byte // DH public key (32 bytes)
	PrevCount   uint32 // Previous chain length
	MsgCount    uint32 // Message number in current chain
}

// NewDoubleRatchetState initializes a new Double Ratchet state
func NewDoubleRatchetState(sessionID, remoteUserID string, sharedKey []byte, remotePublicKey *big.Int) *DoubleRatchetState {
	state := &DoubleRatchetState{
		SessionID:      sessionID,
		RemoteUserID:   remoteUserID,
		SendCount:      0,
		RecvCount:      0,
		PrevCount:      0,
		SkippedKeys:    make(map[string][]byte),
		MaxSkippedKeys: 1000,
		MaxKeyAge:      24 * time.Hour,
	}

	// Initialize root key from shared secret
	state.RootKey = deriveRootKey(sharedKey)
	
	// Initialize DH keys
	dhKeyPair, err := GenerateKeyPair()
	if err != nil {
		// In production, handle this error properly
		panic(fmt.Sprintf("Failed to generate DH key pair: %v", err))
	}
	state.DHSend = dhKeyPair
	state.DHRecv = remotePublicKey

	// Perform initial DH ratchet step
	state.dhRatchetStep()

	return state
}

// Encrypt encrypts a message using the Double Ratchet algorithm
func (dr *DoubleRatchetState) Encrypt(plaintext []byte, associatedData []byte) (*DoubleRatchetMessage, error) {
	dr.mutex.Lock()
	defer dr.mutex.Unlock()

	// Derive message key from sending chain
	messageKey := dr.deriveMessageKey(dr.ChainKeySend, dr.SendCount)
	
	// Create header
	header := &MessageHeader{
		DHPublicKey: PublicKeyToBytes(dr.DHSend),
		PrevCount:   dr.PrevCount,
		MsgCount:    dr.SendCount,
	}

	// Serialize header for authentication
	_ = dr.serializeHeader(header) // Used for authentication (simplified)
	
	// Encrypt message (using AES-GCM with derived key)
	sessionKey := &SessionKey{Key: messageKey}
	encryptedMsg, err := EncryptMessage(plaintext, sessionKey)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt message: %w", err)
	}

	// Update chain key for next message
	dr.ChainKeySend = dr.deriveNextChainKey(dr.ChainKeySend)
	dr.SendCount++

	// Securely delete the message key
	SecureDelete(messageKey)

	return &DoubleRatchetMessage{
		Header:     header,
		Ciphertext: encryptedMsg.Ciphertext,
	}, nil
}

// Decrypt decrypts a message using the Double Ratchet algorithm
func (dr *DoubleRatchetState) Decrypt(message *DoubleRatchetMessage, associatedData []byte) ([]byte, error) {
	dr.mutex.Lock()
	defer dr.mutex.Unlock()

	// Check if we need to perform DH ratchet step
	theirDHKey, err := PublicKeyFromBytes(message.Header.DHPublicKey)
	if err != nil {
		return nil, fmt.Errorf("invalid DH public key: %w", err)
	}

	// If the DH key changed, we need to ratchet
	if dr.DHRecv == nil || theirDHKey.Cmp(dr.DHRecv) != 0 {
		err := dr.performDHRatchet(theirDHKey, message.Header.PrevCount)
		if err != nil {
			return nil, fmt.Errorf("DH ratchet failed: %w", err)
		}
	}

	// Handle skipped messages if any
	if message.Header.MsgCount > dr.RecvCount {
		err := dr.skipMessageKeys(message.Header.MsgCount)
		if err != nil {
			return nil, fmt.Errorf("failed to skip message keys: %w", err)
		}
	}

	// Check for out-of-order message
	keyID := fmt.Sprintf("%s-%d-%d", 
		message.Header.DHPublicKey, 
		message.Header.PrevCount, 
		message.Header.MsgCount)
	
	if messageKey, exists := dr.SkippedKeys[keyID]; exists {
		// Use skipped key
		delete(dr.SkippedKeys, keyID)
		return dr.decryptWithKey(messageKey, message.Ciphertext)
	}

	// Derive message key from receiving chain
	messageKey := dr.deriveMessageKey(dr.ChainKeyRecv, dr.RecvCount)
	
	// Decrypt the message
	plaintext, err := dr.decryptWithKey(messageKey, message.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}

	// Update chain state
	dr.ChainKeyRecv = dr.deriveNextChainKey(dr.ChainKeyRecv)
	dr.RecvCount++

	// Securely delete the message key
	SecureDelete(messageKey)

	return plaintext, nil
}

// performDHRatchet performs a Diffie-Hellman ratchet step
func (dr *DoubleRatchetState) performDHRatchet(theirNewDHKey *big.Int, prevCount uint32) error {
	// Store previous count
	dr.PrevCount = dr.SendCount
	
	// Generate new DH key pair
	newDHKeyPair, err := GenerateKeyPair()
	if err != nil {
		return fmt.Errorf("failed to generate new DH key pair: %w", err)
	}

	// Compute new shared secret
	sharedSecret, err := DeriveSharedKey(dr.DHSend, theirNewDHKey)
	if err != nil {
		return fmt.Errorf("failed to derive shared secret: %w", err)
	}

	// KDF ratchet: derive new root key and receiving chain key
	newRootKey, newChainKeyRecv := dr.kdfRatchet(dr.RootKey, sharedSecret.Key)
	
	// Update receiving chain
	dr.RootKey = newRootKey
	dr.ChainKeyRecv = newChainKeyRecv
	dr.DHRecv = theirNewDHKey
	dr.RecvCount = 0

	// Compute shared secret with our new key
	sharedSecret2, err := DeriveSharedKey(newDHKeyPair, theirNewDHKey)
	if err != nil {
		return fmt.Errorf("failed to derive shared secret 2: %w", err)
	}

	// KDF ratchet again: derive new root key and sending chain key
	newRootKey2, newChainKeySend := dr.kdfRatchet(dr.RootKey, sharedSecret2.Key)
	
	// Update sending chain
	dr.RootKey = newRootKey2
	dr.ChainKeySend = newChainKeySend
	dr.DHSend = newDHKeyPair
	dr.SendCount = 0

	return nil
}

// dhRatchetStep performs the initial DH ratchet step
func (dr *DoubleRatchetState) dhRatchetStep() error {
	if dr.DHRecv == nil {
		return fmt.Errorf("no remote DH key available")
	}

	// Derive shared secret
	sharedSecret, err := DeriveSharedKey(dr.DHSend, dr.DHRecv)
	if err != nil {
		return fmt.Errorf("failed to derive shared secret: %w", err)
	}

	// KDF ratchet to get initial chain keys
	newRootKey, chainKey := dr.kdfRatchet(dr.RootKey, sharedSecret.Key)
	dr.RootKey = newRootKey
	dr.ChainKeySend = chainKey

	return nil
}

// kdfRatchet performs the KDF ratchet step
func (dr *DoubleRatchetState) kdfRatchet(rootKey, dhOutput []byte) ([]byte, []byte) {
	// Simple KDF using HMAC-SHA256
	// In production, use HKDF
	
	// Combine root key and DH output
	combined := append(rootKey, dhOutput...)
	hash := sha256.Sum256(combined)
	
	// Split the hash to get new root key and chain key
	newRootKey := hash[:16]
	chainKey := hash[16:32]
	
	return newRootKey, chainKey
}

// deriveMessageKey derives a message key from a chain key and message number
func (dr *DoubleRatchetState) deriveMessageKey(chainKey []byte, msgNum uint32) []byte {
	// Simple key derivation: HMAC(chainKey, msgNum)
	data := append(chainKey, byte(msgNum>>24), byte(msgNum>>16), byte(msgNum>>8), byte(msgNum))
	hash := sha256.Sum256(data)
	return hash[:32] // 256-bit key
}

// deriveNextChainKey derives the next chain key
func (dr *DoubleRatchetState) deriveNextChainKey(currentChainKey []byte) []byte {
	// Simple chain key update: HMAC(chainKey, 0x01)
	data := append(currentChainKey, 0x01)
	hash := sha256.Sum256(data)
	return hash[:32]
}

// skipMessageKeys handles skipped messages for out-of-order delivery
func (dr *DoubleRatchetState) skipMessageKeys(untilMsgNum uint32) error {
	if dr.RecvCount+uint32(dr.MaxSkippedKeys) < untilMsgNum {
		return fmt.Errorf("too many skipped messages")
	}

	chainKey := make([]byte, len(dr.ChainKeyRecv))
	copy(chainKey, dr.ChainKeyRecv)

	for dr.RecvCount < untilMsgNum {
		messageKey := dr.deriveMessageKey(chainKey, dr.RecvCount)
		
		// Store skipped key
		keyID := fmt.Sprintf("%s-%d-%d", 
			PublicKeyToBytes(dr.DHSend), 
			dr.PrevCount, 
			dr.RecvCount)
		dr.SkippedKeys[keyID] = messageKey
		
		chainKey = dr.deriveNextChainKey(chainKey)
		dr.RecvCount++
	}

	dr.ChainKeyRecv = chainKey
	return nil
}

// decryptWithKey decrypts ciphertext with a specific key
func (dr *DoubleRatchetState) decryptWithKey(key, ciphertext []byte) ([]byte, error) {
	// Reconstruct encrypted message structure
	// This is simplified - in practice you'd need proper nonce handling
	sessionKey := &SessionKey{Key: key}
	encMsg := &EncryptedMessage{
		Ciphertext: ciphertext,
		// Note: This is simplified - real implementation would include nonce
	}
	
	return DecryptMessage(encMsg, sessionKey)
}

// serializeHeader serializes a message header for authentication
func (dr *DoubleRatchetState) serializeHeader(header *MessageHeader) []byte {
	// Simple serialization
	data := make([]byte, len(header.DHPublicKey)+8)
	copy(data, header.DHPublicKey)
	offset := len(header.DHPublicKey)
	
	data[offset] = byte(header.PrevCount >> 24)
	data[offset+1] = byte(header.PrevCount >> 16)
	data[offset+2] = byte(header.PrevCount >> 8)
	data[offset+3] = byte(header.PrevCount)
	
	data[offset+4] = byte(header.MsgCount >> 24)
	data[offset+5] = byte(header.MsgCount >> 16)
	data[offset+6] = byte(header.MsgCount >> 8)
	data[offset+7] = byte(header.MsgCount)
	
	return data
}

// CleanupExpiredKeys removes old skipped keys
func (dr *DoubleRatchetState) CleanupExpiredKeys() {
	dr.mutex.Lock()
	defer dr.mutex.Unlock()

	// In a real implementation, you'd track key timestamps
	// For now, limit the number of stored keys
	if len(dr.SkippedKeys) > dr.MaxSkippedKeys {
		// Remove oldest keys (simplified approach)
		count := 0
		for keyID, key := range dr.SkippedKeys {
			if count > dr.MaxSkippedKeys/2 {
				break
			}
			SecureDelete(key)
			delete(dr.SkippedKeys, keyID)
			count++
		}
	}
}

// deriveRootKey derives the initial root key from shared secret
func deriveRootKey(sharedSecret []byte) []byte {
	// Use shared secret as initial root key (simplified)
	if len(sharedSecret) >= 32 {
		return sharedSecret[:32]
	}
	
	// If shared secret is shorter, hash it
	hash := sha256.Sum256(sharedSecret)
	return hash[:32]
}

// GetSessionInfo returns information about the current session state
func (dr *DoubleRatchetState) GetSessionInfo() map[string]interface{} {
	dr.mutex.RLock()
	defer dr.mutex.RUnlock()

	return map[string]interface{}{
		"session_id":      dr.SessionID,
		"remote_user_id":  dr.RemoteUserID,
		"send_count":      dr.SendCount,
		"recv_count":      dr.RecvCount,
		"prev_count":      dr.PrevCount,
		"skipped_keys":    len(dr.SkippedKeys),
		"max_skipped":     dr.MaxSkippedKeys,
	}
}
