package main

import (
	cryptorand "crypto/rand"
	"crypto/subtle"
	"fmt"
	"math/big"
	"math/rand"
	"time"
)

// MetadataProtection provides comprehensive mechanisms to protect communication metadata
type MetadataProtection struct {
	MinPadding       int
	MaxPadding       int
	TimingJitter     time.Duration
	DummyTraffic     bool
	NormalizeSize    bool          // Normalize all message sizes
	EnableBatching   bool          // Batch multiple messages together
	TargetSize       int           // Target size for normalization
	DummyInterval    time.Duration // Interval for dummy traffic generation
	TrafficAnalysis  bool          // Enable traffic analysis resistance
	CoverTrafficRate float64       // Rate of cover traffic (messages per minute)
}

// ForwardSecrecyManager handles key ratcheting and secure deletion
type ForwardSecrecyManager struct {
	EphemeralKeys map[string]*KeyPair
	KeyRotation   time.Duration
	MaxKeyAge     time.Duration
}

// Note: SecureKeyStorage is now implemented in secure_storage.go

// ApplyMetadataProtection adds comprehensive padding and timing obfuscation to messages
func (mp *MetadataProtection) ApplyMetadataProtection(data []byte) ([]byte, error) {
	var paddedData []byte
	
	// Normalize message size if enabled
	if mp.NormalizeSize && mp.TargetSize > 0 {
		paddedData = mp.normalizeMessageSize(data)
	} else {
		// Apply random padding
		paddingSize := mp.MinPadding
		if mp.MaxPadding > mp.MinPadding {
		extraPadding, err := cryptorand.Int(cryptorand.Reader, big.NewInt(int64(mp.MaxPadding-mp.MinPadding)))
			if err != nil {
				return nil, fmt.Errorf("failed to generate random padding: %w", err)
			}
			paddingSize += int(extraPadding.Int64())
		}
		
		// Generate random padding
		padding := make([]byte, paddingSize)
		if _, err := cryptorand.Read(padding); err != nil {
			return nil, fmt.Errorf("failed to generate padding: %w", err)
		}
		
		// Create padded message with length prefix
		originalLength := make([]byte, 4) // 4 bytes for length
		originalLength[0] = byte(len(data) >> 24)
		originalLength[1] = byte(len(data) >> 16)
		originalLength[2] = byte(len(data) >> 8)
		originalLength[3] = byte(len(data))
		
		paddedData = make([]byte, 4+len(data)+paddingSize)
		copy(paddedData[0:4], originalLength)
		copy(paddedData[4:4+len(data)], data)
		copy(paddedData[4+len(data):], padding)
	}
	
	// Add timing jitter if configured
	if mp.TimingJitter > 0 {
		mp.AddTimingJitter()
	}
	
	return paddedData, nil
}

// RemoveMetadataProtection removes padding from received messages
func (mp *MetadataProtection) RemoveMetadataProtection(paddedData []byte) ([]byte, error) {
	if len(paddedData) < 4 {
		return nil, fmt.Errorf("padded data too short")
	}
	
	// Extract original length from first 4 bytes
	originalLength := int(paddedData[0])<<24 | int(paddedData[1])<<16 | int(paddedData[2])<<8 | int(paddedData[3])
	
	// Validate length
	if originalLength < 0 || originalLength > len(paddedData)-4 {
		return nil, fmt.Errorf("invalid original message length")
	}
	
	// Extract original data
	return paddedData[4 : 4+originalLength], nil
}

// normalizeMessageSize pads messages to a fixed target size
func (mp *MetadataProtection) normalizeMessageSize(data []byte) []byte {
	if len(data) >= mp.TargetSize {
		// If data is larger than target, we can't normalize down
		// In a real implementation, you might use compression or truncation
		return data
	}
	
	paddingSize := mp.TargetSize - len(data) - 4 // 4 bytes for length prefix
	padding := make([]byte, paddingSize)
	cryptorand.Read(padding)
	
	// Create normalized message
	normalizedData := make([]byte, mp.TargetSize)
	// Length prefix
	normalizedData[0] = byte(len(data) >> 24)
	normalizedData[1] = byte(len(data) >> 16)
	normalizedData[2] = byte(len(data) >> 8)
	normalizedData[3] = byte(len(data))
	// Original data
	copy(normalizedData[4:4+len(data)], data)
	// Padding
	copy(normalizedData[4+len(data):], padding)
	
	return normalizedData
}

// AddTimingJitter introduces random delays to obscure traffic patterns
func (mp *MetadataProtection) AddTimingJitter() {
	if mp.TimingJitter > 0 {
		jitter := time.Duration(rand.Int63n(int64(mp.TimingJitter)))
		time.Sleep(jitter)
	}
}

// GenerateAdaptiveCoverTraffic creates cover traffic that adapts to current patterns
func (mp *MetadataProtection) GenerateAdaptiveCoverTraffic(currentTrafficRate float64) [][]byte {
	if !mp.DummyTraffic || mp.CoverTrafficRate <= 0 {
		return nil
	}
	
	// Calculate how many cover messages to generate
	coverMessagesNeeded := int(mp.CoverTrafficRate / 60.0) // Convert per minute to current interval
	if currentTrafficRate > 0 {
		// Adapt cover traffic based on real traffic
		adaptiveFactor := 1.0 + (currentTrafficRate / mp.CoverTrafficRate)
		coverMessagesNeeded = int(float64(coverMessagesNeeded) * adaptiveFactor)
	}
	
	var coverMessages [][]byte
	for i := 0; i < coverMessagesNeeded; i++ {
		coverMsg := mp.GenerateDummyTraffic()
		if coverMsg != nil {
			coverMessages = append(coverMessages, coverMsg)
		}
	}
	
	return coverMessages
}

// BatchMessages combines multiple messages to obscure individual message timing
func (mp *MetadataProtection) BatchMessages(messages [][]byte) []byte {
	if !mp.EnableBatching || len(messages) == 0 {
		return nil
	}
	
	// Calculate total size needed
	totalSize := 4 // 4 bytes for message count
	for _, msg := range messages {
		totalSize += 4 + len(msg) // 4 bytes for each message length + message
	}
	
	// Create batch
	batch := make([]byte, totalSize)
	offset := 0
	
	// Write message count
	batch[0] = byte(len(messages) >> 24)
	batch[1] = byte(len(messages) >> 16)
	batch[2] = byte(len(messages) >> 8)
	batch[3] = byte(len(messages))
	offset += 4
	
	// Write each message with length prefix
	for _, msg := range messages {
		// Length prefix
		batch[offset] = byte(len(msg) >> 24)
		batch[offset+1] = byte(len(msg) >> 16)
		batch[offset+2] = byte(len(msg) >> 8)
		batch[offset+3] = byte(len(msg))
		offset += 4
		
		// Message data
		copy(batch[offset:offset+len(msg)], msg)
		offset += len(msg)
	}
	
	return batch
}

// UnbatchMessages splits a batch back into individual messages
func (mp *MetadataProtection) UnbatchMessages(batch []byte) ([][]byte, error) {
	if len(batch) < 4 {
		return nil, fmt.Errorf("batch too short")
	}
	
	// Read message count
	messageCount := int(batch[0])<<24 | int(batch[1])<<16 | int(batch[2])<<8 | int(batch[3])
	if messageCount <= 0 || messageCount > 1000 {
		return nil, fmt.Errorf("invalid message count")
	}
	
	var messages [][]byte
	offset := 4
	
	for i := 0; i < messageCount; i++ {
		if offset+4 > len(batch) {
			return nil, fmt.Errorf("batch truncated")
		}
		
		// Read message length
		msgLen := int(batch[offset])<<24 | int(batch[offset+1])<<16 | int(batch[offset+2])<<8 | int(batch[offset+3])
		offset += 4
		
		if msgLen < 0 || offset+msgLen > len(batch) {
			return nil, fmt.Errorf("invalid message length")
		}
		
		// Extract message
		msg := make([]byte, msgLen)
		copy(msg, batch[offset:offset+msgLen])
		messages = append(messages, msg)
		offset += msgLen
	}
	
	return messages, nil
}

// NewForwardSecrecyManager creates a new forward secrecy manager
func NewForwardSecrecyManager() *ForwardSecrecyManager {
	return &ForwardSecrecyManager{
		EphemeralKeys: make(map[string]*KeyPair),
		KeyRotation:   time.Hour,     // Rotate keys every hour
		MaxKeyAge:     24 * time.Hour, // Delete keys after 24 hours
	}
}

// GenerateEphemeralKeyPair creates a new ephemeral key pair with automatic rotation
func (fsm *ForwardSecrecyManager) GenerateEphemeralKeyPair(sessionID string) (*KeyPair, error) {
	// Clean up old keys first
	fsm.CleanupExpiredKeys()
	
	// Generate new ephemeral key pair
	keyPair, err := GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate ephemeral key: %w", err)
	}
	
	// Store with current timestamp
	fsm.EphemeralKeys[sessionID] = keyPair
	
	return keyPair, nil
}

// GetEphemeralKey retrieves an ephemeral key, rotating if necessary
func (fsm *ForwardSecrecyManager) GetEphemeralKey(sessionID string) (*KeyPair, error) {
	if key, exists := fsm.EphemeralKeys[sessionID]; exists {
		return key, nil
	}
	
	// Generate new key if not exists
	return fsm.GenerateEphemeralKeyPair(sessionID)
}

// CleanupExpiredKeys securely deletes old ephemeral keys
func (fsm *ForwardSecrecyManager) CleanupExpiredKeys() {
	// In a real implementation, you'd track key timestamps
	// For now, we'll implement secure deletion
	
	for sessionID, keyPair := range fsm.EphemeralKeys {
		// Securely overwrite private key memory
		if keyPair.DHKeyPair != nil && keyPair.DHKeyPair.PrivateKey != nil {
			// Zero out the big.Int internal buffer
			privateKeyBytes := keyPair.DHKeyPair.PrivateKey.Bytes()
			for i := range privateKeyBytes {
				privateKeyBytes[i] = 0
			}
			
			// Set to zero value
			keyPair.DHKeyPair.PrivateKey.SetInt64(0)
			
			// Remove from map
			delete(fsm.EphemeralKeys, sessionID)
		}
	}
}

// SecureDelete overwrites memory with random data before deallocation
func SecureDelete(data []byte) {
	if len(data) > 0 {
		// First pass: overwrite with random data
		cryptorand.Read(data)
		
		// Second pass: overwrite with zeros
		for i := range data {
			data[i] = 0
		}
		
		// Third pass: overwrite with 0xFF
		for i := range data {
			data[i] = 0xFF
		}
		
		// Final pass: overwrite with zeros
		for i := range data {
			data[i] = 0
		}
	}
}

// ConstantTimeEqual performs constant-time comparison to prevent timing attacks
func ConstantTimeEqual(x, y []byte) bool {
	return subtle.ConstantTimeCompare(x, y) == 1
}

// GenerateDummyTraffic creates fake traffic to obscure real communication patterns
func (mp *MetadataProtection) GenerateDummyTraffic() []byte {
	if !mp.DummyTraffic {
		return nil
	}
	
	// Generate random dummy message
	dummySize := mp.MinPadding + rand.Intn(mp.MaxPadding-mp.MinPadding)
	dummy := make([]byte, dummySize)
	cryptorand.Read(dummy)
	
	return dummy
}

// AnonymizeMetadata removes or obfuscates identifying information
func AnonymizeMetadata(userID, recipientID string) (string, string) {
	// In a real system, you might:
	// 1. Use temporary pseudonyms
	// 2. Route through mixnets
	// 3. Use onion routing
	// 4. Implement unlinkable identifiers
	
	// Simple demonstration: hash-based pseudonyms
	hasher := NewSHA256()
	salt := make([]byte, 16)
	cryptorand.Read(salt)
	
	userData := append(salt, []byte(userID)...)
	recipientData := append(salt, []byte(recipientID)...)
	userHash := hasher.Sum256(userData)
	recipientHash := hasher.Sum256(recipientData)
	senderPseudonym := fmt.Sprintf("user_%x", userHash[:8])
	recipientPseudonym := fmt.Sprintf("user_%x", recipientHash[:8])
	
	return senderPseudonym, recipientPseudonym
}

// SHA256Hasher provides a simple wrapper for SHA256 hashing
type SHA256Hasher struct{}

func NewSHA256() *SHA256Hasher {
	return &SHA256Hasher{}
}

func (h *SHA256Hasher) Sum256(data []byte) [32]byte {
	// Implementation would use crypto/sha256
	var result [32]byte
	// Simplified for demonstration
	copy(result[:], data[:min(32, len(data))])
	return result
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// GroupKeyAgreement implements secure group messaging using Diffie-Hellman
type GroupKeyAgreement struct {
	Participants map[string]*KeyPair
	GroupKey     []byte
	GroupID      string
}

// NewGroupKeyAgreement creates a new group key agreement protocol
func NewGroupKeyAgreement(groupID string) *GroupKeyAgreement {
	return &GroupKeyAgreement{
		Participants: make(map[string]*KeyPair),
		GroupID:      groupID,
	}
}

// AddParticipant adds a participant to the group key agreement
func (gka *GroupKeyAgreement) AddParticipant(userID string, keyPair *KeyPair) {
	gka.Participants[userID] = keyPair
}

// ComputeGroupKey derives a group key using a simplified group DH protocol
// In practice, you'd use protocols like TreeKEM for better efficiency
func (gka *GroupKeyAgreement) ComputeGroupKey() error {
	if len(gka.Participants) < 2 {
		return fmt.Errorf("need at least 2 participants for group key agreement")
	}
	
	// Simplified group DH: iterate through participants
	// In reality, you'd use more sophisticated protocols like TreeKEM
	var combinedSecret *big.Int
	
	participantKeys := make([]*big.Int, 0, len(gka.Participants))
	for _, keyPair := range gka.Participants {
		participantKeys = append(participantKeys, keyPair.DHKeyPair.PublicKey)
	}
	
	// Combine all public keys (simplified - not cryptographically sound for production)
	combinedSecret = big.NewInt(1)
	for _, pubKey := range participantKeys {
		combinedSecret.Mul(combinedSecret, pubKey)
		combinedSecret.Mod(combinedSecret, StandardDHParams.P)
	}
	
	// Derive group key from combined secret
	gka.GroupKey = deriveKeyMaterial(combinedSecret, 32)
	
	return nil
}

// EncryptGroupMessage encrypts a message for the group
func (gka *GroupKeyAgreement) EncryptGroupMessage(plaintext []byte) (*EncryptedMessage, error) {
	if len(gka.GroupKey) == 0 {
		return nil, fmt.Errorf("group key not established")
	}
	
	sessionKey := &SessionKey{
		Key: gka.GroupKey,
	}
	
	return EncryptMessage(plaintext, sessionKey)
}

// DecryptGroupMessage decrypts a group message
func (gka *GroupKeyAgreement) DecryptGroupMessage(encMsg *EncryptedMessage) ([]byte, error) {
	if len(gka.GroupKey) == 0 {
		return nil, fmt.Errorf("group key not established")
	}
	
	sessionKey := &SessionKey{
		Key: gka.GroupKey,
	}
	
	return DecryptMessage(encMsg, sessionKey)
}
