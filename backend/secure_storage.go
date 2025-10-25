package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/pbkdf2"
)

// SecureKeyStorage provides enhanced security for key storage operations
type SecureKeyStorage struct {
	masterKey    []byte
	salt         []byte
	iterations   int
	enclave      *SecureEnclave
	backup       *KeyBackupManager
	mutex        sync.RWMutex
	storage      *StorageManager
	auditLogger  *SecurityAuditLogger
}

// SecureEnclave simulates hardware security module functionality
type SecureEnclave struct {
	attestationKey []byte
	sealedStorage  map[string][]byte
	accessLog      []EnclaveAccessLog
	mutex          sync.RWMutex
	enabled        bool
}

// KeyBackupManager handles secure key backup and recovery
type KeyBackupManager struct {
	backupKey       []byte
	backupLocations []string
	recoveryShares  map[string][]byte // Shamir's secret sharing for recovery
	lastBackup      int64
	mutex           sync.RWMutex
}

// EnclaveAccessLog logs access to the secure enclave
type EnclaveAccessLog struct {
	Timestamp   int64
	Operation   string
	KeyID       string
	Success     bool
	UserContext string
}

// SecureKeyMetadata contains metadata for securely stored keys
type SecureKeyMetadata struct {
	KeyID       string
	KeyType     string // "session", "group", "ephemeral", "master"
	Created     int64
	LastUsed    int64
	ExpiresAt   int64
	UserID      string
	GroupID     string
	Permissions []string
	BackupLevel string // "none", "encrypted", "distributed"
}

// SecureKeyContainer wraps encrypted key data with metadata
type SecureKeyContainer struct {
	Metadata    *SecureKeyMetadata
	EncryptedKey []byte
	IV          []byte
	AuthTag     []byte
	Salt        []byte
	Iterations  int
}

// NewSecureKeyStorage creates a new secure key storage system
func NewSecureKeyStorage(masterPassword string, storage *StorageManager) (*SecureKeyStorage, error) {
	// Generate cryptographically secure salt
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("failed to generate salt: %w", err)
	}

	// Use PBKDF2 with SHA-256 for key derivation
	iterations := 600000 // NIST recommended minimum as of 2023
	masterKey := pbkdf2.Key([]byte(masterPassword), salt, iterations, 32, sha256.New)

	// Initialize secure enclave
	enclave, err := NewSecureEnclave()
	if err != nil {
		return nil, fmt.Errorf("failed to initialize secure enclave: %w", err)
	}

	// Initialize backup manager
	backup := NewKeyBackupManager()

	// Initialize audit logger
	auditLogger := NewSecurityAuditLogger()

	sks := &SecureKeyStorage{
		masterKey:   masterKey,
		salt:        salt,
		iterations:  iterations,
		enclave:     enclave,
		backup:      backup,
		storage:     storage,
		auditLogger: auditLogger,
	}

	return sks, nil
}

// StoreSecureKey stores a key with enhanced security
func (sks *SecureKeyStorage) StoreSecureKey(keyID string, keyData []byte, metadata *SecureKeyMetadata) error {
	sks.mutex.Lock()
	defer sks.mutex.Unlock()

	// Validate inputs
	if len(keyData) == 0 {
		return fmt.Errorf("key data cannot be empty")
	}
	if metadata == nil {
		return fmt.Errorf("metadata cannot be nil")
	}

	// Set default metadata values
	if metadata.Created == 0 {
		metadata.Created = time.Now().Unix()
	}
	metadata.LastUsed = time.Now().Unix()
	metadata.KeyID = keyID

	// Generate unique IV for this key
	iv := make([]byte, 12) // AES-GCM standard IV size
	if _, err := rand.Read(iv); err != nil {
		return fmt.Errorf("failed to generate IV: %w", err)
	}

	// Generate unique salt for this key
	keySalt := make([]byte, 16)
	if _, err := rand.Read(keySalt); err != nil {
		return fmt.Errorf("failed to generate key salt: %w", err)
	}

	// Derive key-specific encryption key
	encryptionKey := pbkdf2.Key(sks.masterKey, keySalt, sks.iterations/2, 32, sha256.New)

	// Encrypt key data using AES-GCM
	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		return fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("failed to create GCM: %w", err)
	}

	// Serialize metadata as additional authenticated data
	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("failed to serialize metadata: %w", err)
	}

	// Encrypt with metadata as AAD
	encryptedKey := gcm.Seal(nil, iv, keyData, metadataBytes)

	// Create secure container
	container := &SecureKeyContainer{
		Metadata:    metadata,
		EncryptedKey: encryptedKey,
		IV:          iv,
		AuthTag:     encryptedKey[len(encryptedKey)-gcm.Overhead():],
		Salt:        keySalt,
		Iterations:  sks.iterations / 2,
	}

	// Store in secure enclave if enabled
	if sks.enclave.enabled {
		err = sks.enclave.SealKey(keyID, keyData, metadata.UserID)
		if err != nil {
			sks.auditLogger.LogKeyOperation("enclave_store_failed", keyID, metadata.UserID, false, err.Error())
		} else {
			sks.auditLogger.LogKeyOperation("enclave_store_success", keyID, metadata.UserID, true, "")
		}
	}

	// Serialize container
	containerData, err := json.Marshal(container)
	if err != nil {
		return fmt.Errorf("failed to serialize container: %w", err)
	}

	// Store in primary storage
	contact := &Contact{
		UserID:    fmt.Sprintf("seckey-%s", keyID),
		PublicKey: containerData,
		Nickname:  fmt.Sprintf("Secure key: %s", metadata.KeyType),
		Added:     metadata.Created,
	}

	err = sks.storage.StoreContact(contact)
	if err != nil {
		return fmt.Errorf("failed to store key container: %w", err)
	}

	// Create backup if required
	if metadata.BackupLevel != "none" {
		err = sks.backup.CreateKeyBackup(keyID, keyData, metadata)
		if err != nil {
			sks.auditLogger.LogKeyOperation("backup_failed", keyID, metadata.UserID, false, err.Error())
		} else {
			sks.auditLogger.LogKeyOperation("backup_success", keyID, metadata.UserID, true, "")
		}
	}

	// Securely overwrite temporary encryption key
	SecureDelete(encryptionKey)

	// Log successful storage
	sks.auditLogger.LogKeyOperation("store_success", keyID, metadata.UserID, true, "")

	return nil
}

// RetrieveSecureKey retrieves and decrypts a stored key
func (sks *SecureKeyStorage) RetrieveSecureKey(keyID, userID string) ([]byte, *SecureKeyMetadata, error) {
	sks.mutex.RLock()
	defer sks.mutex.RUnlock()

	// Try secure enclave first
	if sks.enclave.enabled {
		keyData, err := sks.enclave.UnsealKey(keyID, userID)
		if err == nil {
			// Retrieve metadata from primary storage
			container, err := sks.getKeyContainer(keyID)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to get metadata: %w", err)
			}
			
			// Update last used
			container.Metadata.LastUsed = time.Now().Unix()
			sks.updateKeyMetadata(keyID, container.Metadata)
			
			sks.auditLogger.LogKeyOperation("enclave_retrieve_success", keyID, userID, true, "")
			return keyData, container.Metadata, nil
		}
		sks.auditLogger.LogKeyOperation("enclave_retrieve_failed", keyID, userID, false, err.Error())
	}

	// Retrieve from primary storage
	container, err := sks.getKeyContainer(keyID)
	if err != nil {
		sks.auditLogger.LogKeyOperation("retrieve_failed", keyID, userID, false, err.Error())
		return nil, nil, err
	}

	// Verify user permissions
	if container.Metadata.UserID != "" && container.Metadata.UserID != userID {
		sks.auditLogger.LogKeyOperation("retrieve_unauthorized", keyID, userID, false, "User not authorized")
		return nil, nil, fmt.Errorf("unauthorized access")
	}

	// Check expiration
	if container.Metadata.ExpiresAt > 0 && time.Now().Unix() > container.Metadata.ExpiresAt {
		sks.auditLogger.LogKeyOperation("retrieve_expired", keyID, userID, false, "Key expired")
		return nil, nil, fmt.Errorf("key expired")
	}

	// Derive decryption key
	encryptionKey := pbkdf2.Key(sks.masterKey, container.Salt, container.Iterations, 32, sha256.New)

	// Decrypt key data
	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		SecureDelete(encryptionKey)
		return nil, nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		SecureDelete(encryptionKey)
		return nil, nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	// Serialize metadata for AAD verification
	metadataBytes, err := json.Marshal(container.Metadata)
	if err != nil {
		SecureDelete(encryptionKey)
		return nil, nil, fmt.Errorf("failed to serialize metadata: %w", err)
	}

	// Decrypt with AAD verification
	keyData, err := gcm.Open(nil, container.IV, container.EncryptedKey, metadataBytes)
	if err != nil {
		SecureDelete(encryptionKey)
		sks.auditLogger.LogKeyOperation("decrypt_failed", keyID, userID, false, err.Error())
		return nil, nil, fmt.Errorf("failed to decrypt key: %w", err)
	}

	// Update last used time
	container.Metadata.LastUsed = time.Now().Unix()
	sks.updateKeyMetadata(keyID, container.Metadata)

	// Securely delete temporary encryption key
	SecureDelete(encryptionKey)

	sks.auditLogger.LogKeyOperation("retrieve_success", keyID, userID, true, "")
	return keyData, container.Metadata, nil
}

// DeleteSecureKey securely deletes a key
func (sks *SecureKeyStorage) DeleteSecureKey(keyID, userID string) error {
	sks.mutex.Lock()
	defer sks.mutex.Unlock()

	// Verify user authorization
	container, err := sks.getKeyContainer(keyID)
	if err != nil {
		return err
	}

	if container.Metadata.UserID != "" && container.Metadata.UserID != userID {
		sks.auditLogger.LogKeyOperation("delete_unauthorized", keyID, userID, false, "User not authorized")
		return fmt.Errorf("unauthorized access")
	}

	// Delete from secure enclave
	if sks.enclave.enabled {
		err = sks.enclave.DeleteKey(keyID, userID)
		if err != nil {
			sks.auditLogger.LogKeyOperation("enclave_delete_failed", keyID, userID, false, err.Error())
		}
	}

	// Delete from primary storage
	// Note: This is simplified - real implementation would have proper deletion
	// For now, we're just logging the deletion

	// Delete backups
	err = sks.backup.DeleteKeyBackup(keyID)
	if err != nil {
		sks.auditLogger.LogKeyOperation("backup_delete_failed", keyID, userID, false, err.Error())
	}

	sks.auditLogger.LogKeyOperation("delete_success", keyID, userID, true, "")
	return nil
}

// Helper methods

// getKeyContainer retrieves a key container from storage
func (sks *SecureKeyStorage) getKeyContainer(keyID string) (*SecureKeyContainer, error) {
	contact, err := sks.storage.GetContact(fmt.Sprintf("seckey-%s", keyID))
	if err != nil {
		return nil, fmt.Errorf("key not found: %w", err)
	}

	var container SecureKeyContainer
	err = json.Unmarshal(contact.PublicKey, &container)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize container: %w", err)
	}

	return &container, nil
}

// updateKeyMetadata updates key metadata
func (sks *SecureKeyStorage) updateKeyMetadata(keyID string, metadata *SecureKeyMetadata) error {
	// This would update the metadata in storage
	// Simplified implementation for demonstration
	return nil
}

// Secure Enclave implementation

// NewSecureEnclave creates a new secure enclave simulator
func NewSecureEnclave() (*SecureEnclave, error) {
	attestationKey := make([]byte, 32)
	rand.Read(attestationKey)

	return &SecureEnclave{
		attestationKey: attestationKey,
		sealedStorage:  make(map[string][]byte),
		accessLog:      make([]EnclaveAccessLog, 0),
		enabled:        true, // Enable by default for demonstration
	}, nil
}

// SealKey seals a key in the secure enclave
func (se *SecureEnclave) SealKey(keyID string, keyData []byte, userContext string) error {
	se.mutex.Lock()
	defer se.mutex.Unlock()

	// Simulate hardware-based encryption
	sealedKey := make([]byte, len(keyData))
	copy(sealedKey, keyData)
	
	// XOR with attestation key (simplified sealing)
	for i := range sealedKey {
		sealedKey[i] ^= se.attestationKey[i%len(se.attestationKey)]
	}

	se.sealedStorage[keyID] = sealedKey

	// Log access
	se.accessLog = append(se.accessLog, EnclaveAccessLog{
		Timestamp:   time.Now().Unix(),
		Operation:   "seal",
		KeyID:       keyID,
		Success:     true,
		UserContext: userContext,
	})

	return nil
}

// UnsealKey unseals a key from the secure enclave
func (se *SecureEnclave) UnsealKey(keyID, userContext string) ([]byte, error) {
	se.mutex.RLock()
	defer se.mutex.RUnlock()

	sealedKey, exists := se.sealedStorage[keyID]
	if !exists {
		se.logAccess("unseal", keyID, userContext, false)
		return nil, fmt.Errorf("key not found in enclave")
	}

	// Simulate hardware-based decryption
	keyData := make([]byte, len(sealedKey))
	copy(keyData, sealedKey)
	
	// XOR with attestation key (simplified unsealing)
	for i := range keyData {
		keyData[i] ^= se.attestationKey[i%len(se.attestationKey)]
	}

	se.logAccess("unseal", keyID, userContext, true)
	return keyData, nil
}

// DeleteKey deletes a key from the secure enclave
func (se *SecureEnclave) DeleteKey(keyID, userContext string) error {
	se.mutex.Lock()
	defer se.mutex.Unlock()

	if _, exists := se.sealedStorage[keyID]; !exists {
		se.logAccess("delete", keyID, userContext, false)
		return fmt.Errorf("key not found")
	}

	// Securely overwrite before deletion
	if sealedKey, exists := se.sealedStorage[keyID]; exists {
		SecureDelete(sealedKey)
		delete(se.sealedStorage, keyID)
	}

	se.logAccess("delete", keyID, userContext, true)
	return nil
}

// logAccess logs enclave access
func (se *SecureEnclave) logAccess(operation, keyID, userContext string, success bool) {
	se.accessLog = append(se.accessLog, EnclaveAccessLog{
		Timestamp:   time.Now().Unix(),
		Operation:   operation,
		KeyID:       keyID,
		Success:     success,
		UserContext: userContext,
	})
}

// Key Backup Manager implementation

// NewKeyBackupManager creates a new key backup manager
func NewKeyBackupManager() *KeyBackupManager {
	backupKey := make([]byte, 32)
	rand.Read(backupKey)

	return &KeyBackupManager{
		backupKey:       backupKey,
		backupLocations: []string{"local", "distributed"},
		recoveryShares:  make(map[string][]byte),
	}
}

// CreateKeyBackup creates a backup of a key
func (kbm *KeyBackupManager) CreateKeyBackup(keyID string, keyData []byte, metadata *SecureKeyMetadata) error {
	kbm.mutex.Lock()
	defer kbm.mutex.Unlock()

	// Encrypt key data with backup key
	block, err := aes.NewCipher(kbm.backupKey)
	if err != nil {
		return err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	iv := make([]byte, gcm.NonceSize())
	rand.Read(iv)

	encryptedBackup := gcm.Seal(nil, iv, keyData, []byte(keyID))
	
	// Store backup (simplified - in practice would use proper backup storage)
	kbm.recoveryShares[keyID] = append(iv, encryptedBackup...)
	kbm.lastBackup = time.Now().Unix()

	return nil
}

// DeleteKeyBackup deletes a key backup
func (kbm *KeyBackupManager) DeleteKeyBackup(keyID string) error {
	kbm.mutex.Lock()
	defer kbm.mutex.Unlock()

	if backup, exists := kbm.recoveryShares[keyID]; exists {
		SecureDelete(backup)
		delete(kbm.recoveryShares, keyID)
	}

	return nil
}

// Security Audit Logger

// SecurityAuditLogger logs security-related events
type SecurityAuditLogger struct {
	logs  []SecurityAuditLog
	mutex sync.RWMutex
}

// SecurityAuditLog represents a security audit log entry
type SecurityAuditLog struct {
	Timestamp int64
	Operation string
	KeyID     string
	UserID    string
	Success   bool
	Details   string
	IPAddress string
}

// NewSecurityAuditLogger creates a new security audit logger
func NewSecurityAuditLogger() *SecurityAuditLogger {
	return &SecurityAuditLogger{
		logs: make([]SecurityAuditLog, 0),
	}
}

// LogKeyOperation logs a key operation
func (sal *SecurityAuditLogger) LogKeyOperation(operation, keyID, userID string, success bool, details string) {
	sal.mutex.Lock()
	defer sal.mutex.Unlock()

	logEntry := SecurityAuditLog{
		Timestamp: time.Now().Unix(),
		Operation: operation,
		KeyID:     keyID,
		UserID:    userID,
		Success:   success,
		Details:   details,
		IPAddress: "127.0.0.1", // Simplified
	}

	sal.logs = append(sal.logs, logEntry)

	// In production, would write to secure log storage
	// For demonstration, just keep in memory
}

// GetAuditLogs returns audit logs for analysis
func (sal *SecurityAuditLogger) GetAuditLogs(limit int) []SecurityAuditLog {
	sal.mutex.RLock()
	defer sal.mutex.RUnlock()

	if limit <= 0 || limit > len(sal.logs) {
		limit = len(sal.logs)
	}

	// Return most recent logs
	start := len(sal.logs) - limit
	if start < 0 {
		start = 0
	}

	result := make([]SecurityAuditLog, limit)
	copy(result, sal.logs[start:])
	return result
}

// Key rotation and maintenance

// RotateMasterKey rotates the master encryption key
func (sks *SecureKeyStorage) RotateMasterKey(newPassword string) error {
	sks.mutex.Lock()
	defer sks.mutex.Unlock()

	// Generate new salt
	newSalt := make([]byte, 32)
	rand.Read(newSalt)

	// Derive new master key
	newMasterKey := pbkdf2.Key([]byte(newPassword), newSalt, sks.iterations, 32, sha256.New)

	// This would re-encrypt all keys with the new master key
	// Implementation simplified for demonstration
	
	// Update master key and salt
	SecureDelete(sks.masterKey)
	sks.masterKey = newMasterKey
	sks.salt = newSalt

	sks.auditLogger.LogKeyOperation("master_key_rotation", "master", "", true, "Master key rotated")

	return nil
}

// CleanupExpiredKeys removes expired keys
func (sks *SecureKeyStorage) CleanupExpiredKeys() error {
	sks.mutex.Lock()
	defer sks.mutex.Unlock()

	// This would scan all keys and remove expired ones
	// Implementation simplified for demonstration
	
	deletedCount := 0

	// In practice, would iterate through all stored keys
	// and delete those past their expiration time

	sks.auditLogger.LogKeyOperation("cleanup_expired", "", "", true, 
		fmt.Sprintf("Cleaned up %d expired keys", deletedCount))

	return nil
}
