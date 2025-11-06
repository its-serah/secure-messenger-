package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// StorageManager handles encrypted local storage
type StorageManager struct {
	db         *sql.DB
	masterKey  []byte // AES key for local encryption
	gcm        cipher.AEAD
}

// Contact represents a stored contact
type Contact struct {
	UserID    string `json:"user_id"`
	PublicKey []byte `json:"public_key"`
	Nickname  string `json:"nickname"`
	Added     int64  `json:"added"`
}

// StoredMessage represents an encrypted message in storage
type StoredMessage struct {
	ID          int64  `json:"id"`
	FromUser    string `json:"from_user"`
	ToUser      string `json:"to_user"`
	Ciphertext  []byte `json:"ciphertext"`
	Nonce       []byte `json:"nonce"`
	AuthTag     []byte `json:"auth_tag"`
	Timestamp   int64  `json:"timestamp"`
	SessionHash []byte `json:"session_hash"` // Hash of the session key used
	// DEMO PURPOSE ONLY: Store plaintext temporarily for client demo
	// In production, this should NEVER be stored for security reasons
	DemoPlaintext string `json:"demo_plaintext,omitempty"` // For demo - shows ephemeral messages
	IsEphemeral   bool   `json:"is_ephemeral,omitempty"`   // Track if message used ephemeral keys
}

// StoredSessionKey represents an encrypted session key in storage
type StoredSessionKey struct {
	UserPair    string `json:"user_pair"`    // "userA:userB"
	KeyData     []byte `json:"key_data"`     // Encrypted session key
	KeyHash     []byte `json:"key_hash"`     // Verification hash
	Created     int64  `json:"created"`
	LastUsed    int64  `json:"last_used"`
	IsEphemeral bool   `json:"is_ephemeral"`
}

// NewStorageManager creates a new encrypted storage manager
func NewStorageManager(dbPath string, masterPassword string) (*StorageManager, error) {
	// Derive master key from password
	masterKey := sha256.Sum256([]byte(masterPassword))
	
	// Create AES-GCM cipher for local encryption
	block, err := aes.NewCipher(masterKey[:])
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}
	
	// Open database
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}
	
	sm := &StorageManager{
		db:        db,
		masterKey: masterKey[:],
		gcm:       gcm,
	}
	
	// Initialize schema
	if err := sm.initSchema(); err != nil {
		return nil, fmt.Errorf("failed to initialize schema: %w", err)
	}
	
	return sm, nil
}

// initSchema creates the database tables
func (sm *StorageManager) initSchema() error {
	schema := `
	CREATE TABLE IF NOT EXISTS contacts (
		user_id TEXT PRIMARY KEY,
		encrypted_data BLOB NOT NULL,
		nonce BLOB NOT NULL,
		created_at INTEGER NOT NULL
	);
	
	CREATE TABLE IF NOT EXISTS messages (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		from_user TEXT NOT NULL,
		to_user TEXT NOT NULL,
		encrypted_data BLOB NOT NULL,
		nonce BLOB NOT NULL,
		created_at INTEGER NOT NULL
	);
	
	CREATE TABLE IF NOT EXISTS session_keys (
		user_pair TEXT PRIMARY KEY,
		encrypted_data BLOB NOT NULL,
		nonce BLOB NOT NULL,
		created_at INTEGER NOT NULL,
		last_used INTEGER NOT NULL
	);
	
	CREATE INDEX IF NOT EXISTS idx_messages_users ON messages(from_user, to_user);
	CREATE INDEX IF NOT EXISTS idx_messages_time ON messages(created_at);
	`
	
	_, err := sm.db.Exec(schema)
	return err
}

// encryptData encrypts data with the master key
func (sm *StorageManager) encryptData(data []byte) ([]byte, []byte, error) {
	nonce := make([]byte, sm.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	
	ciphertext := sm.gcm.Seal(nil, nonce, data, nil)
	return ciphertext, nonce, nil
}

// decryptData decrypts data with the master key
func (sm *StorageManager) decryptData(ciphertext, nonce []byte) ([]byte, error) {
	return sm.gcm.Open(nil, nonce, ciphertext, nil)
}

// StoreContact stores a contact with encrypted data
func (sm *StorageManager) StoreContact(contact *Contact) error {
	// Serialize contact data
	data, err := json.Marshal(contact)
	if err != nil {
		return fmt.Errorf("failed to marshal contact: %w", err)
	}
	
	// Encrypt contact data
	ciphertext, nonce, err := sm.encryptData(data)
	if err != nil {
		return fmt.Errorf("failed to encrypt contact: %w", err)
	}
	
	// Store in database
	_, err = sm.db.Exec(`
		INSERT OR REPLACE INTO contacts (user_id, encrypted_data, nonce, created_at)
		VALUES (?, ?, ?, ?)
	`, contact.UserID, ciphertext, nonce, time.Now().Unix())
	
	return err
}

// GetContact retrieves and decrypts a contact
func (sm *StorageManager) GetContact(userID string) (*Contact, error) {
	var ciphertext, nonce []byte
	
	err := sm.db.QueryRow(`
		SELECT encrypted_data, nonce FROM contacts WHERE user_id = ?
	`, userID).Scan(&ciphertext, &nonce)
	
	if err != nil {
		return nil, err
	}
	
	// Decrypt contact data
	data, err := sm.decryptData(ciphertext, nonce)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt contact: %w", err)
	}
	
	var contact Contact
	if err := json.Unmarshal(data, &contact); err != nil {
		return nil, fmt.Errorf("failed to unmarshal contact: %w", err)
	}
	
	return &contact, nil
}

// ListContacts returns all contacts
func (sm *StorageManager) ListContacts() ([]*Contact, error) {
	rows, err := sm.db.Query(`SELECT user_id, encrypted_data, nonce FROM contacts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	
	var contacts []*Contact
	for rows.Next() {
		var userID string
		var ciphertext, nonce []byte
		
		if err := rows.Scan(&userID, &ciphertext, &nonce); err != nil {
			continue // Skip corrupted entries
		}
		
		data, err := sm.decryptData(ciphertext, nonce)
		if err != nil {
			continue // Skip corrupted entries
		}
		
		var contact Contact
		if err := json.Unmarshal(data, &contact); err != nil {
			continue // Skip corrupted entries
		}
		
		contacts = append(contacts, &contact)
	}
	
	return contacts, nil
}

// StoreMessage stores an encrypted message
func (sm *StorageManager) StoreMessage(msg *StoredMessage) error {
	// Serialize message data
	data, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("failed to marshal message: %w", err)
	}
	
	// Encrypt message data
	ciphertext, nonce, err := sm.encryptData(data)
	if err != nil {
		return fmt.Errorf("failed to encrypt message: %w", err)
	}
	
	// Store in database
	result, err := sm.db.Exec(`
		INSERT INTO messages (from_user, to_user, encrypted_data, nonce, created_at)
		VALUES (?, ?, ?, ?, ?)
	`, msg.FromUser, msg.ToUser, ciphertext, nonce, msg.Timestamp)
	
	if err != nil {
		return err
	}
	
	// Get the inserted ID
	id, err := result.LastInsertId()
	if err != nil {
		return err
	}
	
	msg.ID = id
	return nil
}

// GetMessages retrieves messages between two users
func (sm *StorageManager) GetMessages(userA, userB string, limit int) ([]*StoredMessage, error) {
	rows, err := sm.db.Query(`
		SELECT id, from_user, to_user, encrypted_data, nonce, created_at 
		FROM messages 
		WHERE (from_user = ? AND to_user = ?) OR (from_user = ? AND to_user = ?)
		ORDER BY created_at DESC
		LIMIT ?
	`, userA, userB, userB, userA, limit)
	
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	
	var messages []*StoredMessage
	for rows.Next() {
		var id, timestamp int64
		var fromUser, toUser string
		var ciphertext, nonce []byte
		
		if err := rows.Scan(&id, &fromUser, &toUser, &ciphertext, &nonce, &timestamp); err != nil {
			continue // Skip corrupted entries
		}
		
		data, err := sm.decryptData(ciphertext, nonce)
		if err != nil {
			continue // Skip corrupted entries
		}
		
		var msg StoredMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			continue // Skip corrupted entries
		}
		
		msg.ID = id
		messages = append(messages, &msg)
	}
	
	return messages, nil
}

// StoreSessionKey stores an encrypted session key
func (sm *StorageManager) StoreSessionKey(sessionKey *StoredSessionKey) error {
	// Serialize session key data
	data, err := json.Marshal(sessionKey)
	if err != nil {
		return fmt.Errorf("failed to marshal session key: %w", err)
	}
	
	// Encrypt session key data
	ciphertext, nonce, err := sm.encryptData(data)
	if err != nil {
		return fmt.Errorf("failed to encrypt session key: %w", err)
	}
	
	// Store in database
	_, err = sm.db.Exec(`
		INSERT OR REPLACE INTO session_keys (user_pair, encrypted_data, nonce, created_at, last_used)
		VALUES (?, ?, ?, ?, ?)
	`, sessionKey.UserPair, ciphertext, nonce, sessionKey.Created, sessionKey.LastUsed)
	
	return err
}

// GetSessionKey retrieves and decrypts a session key
func (sm *StorageManager) GetSessionKey(userPair string) (*StoredSessionKey, error) {
	var ciphertext, nonce []byte
	
	err := sm.db.QueryRow(`
		SELECT encrypted_data, nonce FROM session_keys WHERE user_pair = ?
	`, userPair).Scan(&ciphertext, &nonce)
	
	if err != nil {
		return nil, err
	}
	
	// Decrypt session key data
	data, err := sm.decryptData(ciphertext, nonce)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt session key: %w", err)
	}
	
	var sessionKey StoredSessionKey
	if err := json.Unmarshal(data, &sessionKey); err != nil {
		return nil, fmt.Errorf("failed to unmarshal session key: %w", err)
	}
	
	return &sessionKey, nil
}

// DeleteExpiredEphemeralKeys removes ephemeral keys older than specified duration
func (sm *StorageManager) DeleteExpiredEphemeralKeys(maxAge int64) error {
	cutoff := time.Now().Unix() - maxAge
	
	rows, err := sm.db.Query(`
		SELECT user_pair, encrypted_data, nonce FROM session_keys 
		WHERE last_used < ?
	`, cutoff)
	if err != nil {
		return err
	}
	defer rows.Close()
	
	var expiredKeys []string
	for rows.Next() {
		var userPair string
		var ciphertext, nonce []byte
		
		if err := rows.Scan(&userPair, &ciphertext, &nonce); err != nil {
			continue
		}
		
		// Decrypt to check if ephemeral
		data, err := sm.decryptData(ciphertext, nonce)
		if err != nil {
			continue
		}
		
		var sessionKey StoredSessionKey
		if err := json.Unmarshal(data, &sessionKey); err != nil {
			continue
		}
		
		if sessionKey.IsEphemeral {
			expiredKeys = append(expiredKeys, userPair)
		}
	}
	
	// Delete expired ephemeral keys
	for _, userPair := range expiredKeys {
		_, err := sm.db.Exec(`DELETE FROM session_keys WHERE user_pair = ?`, userPair)
		if err != nil {
			return err
		}
	}
	
	return nil
}

// Close closes the database connection
func (sm *StorageManager) Close() error {
	return sm.db.Close()
}

// ExportPublicKey exports a public key as base64
func ExportPublicKeyB64(pubKey []byte) string {
	return base64.StdEncoding.EncodeToString(pubKey)
}

// ImportPublicKey imports a public key from base64
func ImportPublicKeyB64(pubKeyB64 string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(pubKeyB64)
}
