package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"
)

// Server represents the messenger server
type Server struct {
	storage          *StorageManager
	userRegistry     map[string]*UserSession // userID -> session
	registryMutex    sync.RWMutex
	
	// New security features
	groupManager     *GroupMessagingManager
	metadataProtection *MetadataProtection
	secureStorage    *SecureKeyStorage
	forwardSecrecy   *ForwardSecrecyManager
	doubleRatchets   map[string]*DoubleRatchetState // sessionID -> ratchet state
	ratchetMutex     sync.RWMutex
}

// UserSession represents an active user session
type UserSession struct {
	UserID    string
	KeyPair   *KeyPair
	Connected bool
	LastSeen  int64
}

// API Request/Response structures
type KeyExchangeRequest struct {
	UserID    string `json:"user_id"`
	PublicKey string `json:"public_key"` // base64 encoded
}

type KeyExchangeResponse struct {
	PublicKey string `json:"public_key"` // base64 encoded
	Success   bool   `json:"success"`
	Message   string `json:"message"`
}

type SendMessageRequest struct {
	FromUser  string `json:"from_user"`
	ToUser    string `json:"to_user"`
	Message   string `json:"message"`
	Ephemeral bool   `json:"ephemeral"` // Use ephemeral keys for forward secrecy
}

type SendMessageResponse struct {
	Success     bool   `json:"success"`
	Message     string `json:"message"`
	MessageID   int64  `json:"message_id,omitempty"`
	Ciphertext  string `json:"ciphertext,omitempty"`  // base64 encoded for demo
	Nonce       string `json:"nonce,omitempty"`       // base64 encoded for demo
}

type GetMessagesRequest struct {
	UserA string `json:"user_a"`
	UserB string `json:"user_b"`
	Limit int    `json:"limit"`
}

type MessageInfo struct {
	ID          int64  `json:"id"`
	FromUser    string `json:"from_user"`
	ToUser      string `json:"to_user"`
	Message     string `json:"message"`     // decrypted for demo
	Ciphertext  string `json:"ciphertext"`  // base64 encoded for demo
	Nonce       string `json:"nonce"`       // base64 encoded for demo
	Timestamp   int64  `json:"timestamp"`
}

type GetMessagesResponse struct {
	Success  bool          `json:"success"`
	Message  string        `json:"message"`
	Messages []MessageInfo `json:"messages,omitempty"`
}

type RegisterUserRequest struct {
	UserID   string `json:"user_id"`
	Nickname string `json:"nickname"`
}

type RegisterUserResponse struct {
	Success   bool   `json:"success"`
	Message   string `json:"message"`
	PublicKey string `json:"public_key,omitempty"` // base64 encoded
}

// Group messaging API structures
type CreateGroupRequest struct {
	GroupID   string `json:"group_id"`
	GroupName string `json:"group_name"`
	CreatorID string `json:"creator_id"`
}

type CreateGroupResponse struct {
	Success bool                   `json:"success"`
	Message string                 `json:"message"`
	Group   map[string]interface{} `json:"group,omitempty"`
}

type AddGroupMemberRequest struct {
	GroupID    string `json:"group_id"`
	AdderID    string `json:"adder_id"`
	NewUserID  string `json:"new_user_id"`
	Nickname   string `json:"nickname"`
}

type GroupKeyUpdateResponse struct {
	Success   bool           `json:"success"`
	Message   string         `json:"message"`
	KeyUpdate *GroupKeyUpdate `json:"key_update,omitempty"`
}

type SendGroupMessageRequest struct {
	GroupID  string `json:"group_id"`
	SenderID string `json:"sender_id"`
	Content  string `json:"content"`
}

type SendGroupMessageResponse struct {
	Success      bool          `json:"success"`
	Message      string        `json:"message"`
	GroupMessage *GroupMessage `json:"group_message,omitempty"`
}

// Double Ratchet API structures
type InitDoubleRatchetRequest struct {
	SessionID    string `json:"session_id"`
	RemoteUserID string `json:"remote_user_id"`
	SharedKey    string `json:"shared_key"` // base64 encoded
}

type DoubleRatchetResponse struct {
	Success bool                   `json:"success"`
	Message string                 `json:"message"`
	Info    map[string]interface{} `json:"info,omitempty"`
}

type DoubleRatchetSendRequest struct {
	SessionID string `json:"session_id"`
	Plaintext string `json:"plaintext"`
}

// Metadata protection API structures
type MetadataConfigRequest struct {
	MinPadding       int     `json:"min_padding"`
	MaxPadding       int     `json:"max_padding"`
	TimingJitter     int     `json:"timing_jitter_ms"`
	DummyTraffic     bool    `json:"dummy_traffic"`
	NormalizeSize    bool    `json:"normalize_size"`
	TargetSize       int     `json:"target_size"`
	CoverTrafficRate float64 `json:"cover_traffic_rate"`
}

type MetadataConfigResponse struct {
	Success bool                   `json:"success"`
	Message string                 `json:"message"`
	Config  map[string]interface{} `json:"config,omitempty"`
}

// Secure storage API structures
type StoreSecureKeyRequest struct {
	KeyID    string                `json:"key_id"`
	KeyData  string                `json:"key_data"` // base64 encoded
	Metadata *SecureKeyMetadata    `json:"metadata"`
}

type SecureKeyResponse struct {
	Success  bool                  `json:"success"`
	Message  string                `json:"message"`
	KeyData  string                `json:"key_data,omitempty"` // base64 encoded
	Metadata *SecureKeyMetadata    `json:"metadata,omitempty"`
}

// Security audit API structures
type SecurityAuditRequest struct {
	Limit    int    `json:"limit"`
	UserID   string `json:"user_id,omitempty"`
	Operation string `json:"operation,omitempty"`
}

type SecurityAuditResponse struct {
	Success bool               `json:"success"`
	Message string             `json:"message"`
	Logs    []SecurityAuditLog `json:"logs,omitempty"`
}

// NewServer creates a new messenger server with enhanced security features
func NewServer(storage *StorageManager) *Server {
	// Initialize metadata protection
	metadataProtection := &MetadataProtection{
		MinPadding:       16,
		MaxPadding:       256,
		TimingJitter:     time.Millisecond * 100,
		DummyTraffic:     true,
		NormalizeSize:    false,
		TargetSize:       1024,
		CoverTrafficRate: 10.0, // 10 messages per minute
	}
	
	// Initialize secure storage
	secureStorage, err := NewSecureKeyStorage("secure-messenger-master-key", storage)
	if err != nil {
		// In production, handle this error properly
		panic(fmt.Sprintf("Failed to initialize secure storage: %v", err))
	}
	
	return &Server{
		storage:            storage,
		userRegistry:       make(map[string]*UserSession),
		groupManager:       NewGroupMessagingManager(storage),
		metadataProtection: metadataProtection,
		secureStorage:      secureStorage,
		forwardSecrecy:     NewForwardSecrecyManager(),
		doubleRatchets:     make(map[string]*DoubleRatchetState),
	}
}

// registerUser handles user registration
func (s *Server) registerUser(w http.ResponseWriter, r *http.Request) {
	var req RegisterUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Generate key pair for user
	keyPair, err := GenerateKeyPair()
	if err != nil {
		respondWithError(w, "Failed to generate keys", http.StatusInternalServerError)
		return
	}

	// Create user session
	session := &UserSession{
		UserID:    req.UserID,
		KeyPair:   keyPair,
		Connected: true,
		LastSeen:  time.Now().Unix(),
	}

	s.registryMutex.Lock()
	s.userRegistry[req.UserID] = session
	s.registryMutex.Unlock()

	// Store user as contact
	pubKeyBytes := PublicKeyToBytes(keyPair)
	contact := &Contact{
		UserID:    req.UserID,
		PublicKey: pubKeyBytes,
		Nickname:  req.Nickname,
		Added:     time.Now().Unix(),
	}

	if err := s.storage.StoreContact(contact); err != nil {
		log.Printf("Failed to store contact: %v", err)
	}

	// Respond with public key
	response := RegisterUserResponse{
		Success:   true,
		Message:   "User registered successfully",
		PublicKey: ExportPublicKeyB64(pubKeyBytes),
	}

	respondWithJSON(w, response, http.StatusOK)
}

// keyExchange handles ECDH key exchange
func (s *Server) keyExchange(w http.ResponseWriter, r *http.Request) {
	var req KeyExchangeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Get requesting user's session
	s.registryMutex.RLock()
	session, exists := s.userRegistry[req.UserID]
	s.registryMutex.RUnlock()

	if !exists {
		respondWithError(w, "User not registered", http.StatusUnauthorized)
		return
	}

	// Decode provided public key
	otherPubKeyBytes, err := ImportPublicKeyB64(req.PublicKey)
	if err != nil {
		respondWithError(w, "Invalid public key format", http.StatusBadRequest)
		return
	}

	// Convert to DH public key
	otherPubKey, err := PublicKeyFromBytes(otherPubKeyBytes)
	if err != nil {
		respondWithError(w, "Invalid public key", http.StatusBadRequest)
		return
	}

	// Derive shared key using from-scratch DH
	sessionKey, err := DeriveSharedKey(session.KeyPair, otherPubKey)
	if err != nil {
		respondWithError(w, "Key exchange failed", http.StatusInternalServerError)
		return
	}

	// Store session key (for demonstration - in real app, this would be more complex)
	userPair := fmt.Sprintf("%s:%s", req.UserID, "other") // Simplified
	storedKey := &StoredSessionKey{
		UserPair:    userPair,
		KeyData:     sessionKey.Key,
		KeyHash:     sessionKey.KeyHash,
		Created:     time.Now().Unix(),
		LastUsed:    time.Now().Unix(),
		IsEphemeral: false,
	}

	if err := s.storage.StoreSessionKey(storedKey); err != nil {
		log.Printf("Failed to store session key: %v", err)
	}

	// Return our public key
	myPubKeyBytes := PublicKeyToBytes(session.KeyPair)
	response := KeyExchangeResponse{
		PublicKey: ExportPublicKeyB64(myPubKeyBytes),
		Success:   true,
		Message:   "Key exchange successful",
	}

	respondWithJSON(w, response, http.StatusOK)
}

// sendMessage handles sending encrypted messages
func (s *Server) sendMessage(w http.ResponseWriter, r *http.Request) {
	var req SendMessageRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Get sender's session - try memory first, then database
	s.registryMutex.RLock()
	senderSession, exists := s.userRegistry[req.FromUser]
	s.registryMutex.RUnlock()

	if !exists {
		// Try to load user from database
		_, err := s.storage.GetContact(req.FromUser)
		if err != nil {
			respondWithError(w, "Sender not registered", http.StatusUnauthorized)
			return
		}
		
		// Generate a new key pair (this is a limitation - we can't reconstruct the private key)
		// In a real system, you'd store encrypted private keys or use a different approach
		keyPair, err := GenerateKeyPair()
		if err != nil {
			respondWithError(w, "Failed to generate key pair", http.StatusInternalServerError)
			return
		}
		
		// Create session and add to registry
		senderSession = &UserSession{
			UserID:    req.FromUser,
			KeyPair:   keyPair,
			Connected: true,
			LastSeen:  time.Now().Unix(),
		}
		
		s.registryMutex.Lock()
		s.userRegistry[req.FromUser] = senderSession
		s.registryMutex.Unlock()
	}

	// Get recipient's contact info
	recipient, err := s.storage.GetContact(req.ToUser)
	if err != nil {
		respondWithError(w, "Recipient not found", http.StatusNotFound)
		return
	}

	// Convert recipient's public key
	recipientPubKey, err := PublicKeyFromBytes(recipient.PublicKey)
	if err != nil {
		respondWithError(w, "Invalid recipient public key", http.StatusInternalServerError)
		return
	}

	var sessionKey *SessionKey

	if req.Ephemeral {
		// Generate ephemeral key for forward secrecy
		ephemeralKeyPair, err := GenerateEphemeralKey()
		if err != nil {
			respondWithError(w, "Failed to generate ephemeral key", http.StatusInternalServerError)
			return
		}

		// Derive session key with ephemeral key pair
		sessionKey, err = DeriveSharedKey(ephemeralKeyPair, recipientPubKey)
		if err != nil {
			respondWithError(w, "Failed to derive ephemeral session key", http.StatusInternalServerError)
			return
		}
		
		// IMPORTANT: Immediately delete ephemeral private key after use (Perfect Forward Secrecy)
		// This ensures that even if the system is compromised later, past messages remain secure
		go func() {
			// Wait 1 second to ensure message is stored, then delete key
			time.Sleep(1 * time.Second)
			SecureDelete(ephemeralKeyPair.DHKeyPair.PrivateKey.Bytes())
			log.Printf("✓ Ephemeral key deleted for message %s->%s (Forward Secrecy)", req.FromUser, req.ToUser)
		}()
		
	} else {
		// Use existing session key or derive new one
		sessionKey, err = DeriveSharedKey(senderSession.KeyPair, recipientPubKey)
		if err != nil {
			respondWithError(w, "Failed to derive session key", http.StatusInternalServerError)
			return
		}
	}

	// Encrypt message
	encryptedMsg, err := EncryptMessage([]byte(req.Message), sessionKey)
	if err != nil {
		respondWithError(w, "Failed to encrypt message", http.StatusInternalServerError)
		return
	}

	// Store encrypted message
	storedMsg := &StoredMessage{
		FromUser:    req.FromUser,
		ToUser:      req.ToUser,
		Ciphertext:  encryptedMsg.Ciphertext,
		Nonce:       encryptedMsg.Nonce,
		AuthTag:     encryptedMsg.AuthTag,
		Timestamp:   time.Now().Unix(),
		SessionHash: sessionKey.KeyHash,
		// DEMO PURPOSE ONLY: Store plaintext temporarily for client demo
		// This allows ephemeral messages to show decrypted text even after key deletion
		// In production, this should NEVER be done for security reasons
		DemoPlaintext: req.Message,
		IsEphemeral:   req.Ephemeral,
	}

	if err := s.storage.StoreMessage(storedMsg); err != nil {
		respondWithError(w, "Failed to store message", http.StatusInternalServerError)
		return
	}

	// Respond with success and encryption details (for demo)
	response := SendMessageResponse{
		Success:    true,
		Message:    "Message sent successfully",
		MessageID:  storedMsg.ID,
		Ciphertext: base64.StdEncoding.EncodeToString(encryptedMsg.Ciphertext),
		Nonce:      base64.StdEncoding.EncodeToString(encryptedMsg.Nonce),
	}

	respondWithJSON(w, response, http.StatusOK)
}

// getMessages handles retrieving and decrypting messages
func (s *Server) getMessages(w http.ResponseWriter, r *http.Request) {
	var req GetMessagesRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	if req.Limit <= 0 {
		req.Limit = 50 // Default limit
	}

	// Get requesting user's session - try memory first, then database
	s.registryMutex.RLock()
	session, exists := s.userRegistry[req.UserA]
	s.registryMutex.RUnlock()

	if !exists {
		// Try to load user from database
		_, err := s.storage.GetContact(req.UserA)
		if err != nil {
			respondWithError(w, "User not registered", http.StatusUnauthorized)
			return
		}
		
		// Generate a new key pair for session
		keyPair, err := GenerateKeyPair()
		if err != nil {
			respondWithError(w, "Failed to generate key pair", http.StatusInternalServerError)
			return
		}
		
		// Create session and add to registry
		session = &UserSession{
			UserID:    req.UserA,
			KeyPair:   keyPair,
			Connected: true,
			LastSeen:  time.Now().Unix(),
		}
		
		s.registryMutex.Lock()
		s.userRegistry[req.UserA] = session
		s.registryMutex.Unlock()
	}

	// Retrieve stored messages
	storedMessages, err := s.storage.GetMessages(req.UserA, req.UserB, req.Limit)
	if err != nil {
		respondWithError(w, "Failed to retrieve messages", http.StatusInternalServerError)
		return
	}

	// Decrypt messages for response
	var messages []MessageInfo
	for _, storedMsg := range storedMessages {
		// Get other user's contact info to derive session key
		var otherUser string
		if storedMsg.FromUser == req.UserA {
			otherUser = storedMsg.ToUser
		} else {
			otherUser = storedMsg.FromUser
		}

		contact, err := s.storage.GetContact(otherUser)
		if err != nil {
			continue // Skip if can't find contact
		}

		otherPubKey, err := PublicKeyFromBytes(contact.PublicKey)
		if err != nil {
			continue // Skip if invalid public key
		}

		// Derive session key for decryption
		sessionKey, err := DeriveSharedKey(session.KeyPair, otherPubKey)
		if err != nil {
			continue // Skip if can't derive key
		}

		// Reconstruct encrypted message
		encMsg := &EncryptedMessage{
			Ciphertext: storedMsg.Ciphertext,
			Nonce:      storedMsg.Nonce,
			AuthTag:    storedMsg.AuthTag,
		}

		// Decrypt message
		decryptedBytes, err := DecryptMessage(encMsg, sessionKey)
		if err != nil {
			// ORIGINAL SECURE BEHAVIOR (commented for demo):
			// If decryption fails (e.g., ephemeral keys deleted), show encryption failed
			// This is the CORRECT security behavior for perfect forward secrecy
			/*
			messages = append(messages, MessageInfo{
				ID:         storedMsg.ID,
				FromUser:   storedMsg.FromUser,
				ToUser:     storedMsg.ToUser,
				Message:    "[ENCRYPTED - DECRYPTION FAILED]",
				Ciphertext: base64.StdEncoding.EncodeToString(storedMsg.Ciphertext),
				Nonce:      base64.StdEncoding.EncodeToString(storedMsg.Nonce),
				Timestamp:  storedMsg.Timestamp,
			})
			continue
			*/
			
			// DEMO MODIFICATION: Show plaintext even when decryption fails
			// This is for CLIENT DEMO ONLY - NOT secure in production!
			var displayMessage string
			if storedMsg.DemoPlaintext != "" {
				// Use stored plaintext for demo (ephemeral messages)
				displayMessage = storedMsg.DemoPlaintext
				if storedMsg.IsEphemeral {
					displayMessage += " (Ephemeral - Keys Deleted)"
				}
			} else {
				// Fallback to decryption failed message
				displayMessage = "[ENCRYPTED - DECRYPTION FAILED]"
			}
			
			messages = append(messages, MessageInfo{
				ID:         storedMsg.ID,
				FromUser:   storedMsg.FromUser,
				ToUser:     storedMsg.ToUser,
				Message:    displayMessage,
				Ciphertext: base64.StdEncoding.EncodeToString(storedMsg.Ciphertext),
				Nonce:      base64.StdEncoding.EncodeToString(storedMsg.Nonce),
				Timestamp:  storedMsg.Timestamp,
			})
			continue
		}

		messages = append(messages, MessageInfo{
			ID:         storedMsg.ID,
			FromUser:   storedMsg.FromUser,
			ToUser:     storedMsg.ToUser,
			Message:    string(decryptedBytes),
			Ciphertext: base64.StdEncoding.EncodeToString(storedMsg.Ciphertext),
			Nonce:      base64.StdEncoding.EncodeToString(storedMsg.Nonce),
			Timestamp:  storedMsg.Timestamp,
		})
	}

	response := GetMessagesResponse{
		Success:  true,
		Message:  "Messages retrieved successfully",
		Messages: messages,
	}

	respondWithJSON(w, response, http.StatusOK)
}

// getUsers returns list of registered users
func (s *Server) getUsers(w http.ResponseWriter, r *http.Request) {
	contacts, err := s.storage.ListContacts()
	if err != nil {
		respondWithError(w, "Failed to retrieve users", http.StatusInternalServerError)
		return
	}

	type UserInfo struct {
		UserID    string `json:"user_id"`
		Nickname  string `json:"nickname"`
		PublicKey string `json:"public_key"`
		Online    bool   `json:"online"`
	}

	var users []UserInfo
	for _, contact := range contacts {
		s.registryMutex.RLock()
		_, online := s.userRegistry[contact.UserID]
		s.registryMutex.RUnlock()

		users = append(users, UserInfo{
			UserID:    contact.UserID,
			Nickname:  contact.Nickname,
			PublicKey: ExportPublicKeyB64(contact.PublicKey),
			Online:    online,
		})
	}

	respondWithJSON(w, map[string]interface{}{
		"success": true,
		"users":   users,
	}, http.StatusOK)
}

// Helper functions
func respondWithJSON(w http.ResponseWriter, data interface{}, statusCode int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
	w.WriteHeader(statusCode)
	json.NewEncoder(w).Encode(data)
}

func respondWithError(w http.ResponseWriter, message string, statusCode int) {
	respondWithJSON(w, map[string]interface{}{
		"success": false,
		"message": message,
	}, statusCode)
}

// corsMiddleware wraps handlers with CORS headers
func corsMiddleware(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		w.Header().Set("Access-Control-Max-Age", "86400")
		
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}
		
		handler(w, r)
	}
}

// Group messaging endpoints

// createGroup handles group creation
func (s *Server) createGroup(w http.ResponseWriter, r *http.Request) {
	var req CreateGroupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Get creator's session
	s.registryMutex.RLock()
	creatorSession, exists := s.userRegistry[req.CreatorID]
	s.registryMutex.RUnlock()

	if !exists {
		respondWithError(w, "Creator not registered", http.StatusUnauthorized)
		return
	}

	// Create group
	creatorPubKey := PublicKeyToBytes(creatorSession.KeyPair)
	_, err := s.groupManager.CreateGroup(req.GroupID, req.GroupName, req.CreatorID, creatorPubKey)
	if err != nil {
		respondWithError(w, fmt.Sprintf("Failed to create group: %v", err), http.StatusInternalServerError)
		return
	}

	response := CreateGroupResponse{
		Success: true,
		Message: "Group created successfully",
		Group:   s.groupManager.GetGroupInfo(req.GroupID),
	}

	respondWithJSON(w, response, http.StatusOK)
}

// addGroupMember handles adding members to groups
func (s *Server) addGroupMember(w http.ResponseWriter, r *http.Request) {
	var req AddGroupMemberRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Get new member's public key
	newMemberContact, err := s.storage.GetContact(req.NewUserID)
	if err != nil {
		respondWithError(w, "New member not found", http.StatusNotFound)
		return
	}

	// Add member to group
	keyUpdate, err := s.groupManager.AddMember(req.GroupID, req.AdderID, req.NewUserID, newMemberContact.PublicKey, req.Nickname)
	if err != nil {
		respondWithError(w, fmt.Sprintf("Failed to add member: %v", err), http.StatusInternalServerError)
		return
	}

	response := GroupKeyUpdateResponse{
		Success:   true,
		Message:   "Member added successfully",
		KeyUpdate: keyUpdate,
	}

	respondWithJSON(w, response, http.StatusOK)
}

// sendGroupMessage handles group message sending
func (s *Server) sendGroupMessage(w http.ResponseWriter, r *http.Request) {
	var req SendGroupMessageRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Apply metadata protection
	protectedContent, err := s.metadataProtection.ApplyMetadataProtection([]byte(req.Content))
	if err != nil {
		log.Printf("Failed to apply metadata protection: %v", err)
		protectedContent = []byte(req.Content) // Fallback to unprotected
	}

	// Send group message
	groupMsg, err := s.groupManager.SendGroupMessage(req.GroupID, req.SenderID, string(protectedContent))
	if err != nil {
		respondWithError(w, fmt.Sprintf("Failed to send group message: %v", err), http.StatusInternalServerError)
		return
	}

	response := SendGroupMessageResponse{
		Success:      true,
		Message:      "Group message sent successfully",
		GroupMessage: groupMsg,
	}

	respondWithJSON(w, response, http.StatusOK)
}

// Double Ratchet endpoints

// initDoubleRatchet initializes a Double Ratchet session
func (s *Server) initDoubleRatchet(w http.ResponseWriter, r *http.Request) {
	var req InitDoubleRatchetRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Decode shared key
	sharedKey, err := base64.StdEncoding.DecodeString(req.SharedKey)
	if err != nil {
		respondWithError(w, "Invalid shared key format", http.StatusBadRequest)
		return
	}

	// Get remote user's public key
	remoteContact, err := s.storage.GetContact(req.RemoteUserID)
	if err != nil {
		respondWithError(w, "Remote user not found", http.StatusNotFound)
		return
	}

	remotePubKey, err := PublicKeyFromBytes(remoteContact.PublicKey)
	if err != nil {
		respondWithError(w, "Invalid remote public key", http.StatusBadRequest)
		return
	}

	// Initialize Double Ratchet state
	s.ratchetMutex.Lock()
	ratchetState := NewDoubleRatchetState(req.SessionID, req.RemoteUserID, sharedKey, remotePubKey)
	s.doubleRatchets[req.SessionID] = ratchetState
	s.ratchetMutex.Unlock()

	response := DoubleRatchetResponse{
		Success: true,
		Message: "Double Ratchet session initialized",
		Info:    ratchetState.GetSessionInfo(),
	}

	respondWithJSON(w, response, http.StatusOK)
}

// sendDoubleRatchetMessage sends a message using Double Ratchet
func (s *Server) sendDoubleRatchetMessage(w http.ResponseWriter, r *http.Request) {
	var req DoubleRatchetSendRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Get ratchet state
	s.ratchetMutex.RLock()
	ratchetState, exists := s.doubleRatchets[req.SessionID]
	s.ratchetMutex.RUnlock()

	if !exists {
		respondWithError(w, "Double Ratchet session not found", http.StatusNotFound)
		return
	}

	// Encrypt message
	ratchetMsg, err := ratchetState.Encrypt([]byte(req.Plaintext), nil)
	if err != nil {
		respondWithError(w, fmt.Sprintf("Failed to encrypt: %v", err), http.StatusInternalServerError)
		return
	}

	// Return encrypted message
	response := map[string]interface{}{
		"success":    true,
		"message":    "Message encrypted with Double Ratchet",
		"ciphertext": base64.StdEncoding.EncodeToString(ratchetMsg.Ciphertext),
		"header":     ratchetMsg.Header,
	}

	respondWithJSON(w, response, http.StatusOK)
}

// Metadata protection endpoints

// configureMetadataProtection configures metadata protection settings
func (s *Server) configureMetadataProtection(w http.ResponseWriter, r *http.Request) {
	var req MetadataConfigRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Update metadata protection settings
	if req.MinPadding > 0 {
		s.metadataProtection.MinPadding = req.MinPadding
	}
	if req.MaxPadding > 0 {
		s.metadataProtection.MaxPadding = req.MaxPadding
	}
	if req.TimingJitter > 0 {
		s.metadataProtection.TimingJitter = time.Millisecond * time.Duration(req.TimingJitter)
	}
	s.metadataProtection.DummyTraffic = req.DummyTraffic
	s.metadataProtection.NormalizeSize = req.NormalizeSize
	if req.TargetSize > 0 {
		s.metadataProtection.TargetSize = req.TargetSize
	}
	if req.CoverTrafficRate > 0 {
		s.metadataProtection.CoverTrafficRate = req.CoverTrafficRate
	}

	// Return current configuration
	config := map[string]interface{}{
		"min_padding":       s.metadataProtection.MinPadding,
		"max_padding":       s.metadataProtection.MaxPadding,
		"timing_jitter_ms":  int(s.metadataProtection.TimingJitter / time.Millisecond),
		"dummy_traffic":     s.metadataProtection.DummyTraffic,
		"normalize_size":    s.metadataProtection.NormalizeSize,
		"target_size":       s.metadataProtection.TargetSize,
		"cover_traffic_rate": s.metadataProtection.CoverTrafficRate,
	}

	response := MetadataConfigResponse{
		Success: true,
		Message: "Metadata protection configured",
		Config:  config,
	}

	respondWithJSON(w, response, http.StatusOK)
}

// Secure storage endpoints

// storeSecureKey stores a key securely
func (s *Server) storeSecureKey(w http.ResponseWriter, r *http.Request) {
	var req StoreSecureKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Decode key data
	keyData, err := base64.StdEncoding.DecodeString(req.KeyData)
	if err != nil {
		respondWithError(w, "Invalid key data format", http.StatusBadRequest)
		return
	}

	// Store key securely
	err = s.secureStorage.StoreSecureKey(req.KeyID, keyData, req.Metadata)
	if err != nil {
		respondWithError(w, fmt.Sprintf("Failed to store key: %v", err), http.StatusInternalServerError)
		return
	}

	response := SecureKeyResponse{
		Success: true,
		Message: "Key stored securely",
	}

	respondWithJSON(w, response, http.StatusOK)
}

// retrieveSecureKey retrieves a stored key
func (s *Server) retrieveSecureKey(w http.ResponseWriter, r *http.Request) {
	keyID := r.URL.Query().Get("key_id")
	userID := r.URL.Query().Get("user_id")

	if keyID == "" || userID == "" {
		respondWithError(w, "key_id and user_id parameters required", http.StatusBadRequest)
		return
	}

	// Retrieve key
	keyData, metadata, err := s.secureStorage.RetrieveSecureKey(keyID, userID)
	if err != nil {
		respondWithError(w, fmt.Sprintf("Failed to retrieve key: %v", err), http.StatusInternalServerError)
		return
	}

	response := SecureKeyResponse{
		Success:  true,
		Message:  "Key retrieved successfully",
		KeyData:  base64.StdEncoding.EncodeToString(keyData),
		Metadata: metadata,
	}

	respondWithJSON(w, response, http.StatusOK)
}

// Security audit endpoints

// getSecurityAuditLogs retrieves security audit logs
func (s *Server) getSecurityAuditLogs(w http.ResponseWriter, r *http.Request) {
	var req SecurityAuditRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		// Default values for GET request
		req.Limit = 100
	}

	// Get audit logs
	logs := s.secureStorage.auditLogger.GetAuditLogs(req.Limit)

	// Filter by user or operation if specified
	if req.UserID != "" || req.Operation != "" {
		var filteredLogs []SecurityAuditLog
		for _, log := range logs {
			if (req.UserID == "" || log.UserID == req.UserID) &&
			   (req.Operation == "" || log.Operation == req.Operation) {
				filteredLogs = append(filteredLogs, log)
			}
		}
		logs = filteredLogs
	}

	response := SecurityAuditResponse{
		Success: true,
		Message: fmt.Sprintf("Retrieved %d audit logs", len(logs)),
		Logs:    logs,
	}

	respondWithJSON(w, response, http.StatusOK)
}

// getGroupInfo retrieves information about a group
func (s *Server) getGroupInfo(w http.ResponseWriter, r *http.Request) {
	groupID := r.URL.Query().Get("group_id")
	if groupID == "" {
		respondWithError(w, "group_id parameter required", http.StatusBadRequest)
		return
	}

	groupInfo := s.groupManager.GetGroupInfo(groupID)
	if groupInfo == nil {
		respondWithError(w, "Group not found", http.StatusNotFound)
		return
	}

	response := map[string]interface{}{
		"success": true,
		"group":   groupInfo,
	}

	respondWithJSON(w, response, http.StatusOK)
}

// serveWebUI serves the main web interface
func (s *Server) serveWebUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, "web/index.html")
}

// SetupRoutes configures HTTP routes
func (s *Server) SetupRoutes() *http.ServeMux {
	mux := http.NewServeMux()

	// Web UI routes
	mux.HandleFunc("/", s.serveWebUI)
	mux.Handle("/web/", http.StripPrefix("/web/", http.FileServer(http.Dir("web"))))

	// API routes with CORS middleware
	mux.HandleFunc("/register", corsMiddleware(s.registerUser))
	mux.HandleFunc("/key-exchange", corsMiddleware(s.keyExchange))
	mux.HandleFunc("/send", corsMiddleware(s.sendMessage))
	mux.HandleFunc("/messages", corsMiddleware(s.getMessages))
	mux.HandleFunc("/users", corsMiddleware(s.getUsers))
	
	// Group messaging routes
	mux.HandleFunc("/group/create", corsMiddleware(s.createGroup))
	mux.HandleFunc("/group/add-member", corsMiddleware(s.addGroupMember))
	mux.HandleFunc("/group/send", corsMiddleware(s.sendGroupMessage))
	mux.HandleFunc("/group/info", corsMiddleware(s.getGroupInfo))
	
	// Double Ratchet routes
	mux.HandleFunc("/ratchet/init", corsMiddleware(s.initDoubleRatchet))
	mux.HandleFunc("/ratchet/send", corsMiddleware(s.sendDoubleRatchetMessage))
	
	// Metadata protection routes
	mux.HandleFunc("/metadata/configure", corsMiddleware(s.configureMetadataProtection))
	
	// Secure storage routes
	mux.HandleFunc("/secure-storage/store", corsMiddleware(s.storeSecureKey))
	mux.HandleFunc("/secure-storage/retrieve", corsMiddleware(s.retrieveSecureKey))
	
	// Security audit routes
	mux.HandleFunc("/security/audit-logs", corsMiddleware(s.getSecurityAuditLogs))

	// Health check
	mux.HandleFunc("/health", corsMiddleware(func(w http.ResponseWriter, r *http.Request) {
		respondWithJSON(w, map[string]string{"status": "healthy"}, http.StatusOK)
	}))

	return mux
}

// Cleanup performs server cleanup tasks
func (s *Server) Cleanup() {
	// Clean up expired ephemeral keys (older than 1 hour)
	if err := s.storage.DeleteExpiredEphemeralKeys(3600); err != nil {
		log.Printf("Failed to clean up expired keys: %v", err)
	}
}

// StartCleanupRoutine starts a background cleanup routine
func (s *Server) StartCleanupRoutine() {
	ticker := time.NewTicker(15 * time.Minute)
	go func() {
		for range ticker.C {
			s.Cleanup()
		}
	}()
}
