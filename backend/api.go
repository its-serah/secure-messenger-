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
	storage       *StorageManager
	userRegistry  map[string]*UserSession // userID -> session
	registryMutex sync.RWMutex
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

// NewServer creates a new messenger server
func NewServer(storage *StorageManager) *Server {
	return &Server{
		storage:      storage,
		userRegistry: make(map[string]*UserSession),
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

	// Get sender's session
	s.registryMutex.RLock()
	senderSession, exists := s.userRegistry[req.FromUser]
	s.registryMutex.RUnlock()

	if !exists {
		respondWithError(w, "Sender not registered", http.StatusUnauthorized)
		return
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

	// Get requesting user's session
	s.registryMutex.RLock()
	session, exists := s.userRegistry[req.UserA]
	s.registryMutex.RUnlock()

	if !exists {
		respondWithError(w, "User not registered", http.StatusUnauthorized)
		return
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
			// If decryption fails, still include the message but mark as encrypted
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

// SetupRoutes configures HTTP routes
func (s *Server) SetupRoutes() *http.ServeMux {
	mux := http.NewServeMux()

	// API routes with CORS middleware
	mux.HandleFunc("/register", corsMiddleware(s.registerUser))
	mux.HandleFunc("/key-exchange", corsMiddleware(s.keyExchange))
	mux.HandleFunc("/send", corsMiddleware(s.sendMessage))
	mux.HandleFunc("/messages", corsMiddleware(s.getMessages))
	mux.HandleFunc("/users", corsMiddleware(s.getUsers))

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
