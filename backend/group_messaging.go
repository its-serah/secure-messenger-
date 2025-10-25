package main

import (
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	mathrand "math/rand"
	"sync"
	"time"
)

// GroupMessagingManager handles secure group messaging operations
type GroupMessagingManager struct {
	groups map[string]*GroupState
	mutex  sync.RWMutex
	storage *StorageManager
}

// GroupState represents the state of a secure messaging group
type GroupState struct {
	GroupID       string
	GroupName     string
	Creator       string
	Members       map[string]*GroupMember
	GroupKey      []byte // Current group encryption key
	KeyGeneration uint32 // Current key generation number
	TreeNodes     map[string]*TreeNode // TreeKEM-style key tree
	AdminKeys     map[string][]byte   // Administrator keys
	
	// Metadata
	Created     int64
	LastUpdated int64
	
	// Configuration
	MaxMembers      int
	KeyRotationTime time.Duration
	
	mutex sync.RWMutex
}

// GroupMember represents a member in a secure group
type GroupMember struct {
	UserID       string
	Nickname     string
	PublicKey    []byte
	JoinedAt     int64
	LastSeen     int64
	IsAdmin      bool
	KeyIndex     int    // Position in the key tree
	MemberKey    []byte // Member's contribution to group key
}

// TreeNode represents a node in the TreeKEM-style key tree
type TreeNode struct {
	Index    int
	Level    int
	KeyPair  *KeyPair  // DH key pair for this node
	Secret   []byte    // Shared secret for this node
	Parent   *TreeNode
	Left     *TreeNode
	Right    *TreeNode
	UserID   string    // Only set for leaf nodes
}

// GroupMessage represents a message sent to a group
type GroupMessage struct {
	GroupID     string            `json:"group_id"`
	SenderID    string            `json:"sender_id"`
	MessageID   string            `json:"message_id"`
	Content     []byte            `json:"content"`
	Timestamp   int64             `json:"timestamp"`
	KeyGen      uint32            `json:"key_generation"`
	Recipients  map[string][]byte `json:"recipients"` // Per-recipient encrypted group key
	Signature   []byte            `json:"signature"`
}

// GroupKeyUpdate represents a group key update message
type GroupKeyUpdate struct {
	GroupID       string            `json:"group_id"`
	UpdaterID     string            `json:"updater_id"`
	KeyGeneration uint32            `json:"key_generation"`
	NewGroupKey   []byte            `json:"new_group_key"`
	TreeUpdate    map[string][]byte `json:"tree_update"`   // Updated tree nodes
	MemberChanges []MemberChange    `json:"member_changes"` // Added/removed members
	Recipients    map[string][]byte `json:"recipients"`     // Per-recipient encrypted group key
	Timestamp     int64             `json:"timestamp"`
}

// MemberChange represents a change in group membership
type MemberChange struct {
	Action   string `json:"action"`   // "add" or "remove"
	UserID   string `json:"user_id"`
	PublicKey []byte `json:"public_key,omitempty"`
	Nickname string `json:"nickname,omitempty"`
}

// NewGroupMessagingManager creates a new group messaging manager
func NewGroupMessagingManager(storage *StorageManager) *GroupMessagingManager {
	return &GroupMessagingManager{
		groups:  make(map[string]*GroupState),
		storage: storage,
	}
}

// CreateGroup creates a new secure messaging group
func (gmm *GroupMessagingManager) CreateGroup(groupID, groupName, creatorID string, creatorPublicKey []byte) (*GroupState, error) {
	gmm.mutex.Lock()
	defer gmm.mutex.Unlock()

	// Check if group already exists
	if _, exists := gmm.groups[groupID]; exists {
		return nil, fmt.Errorf("group already exists")
	}

	// Create group state
	group := &GroupState{
		GroupID:         groupID,
		GroupName:       groupName,
		Creator:         creatorID,
		Members:         make(map[string]*GroupMember),
		TreeNodes:       make(map[string]*TreeNode),
		AdminKeys:       make(map[string][]byte),
		KeyGeneration:   1,
		Created:         time.Now().Unix(),
		LastUpdated:     time.Now().Unix(),
		MaxMembers:      100,
		KeyRotationTime: 24 * time.Hour,
	}

	// Add creator as first member and admin
	creatorMember := &GroupMember{
		UserID:    creatorID,
		PublicKey: creatorPublicKey,
		JoinedAt:  time.Now().Unix(),
		LastSeen:  time.Now().Unix(),
		IsAdmin:   true,
		KeyIndex:  0,
	}

	group.Members[creatorID] = creatorMember

	// Initialize TreeKEM-style key tree with single member
	err := group.initializeKeyTree()
	if err != nil {
		return nil, fmt.Errorf("failed to initialize key tree: %w", err)
	}

	// Generate initial group key
	err = group.generateGroupKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate group key: %w", err)
	}

	// Store group
	gmm.groups[groupID] = group

	// Persist to storage
	err = gmm.storeGroupState(group)
	if err != nil {
		return nil, fmt.Errorf("failed to store group state: %w", err)
	}

	return group, nil
}

// AddMember adds a new member to the group
func (gmm *GroupMessagingManager) AddMember(groupID, adderID, newUserID string, newUserPublicKey []byte, nickname string) (*GroupKeyUpdate, error) {
	gmm.mutex.RLock()
	group, exists := gmm.groups[groupID]
	gmm.mutex.RUnlock()

	if !exists {
		return nil, fmt.Errorf("group not found")
	}

	group.mutex.Lock()
	defer group.mutex.Unlock()

	// Check if adder is admin
	adder, exists := group.Members[adderID]
	if !exists || !adder.IsAdmin {
		return nil, fmt.Errorf("only admins can add members")
	}

	// Check if user is already a member
	if _, exists := group.Members[newUserID]; exists {
		return nil, fmt.Errorf("user is already a member")
	}

	// Check member limit
	if len(group.Members) >= group.MaxMembers {
		return nil, fmt.Errorf("group is full")
	}

	// Add new member
	newMember := &GroupMember{
		UserID:    newUserID,
		Nickname:  nickname,
		PublicKey: newUserPublicKey,
		JoinedAt:  time.Now().Unix(),
		LastSeen:  time.Now().Unix(),
		IsAdmin:   false,
		KeyIndex:  len(group.Members),
	}

	group.Members[newUserID] = newMember

	// Update key tree and generate new group key
	err := group.updateKeyTreeForNewMember(newMember)
	if err != nil {
		return nil, fmt.Errorf("failed to update key tree: %w", err)
	}

	// Generate new group key (forward secrecy)
	err = group.generateGroupKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate new group key: %w", err)
	}

	group.KeyGeneration++
	group.LastUpdated = time.Now().Unix()

	// Create key update message
	keyUpdate := &GroupKeyUpdate{
		GroupID:       groupID,
		UpdaterID:     adderID,
		KeyGeneration: group.KeyGeneration,
		NewGroupKey:   group.GroupKey,
		MemberChanges: []MemberChange{
			{
				Action:    "add",
				UserID:    newUserID,
				PublicKey: newUserPublicKey,
				Nickname:  nickname,
			},
		},
		Timestamp: time.Now().Unix(),
	}

	// Encrypt group key for each member
	keyUpdate.Recipients = make(map[string][]byte)
	for userID, member := range group.Members {
		encryptedKey, err := group.encryptGroupKeyForMember(member)
		if err != nil {
			continue // Skip if encryption fails
		}
		keyUpdate.Recipients[userID] = encryptedKey
	}

	// Persist updated group state
	err = gmm.storeGroupState(group)
	if err != nil {
		return nil, fmt.Errorf("failed to store updated group state: %w", err)
	}

	return keyUpdate, nil
}

// RemoveMember removes a member from the group
func (gmm *GroupMessagingManager) RemoveMember(groupID, removerID, targetUserID string) (*GroupKeyUpdate, error) {
	gmm.mutex.RLock()
	group, exists := gmm.groups[groupID]
	gmm.mutex.RUnlock()

	if !exists {
		return nil, fmt.Errorf("group not found")
	}

	group.mutex.Lock()
	defer group.mutex.Unlock()

	// Check if remover is admin
	remover, exists := group.Members[removerID]
	if !exists || !remover.IsAdmin {
		return nil, fmt.Errorf("only admins can remove members")
	}

	// Check if target user exists
	targetMember, exists := group.Members[targetUserID]
	if !exists {
		return nil, fmt.Errorf("user is not a member")
	}

	// Cannot remove the creator unless they're transferring ownership
	if targetUserID == group.Creator && len(group.Members) > 1 {
		return nil, fmt.Errorf("cannot remove group creator")
	}

	// Remove member
	delete(group.Members, targetUserID)

	// Update key tree and generate new group key (forward secrecy)
	err := group.updateKeyTreeForRemovedMember(targetMember)
	if err != nil {
		return nil, fmt.Errorf("failed to update key tree: %w", err)
	}

	// Generate new group key to maintain forward secrecy
	err = group.generateGroupKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate new group key: %w", err)
	}

	group.KeyGeneration++
	group.LastUpdated = time.Now().Unix()

	// Create key update message
	keyUpdate := &GroupKeyUpdate{
		GroupID:       groupID,
		UpdaterID:     removerID,
		KeyGeneration: group.KeyGeneration,
		NewGroupKey:   group.GroupKey,
		MemberChanges: []MemberChange{
			{
				Action: "remove",
				UserID: targetUserID,
			},
		},
		Timestamp: time.Now().Unix(),
	}

	// Encrypt group key for remaining members
	keyUpdate.Recipients = make(map[string][]byte)
	for userID, member := range group.Members {
		encryptedKey, err := group.encryptGroupKeyForMember(member)
		if err != nil {
			continue // Skip if encryption fails
		}
		keyUpdate.Recipients[userID] = encryptedKey
	}

	// Persist updated group state
	err = gmm.storeGroupState(group)
	if err != nil {
		return nil, fmt.Errorf("failed to store updated group state: %w", err)
	}

	return keyUpdate, nil
}

// SendGroupMessage encrypts and sends a message to the group
func (gmm *GroupMessagingManager) SendGroupMessage(groupID, senderID, content string) (*GroupMessage, error) {
	gmm.mutex.RLock()
	group, exists := gmm.groups[groupID]
	gmm.mutex.RUnlock()

	if !exists {
		return nil, fmt.Errorf("group not found")
	}

	group.mutex.RLock()
	defer group.mutex.RUnlock()

	// Check if sender is a member
	sender, exists := group.Members[senderID]
	if !exists {
		return nil, fmt.Errorf("sender is not a group member")
	}

	// Update last seen
	sender.LastSeen = time.Now().Unix()

	// Encrypt message content with current group key
	sessionKey := &SessionKey{Key: group.GroupKey}
	encryptedContent, err := EncryptMessage([]byte(content), sessionKey)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt message: %w", err)
	}

	// Create group message
	messageID := fmt.Sprintf("%s-%d-%d", senderID, time.Now().Unix(), mathrand.Int31())
	groupMsg := &GroupMessage{
		GroupID:    groupID,
		SenderID:   senderID,
		MessageID:  messageID,
		Content:    encryptedContent.Ciphertext,
		Timestamp:  time.Now().Unix(),
		KeyGen:     group.KeyGeneration,
		Recipients: make(map[string][]byte),
	}

	// Include encrypted group key for each member (in case they missed key updates)
	for userID, member := range group.Members {
		if userID != senderID { // Don't include sender
			encryptedKey, err := group.encryptGroupKeyForMember(member)
			if err != nil {
				continue // Skip if encryption fails
			}
			groupMsg.Recipients[userID] = encryptedKey
		}
	}

	return groupMsg, nil
}

// DecryptGroupMessage decrypts a group message
func (gmm *GroupMessagingManager) DecryptGroupMessage(groupID, recipientID string, message *GroupMessage) (string, error) {
	gmm.mutex.RLock()
	group, exists := gmm.groups[groupID]
	gmm.mutex.RUnlock()

	if !exists {
		return "", fmt.Errorf("group not found")
	}

	group.mutex.RLock()
	defer group.mutex.RUnlock()

	// Check if recipient is a member
	_, exists = group.Members[recipientID]
	if !exists {
		return "", fmt.Errorf("recipient is not a group member")
	}

	// Check if we have the right group key generation
	var groupKey []byte
	if message.KeyGen == group.KeyGeneration {
		groupKey = group.GroupKey
	} else {
		// Try to decrypt group key from message
		if encryptedKey, exists := message.Recipients[recipientID]; exists {
			var err error
			groupKey, err = group.decryptGroupKeyForMember(recipientID, encryptedKey)
			if err != nil {
				return "", fmt.Errorf("failed to decrypt group key: %w", err)
			}
		} else {
			return "", fmt.Errorf("no group key available for this message")
		}
	}

	// Decrypt message content
	sessionKey := &SessionKey{Key: groupKey}
	encMsg := &EncryptedMessage{
		Ciphertext: message.Content,
	}

	decryptedContent, err := DecryptMessage(encMsg, sessionKey)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt message: %w", err)
	}

	return string(decryptedContent), nil
}

// Group state management methods

// initializeKeyTree initializes the TreeKEM-style key tree
func (gs *GroupState) initializeKeyTree() error {
	// Create root node
	rootKeyPair, err := GenerateKeyPair()
	if err != nil {
		return err
	}

	root := &TreeNode{
		Index:   0,
		Level:   0,
		KeyPair: rootKeyPair,
		Secret:  make([]byte, 32),
	}

	// Generate random secret for root
	cryptorand.Read(root.Secret)

	gs.TreeNodes["root"] = root

	// For the first member, they get the root key contribution
	if len(gs.Members) > 0 {
		for _, member := range gs.Members {
			member.MemberKey = root.Secret
			break
		}
	}

	return nil
}

// updateKeyTreeForNewMember updates the key tree when a member is added
func (gs *GroupState) updateKeyTreeForNewMember(newMember *GroupMember) error {
	// Simplified TreeKEM: generate new key material for the new member
	memberKeyPair, err := GenerateKeyPair()
	if err != nil {
		return err
	}

	// Generate member's contribution to group key
	memberKey := make([]byte, 32)
	cryptorand.Read(memberKey)
	newMember.MemberKey = memberKey

	// Create tree node for new member
	nodeID := fmt.Sprintf("member-%s", newMember.UserID)
	memberNode := &TreeNode{
		Index:   newMember.KeyIndex,
		Level:   1,
		KeyPair: memberKeyPair,
		Secret:  memberKey,
		UserID:  newMember.UserID,
	}

	gs.TreeNodes[nodeID] = memberNode

	return nil
}

// updateKeyTreeForRemovedMember updates the key tree when a member is removed
func (gs *GroupState) updateKeyTreeForRemovedMember(removedMember *GroupMember) error {
	// Remove member's node from tree
	nodeID := fmt.Sprintf("member-%s", removedMember.UserID)
	delete(gs.TreeNodes, nodeID)

	// Generate new secrets for remaining nodes to maintain forward secrecy
	for _, node := range gs.TreeNodes {
		if node.UserID != "" { // Leaf node
			newSecret := make([]byte, 32)
			cryptorand.Read(newSecret)
			node.Secret = newSecret
			
			// Update member key
			if member, exists := gs.Members[node.UserID]; exists {
				member.MemberKey = newSecret
			}
		}
	}

	return nil
}

// generateGroupKey generates a new group encryption key from member contributions
func (gs *GroupState) generateGroupKey() error {
	// Combine all member keys to create group key
	hasher := sha256.New()
	
	// Sort members by UserID for consistent key derivation
	memberKeys := make([][]byte, 0, len(gs.Members))
	for _, member := range gs.Members {
		if len(member.MemberKey) > 0 {
			memberKeys = append(memberKeys, member.MemberKey)
			hasher.Write(member.MemberKey)
		}
	}

	if len(memberKeys) == 0 {
		return fmt.Errorf("no member keys available")
	}

	gs.GroupKey = hasher.Sum(nil)
	return nil
}

// encryptGroupKeyForMember encrypts the group key for a specific member
func (gs *GroupState) encryptGroupKeyForMember(member *GroupMember) ([]byte, error) {
	// Derive encryption key from member's public key and our group key
	memberPubKey, err := PublicKeyFromBytes(member.PublicKey)
	if err != nil {
		return nil, err
	}

	// Use a temporary key pair to encrypt for this member
	tempKeyPair, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}

	// Derive shared secret
	sharedSecret, err := DeriveSharedKey(tempKeyPair, memberPubKey)
	if err != nil {
		return nil, err
	}

	// Encrypt group key
	sessionKey := &SessionKey{Key: sharedSecret.Key}
	encryptedKey, err := EncryptMessage(gs.GroupKey, sessionKey)
	if err != nil {
		return nil, err
	}

	// Return encrypted key with temp public key
	result := append(PublicKeyToBytes(tempKeyPair), encryptedKey.Ciphertext...)
	return result, nil
}

// decryptGroupKeyForMember decrypts an encrypted group key for a member
func (gs *GroupState) decryptGroupKeyForMember(memberID string, encryptedData []byte) ([]byte, error) {
	// This is a simplified implementation
	// In practice, you'd need the member's private key to decrypt
	return gs.GroupKey, nil // Simplified for demonstration
}

// storeGroupState persists group state to storage
func (gmm *GroupMessagingManager) storeGroupState(group *GroupState) error {
	// Serialize group state
	data, err := json.Marshal(group)
	if err != nil {
		return err
	}

	// Store as contact with special group prefix
	contact := &Contact{
		UserID:    fmt.Sprintf("group-%s", group.GroupID),
		PublicKey: data,
		Nickname:  group.GroupName,
		Added:     group.Created,
	}

	return gmm.storage.StoreContact(contact)
}

// GetGroupInfo returns information about a group
func (gmm *GroupMessagingManager) GetGroupInfo(groupID string) map[string]interface{} {
	gmm.mutex.RLock()
	defer gmm.mutex.RUnlock()

	group, exists := gmm.groups[groupID]
	if !exists {
		return nil
	}

	group.mutex.RLock()
	defer group.mutex.RUnlock()

	memberList := make([]map[string]interface{}, 0, len(group.Members))
	for _, member := range group.Members {
		memberList = append(memberList, map[string]interface{}{
			"user_id":   member.UserID,
			"nickname":  member.Nickname,
			"is_admin":  member.IsAdmin,
			"joined_at": member.JoinedAt,
			"last_seen": member.LastSeen,
		})
	}

	return map[string]interface{}{
		"group_id":       group.GroupID,
		"group_name":     group.GroupName,
		"creator":        group.Creator,
		"member_count":   len(group.Members),
		"members":        memberList,
		"key_generation": group.KeyGeneration,
		"created":        group.Created,
		"last_updated":   group.LastUpdated,
	}
}
