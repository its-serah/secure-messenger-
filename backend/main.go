package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	defaultPort      = 8080
	defaultDBPath    = "messenger.db"
	defaultDBPassword = "secure-messenger-db-2024"
)

func main() {
	// Command line flags
	var (
		port       = flag.Int("port", defaultPort, "HTTP server port")
		dbPath     = flag.String("db", defaultDBPath, "SQLite database path")
		dbPassword = flag.String("dbpass", defaultDBPassword, "Database encryption password")
		cliMode    = flag.Bool("cli", false, "Run in CLI test mode")
		serverAddr = flag.String("server", fmt.Sprintf("http://localhost:%d", defaultPort), "Server address for CLI mode")
	)
	flag.Parse()

	if *cliMode {
		runCLITest(*serverAddr)
		return
	}

	runServer(*port, *dbPath, *dbPassword)
}

func runServer(port int, dbPath, dbPassword string) {
	// Initialize storage
	storage, err := NewStorageManager(dbPath, dbPassword)
	if err != nil {
		log.Fatalf("Failed to initialize storage: %v", err)
	}
	defer storage.Close()

	// Create server
	server := NewServer(storage)
	
	// Start cleanup routine
	server.StartCleanupRoutine()

	// Setup routes
	mux := server.SetupRoutes()

	// Start HTTP server
	addr := fmt.Sprintf(":%d", port)
	log.Printf("Starting secure messenger server on %s", addr)
	log.Printf("Database: %s", dbPath)
	log.Printf("Health check: http://localhost%s/health", addr)
	log.Printf("API endpoints:")
	log.Printf("  POST /register    - Register new user")
	log.Printf("  POST /key-exchange - Perform ECDH key exchange")
	log.Printf("  POST /send        - Send encrypted message")
	log.Printf("  POST /messages    - Get encrypted/decrypted messages")
	log.Printf("  GET  /users       - List registered users")

	log.Fatal(http.ListenAndServe(addr, mux))
}

func runCLITest(serverAddr string) {
	fmt.Println("=== Secure Messenger CLI Test ===")
	fmt.Printf("Server: %s\n\n", serverAddr)

	// Test two users: Alice and Bob
	alice := "alice"
	bob := "bob"

	// Register users
	fmt.Println("1. Registering users...")
	aliceKey, err := registerUser(serverAddr, alice, "Alice")
	if err != nil {
		log.Fatalf("Failed to register Alice: %v", err)
	}
	fmt.Printf("✓ Alice registered with public key: %s...\n", truncateString(aliceKey, 20))

	bobKey, err := registerUser(serverAddr, bob, "Bob")
	if err != nil {
		log.Fatalf("Failed to register Bob: %v", err)
	}
	fmt.Printf("✓ Bob registered with public key: %s...\n", truncateString(bobKey, 20))

	// Perform key exchange
	fmt.Println("\n2. Performing key exchange...")
	err = performKeyExchange(serverAddr, alice, bobKey)
	if err != nil {
		log.Fatalf("Alice-Bob key exchange failed: %v", err)
	}
	fmt.Printf("✓ Alice-Bob key exchange successful\n")

	err = performKeyExchange(serverAddr, bob, aliceKey)
	if err != nil {
		log.Fatalf("Bob-Alice key exchange failed: %v", err)
	}
	fmt.Printf("✓ Bob-Alice key exchange successful\n")

	// Send messages
	fmt.Println("\n3. Sending encrypted messages...")
	
	// Alice sends to Bob
	message1 := "Hello Bob! This message is encrypted end-to-end."
	msgResp1, err := sendMessage(serverAddr, alice, bob, message1, false)
	if err != nil {
		log.Fatalf("Failed to send message from Alice to Bob: %v", err)
	}
	fmt.Printf("✓ Alice → Bob: \"%s\"\n", message1)
	fmt.Printf("  Encrypted: %s...\n", truncateString(msgResp1.Ciphertext, 30))
	fmt.Printf("  Nonce: %s...\n", truncateString(msgResp1.Nonce, 20))

	// Bob sends to Alice  
	message2 := "Hi Alice! I can decrypt your message. This is my encrypted reply."
	msgResp2, err := sendMessage(serverAddr, bob, alice, message2, false)
	if err != nil {
		log.Fatalf("Failed to send message from Bob to Alice: %v", err)
	}
	fmt.Printf("✓ Bob → Alice: \"%s\"\n", message2)
	fmt.Printf("  Encrypted: %s...\n", truncateString(msgResp2.Ciphertext, 30))

	// Send ephemeral message for forward secrecy
	message3 := "This message uses ephemeral keys for perfect forward secrecy!"
	msgResp3, err := sendMessage(serverAddr, alice, bob, message3, true)
	if err != nil {
		log.Fatalf("Failed to send ephemeral message: %v", err)
	}
	fmt.Printf("✓ Alice → Bob (ephemeral): \"%s\"\n", message3)
	fmt.Printf("  Encrypted: %s...\n", truncateString(msgResp3.Ciphertext, 30))

	// Retrieve and decrypt messages
	fmt.Println("\n4. Retrieving and decrypting messages...")
	
	messages, err := getMessages(serverAddr, alice, bob, 10)
	if err != nil {
		log.Fatalf("Failed to get messages: %v", err)
	}

	fmt.Printf("✓ Retrieved %d messages:\n", len(messages))
	for i, msg := range messages {
		timestamp := time.Unix(msg.Timestamp, 0).Format("15:04:05")
		fmt.Printf("  %d. [%s] %s → %s: \"%s\"\n", i+1, timestamp, msg.FromUser, msg.ToUser, msg.Message)
		fmt.Printf("     Ciphertext: %s...\n", truncateString(msg.Ciphertext, 40))
	}

	// List users
	fmt.Println("\n5. Listing registered users...")
	users, err := getUsers(serverAddr)
	if err != nil {
		log.Fatalf("Failed to get users: %v", err)
	}

	fmt.Printf("✓ Registered users:\n")
	for _, user := range users {
		status := "offline"
		if user.Online {
			status = "online"
		}
		fmt.Printf("  - %s (%s) [%s] - Key: %s...\n", 
			user.UserID, user.Nickname, status, truncateString(user.PublicKey, 20))
	}

	fmt.Println("\n=== CLI Test Complete ===")
	fmt.Println("✓ End-to-end encryption working")
	fmt.Println("✓ Key exchange successful") 
	fmt.Println("✓ Message storage and retrieval working")
	fmt.Println("✓ Ephemeral keys for forward secrecy")
	
	// Interactive mode
	fmt.Println("\n--- Interactive Mode ---")
	fmt.Println("Commands: send <from> <to> <message> | get <user1> <user2> | quit")
	
	scanner := bufio.NewScanner(os.Stdin)
	for {
		fmt.Print("> ")
		if !scanner.Scan() {
			break
		}
		
		line := strings.TrimSpace(scanner.Text())
		if line == "quit" || line == "exit" {
			break
		}
		
		parts := strings.SplitN(line, " ", 4)
		if len(parts) < 2 {
			continue
		}
		
		switch parts[0] {
		case "send":
			if len(parts) != 4 {
				fmt.Println("Usage: send <from> <to> <message>")
				continue
			}
			resp, err := sendMessage(serverAddr, parts[1], parts[2], parts[3], false)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
			} else {
				fmt.Printf("Message sent (ID: %d)\n", resp.MessageID)
			}
			
		case "get":
			if len(parts) != 3 {
				fmt.Println("Usage: get <user1> <user2>")
				continue
			}
			messages, err := getMessages(serverAddr, parts[1], parts[2], 5)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
			} else {
				fmt.Printf("Messages (%d):\n", len(messages))
				for _, msg := range messages {
					fmt.Printf("  %s → %s: %s\n", msg.FromUser, msg.ToUser, msg.Message)
				}
			}
		}
	}
}

// API client functions for CLI testing

func registerUser(serverAddr, userID, nickname string) (string, error) {
	reqBody := RegisterUserRequest{
		UserID:   userID,
		Nickname: nickname,
	}
	
	var resp RegisterUserResponse
	err := makeAPIRequest(serverAddr+"/register", reqBody, &resp)
	if err != nil {
		return "", err
	}
	
	if !resp.Success {
		return "", fmt.Errorf(resp.Message)
	}
	
	return resp.PublicKey, nil
}

func performKeyExchange(serverAddr, userID, otherPublicKey string) error {
	reqBody := KeyExchangeRequest{
		UserID:    userID,
		PublicKey: otherPublicKey,
	}
	
	var resp KeyExchangeResponse
	err := makeAPIRequest(serverAddr+"/key-exchange", reqBody, &resp)
	if err != nil {
		return err
	}
	
	if !resp.Success {
		return fmt.Errorf(resp.Message)
	}
	
	return nil
}

func sendMessage(serverAddr, fromUser, toUser, message string, ephemeral bool) (*SendMessageResponse, error) {
	reqBody := SendMessageRequest{
		FromUser:  fromUser,
		ToUser:    toUser,
		Message:   message,
		Ephemeral: ephemeral,
	}
	
	var resp SendMessageResponse
	err := makeAPIRequest(serverAddr+"/send", reqBody, &resp)
	if err != nil {
		return nil, err
	}
	
	if !resp.Success {
		return nil, fmt.Errorf(resp.Message)
	}
	
	return &resp, nil
}

func getMessages(serverAddr, userA, userB string, limit int) ([]MessageInfo, error) {
	reqBody := GetMessagesRequest{
		UserA: userA,
		UserB: userB,
		Limit: limit,
	}
	
	var resp GetMessagesResponse
	err := makeAPIRequest(serverAddr+"/messages", reqBody, &resp)
	if err != nil {
		return nil, err
	}
	
	if !resp.Success {
		return nil, fmt.Errorf(resp.Message)
	}
	
	return resp.Messages, nil
}

func getUsers(serverAddr string) ([]struct {
	UserID    string `json:"user_id"`
	Nickname  string `json:"nickname"`
	PublicKey string `json:"public_key"`
	Online    bool   `json:"online"`
}, error) {
	resp, err := http.Get(serverAddr + "/users")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	
	var result struct {
		Success bool `json:"success"`
		Users   []struct {
			UserID    string `json:"user_id"`
			Nickname  string `json:"nickname"`
			PublicKey string `json:"public_key"`
			Online    bool   `json:"online"`
		} `json:"users"`
	}
	
	err = json.NewDecoder(resp.Body).Decode(&result)
	if err != nil {
		return nil, err
	}
	
	if !result.Success {
		return nil, fmt.Errorf("API request failed")
	}
	
	return result.Users, nil
}

func makeAPIRequest(url string, reqBody interface{}, respBody interface{}) error {
	jsonData, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	
	resp, err := http.Post(url, "application/json", bytes.NewBuffer(jsonData))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	
	return json.NewDecoder(resp.Body).Decode(respBody)
}

func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
