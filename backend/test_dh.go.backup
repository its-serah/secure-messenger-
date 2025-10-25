package main

import (
	"encoding/base64"
	"fmt"
	"log"
)

func main() {
	fmt.Println("SECURE MESSENGER - FROM-SCRATCH CRYPTOGRAPHY IMPLEMENTATION")
	fmt.Println("===========================================================")
	fmt.Println()
	
	// First, demonstrate small-scale modular arithmetic for educational purposes
	DemonstrateModularArithmetic()
	fmt.Println()
	
	// Then show full-scale DH with real parameters
	if err := PerformDHKeyExchange(); err != nil {
		log.Fatalf("DH key exchange failed: %v", err)
	}
	
	fmt.Println()
	
	// Demonstrate integration with messaging
	demonstrateMessagingIntegration()
}

func demonstrateMessagingIntegration() {
	fmt.Println("=== Integration with Secure Messaging ===")
	
	// Generate DH key pairs for Alice and Bob
	aliceKeyPair, err := GenerateDHKeyPair(StandardDHParams)
	if err != nil {
		log.Fatalf("Failed to generate Alice's key pair: %v", err)
	}
	
	bobKeyPair, err := GenerateDHKeyPair(StandardDHParams)
	if err != nil {
		log.Fatalf("Failed to generate Bob's key pair: %v", err)
	}
	
	fmt.Printf("Alice's public key: %s\n", 
		base64.StdEncoding.EncodeToString(DHPublicKeyToBytes(aliceKeyPair.PublicKey))[:40] + "...")
	fmt.Printf("Bob's public key:   %s\n", 
		base64.StdEncoding.EncodeToString(DHPublicKeyToBytes(bobKeyPair.PublicKey))[:40] + "...")
	
	// Alice computes shared secret with Bob's public key
	aliceShared, err := ComputeDHSharedSecret(
		aliceKeyPair.PrivateKey,
		bobKeyPair.PublicKey,
		StandardDHParams,
	)
	if err != nil {
		log.Fatalf("Alice failed to compute shared secret: %v", err)
	}
	
	// Bob computes shared secret with Alice's public key
	bobShared, err := ComputeDHSharedSecret(
		bobKeyPair.PrivateKey,
		aliceKeyPair.PublicKey,
		StandardDHParams,
	)
	if err != nil {
		log.Fatalf("Bob failed to compute shared secret: %v", err)
	}
	
	// Verify they match
	if string(aliceShared.KeyMaterial) != string(bobShared.KeyMaterial) {
		log.Fatal("Derived key materials don't match!")
	}
	
	fmt.Printf("\n✓ Both parties derived the same AES key!\n")
	fmt.Printf("Derived AES-256 key: %s...\n", 
		base64.StdEncoding.EncodeToString(aliceShared.KeyMaterial)[:20])
	
	// Now this key can be used with AES for message encryption
	fmt.Printf("\nThis %d-byte key can now be used for:\n", len(aliceShared.KeyMaterial))
	fmt.Printf("  - AES-256 encryption of messages\n")
	fmt.Printf("  - Message authentication (HMAC)\n")
	fmt.Printf("  - Perfect forward secrecy (by generating new DH keys)\n")
	
	// Show the mathematical foundation
	fmt.Println("\n=== Mathematical Foundation ===")
	fmt.Printf("Discrete Logarithm Problem: Given g, p, and g^x mod p, find x\n")
	fmt.Printf("  - This is computationally hard for large primes\n")
	fmt.Printf("  - Security relies on difficulty of this problem\n")
	fmt.Printf("  - Our prime p is %d bits (industry standard)\n", StandardDHParams.P.BitLen())
	fmt.Printf("  - Breaking this requires ~2^%d operations\n", StandardDHParams.P.BitLen()/2)
}
