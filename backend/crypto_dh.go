package main

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
)

// DHParameters represents the public Diffie-Hellman parameters (p, g)
type DHParameters struct {
	P *big.Int // Large prime modulus
	G *big.Int // Generator
}

// DHKeyPair represents a Diffie-Hellman key pair
type DHKeyPair struct {
	PrivateKey *big.Int // x (secret exponent)
	PublicKey  *big.Int // g^x mod p
	Params     *DHParameters
}

// DHSharedSecret represents the computed shared secret
type DHSharedSecret struct {
	Secret    *big.Int // g^(xy) mod p
	KeyMaterial []byte  // Derived key material via KDF
}

// Standard 2048-bit DH parameters (RFC 3526 Group 14)
// These are well-known safe primes used in real cryptographic protocols
var StandardDHParams = &DHParameters{
	// 2048-bit MODP Group (RFC 3526)
	P: mustParseBigInt("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
		"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
		"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
		"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
		"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
		"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
		"83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
		"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
		"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
		"DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
		"15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16),
	G: big.NewInt(2), // Generator 2
}

// mustParseBigInt parses a hex string into a big.Int, panics on error
func mustParseBigInt(s string, base int) *big.Int {
	n, ok := new(big.Int).SetString(s, base)
	if !ok {
		panic("Failed to parse big integer: " + s)
	}
	return n
}

// GenerateDHKeyPair generates a new Diffie-Hellman key pair
func GenerateDHKeyPair(params *DHParameters) (*DHKeyPair, error) {
	// Generate random private key x in range [2, p-2]
	// We need x to be in the range [2, p-2] for security
	privateKey, err := generateRandomExponent(params.P)
	if err != nil {
		return nil, fmt.Errorf("failed to generate private key: %w", err)
	}

	// Compute public key: g^x mod p using fast modular exponentiation
	publicKey := new(big.Int).Exp(params.G, privateKey, params.P)

	return &DHKeyPair{
		PrivateKey: privateKey,
		PublicKey:  publicKey,
		Params:     params,
	}, nil
}

// generateRandomExponent generates a random exponent in range [2, p-2]
func generateRandomExponent(p *big.Int) (*big.Int, error) {
	// Create range: p-3 (since we want [2, p-2])
	max := new(big.Int).Sub(p, big.NewInt(3))
	
	// Generate random number in [0, p-3]
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return nil, err
	}
	
	// Add 2 to get range [2, p-2]
	return n.Add(n, big.NewInt(2)), nil
}

// ComputeDHSharedSecret computes the Diffie-Hellman shared secret
func ComputeDHSharedSecret(ourPrivateKey *big.Int, theirPublicKey *big.Int, params *DHParameters) (*DHSharedSecret, error) {
	// Validate the other party's public key
	if err := validateDHPublicKey(theirPublicKey, params); err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}

	// Compute shared secret: (g^y)^x mod p = g^(xy) mod p
	sharedSecret := new(big.Int).Exp(theirPublicKey, ourPrivateKey, params.P)

	// Derive key material using a Key Derivation Function (KDF)
	keyMaterial := deriveKeyMaterial(sharedSecret, 32) // 32 bytes for AES-256

	return &DHSharedSecret{
		Secret:      sharedSecret,
		KeyMaterial: keyMaterial,
	}, nil
}

// validateDHPublicKey validates a Diffie-Hellman public key
func validateDHPublicKey(publicKey *big.Int, params *DHParameters) error {
	// Check that public key is in valid range: 2 <= publicKey <= p-2
	if publicKey.Cmp(big.NewInt(2)) < 0 {
		return errors.New("public key too small")
	}
	
	pMinus2 := new(big.Int).Sub(params.P, big.NewInt(2))
	if publicKey.Cmp(pMinus2) > 0 {
		return errors.New("public key too large")
	}

	// For additional security with safe primes, we could check that
	// publicKey^((p-1)/2) mod p != 1 to ensure it generates a large subgroup
	// This prevents small subgroup attacks
	
	return nil
}

// deriveKeyMaterial derives cryptographic key material from the shared secret
// This implements a simple KDF using SHA-256 (in practice, use HKDF)
func deriveKeyMaterial(sharedSecret *big.Int, keyLength int) []byte {
	// Convert shared secret to bytes
	secretBytes := sharedSecret.Bytes()
	
	// Simple KDF: Hash the shared secret
	// In practice, use HKDF or PBKDF2 for better security
	hash := sha256.Sum256(secretBytes)
	
	if keyLength <= 32 {
		return hash[:keyLength]
	}
	
	// For longer keys, hash multiple times
	result := make([]byte, 0, keyLength)
	counter := 0
	
	for len(result) < keyLength {
		// Hash(secret || counter)
		data := append(secretBytes, byte(counter))
		hash := sha256.Sum256(data)
		
		remaining := keyLength - len(result)
		if remaining >= 32 {
			result = append(result, hash[:]...)
		} else {
			result = append(result, hash[:remaining]...)
		}
		counter++
	}
	
	return result
}

// DHPublicKeyToBytes serializes a DH public key to bytes
func DHPublicKeyToBytes(publicKey *big.Int) []byte {
	return publicKey.Bytes()
}

// DHPublicKeyFromBytes deserializes a DH public key from bytes
func DHPublicKeyFromBytes(keyBytes []byte, params *DHParameters) (*big.Int, error) {
	publicKey := new(big.Int).SetBytes(keyBytes)
	
	// Validate the reconstructed key
	if err := validateDHPublicKey(publicKey, params); err != nil {
		return nil, err
	}
	
	return publicKey, nil
}

// PerformDHKeyExchange performs a complete DH key exchange between two parties
// This is a demonstration function showing the full protocol
func PerformDHKeyExchange() error {
	fmt.Println("=== Diffie-Hellman Key Exchange Demonstration ===")
	
	// Use standard DH parameters
	params := StandardDHParams
	fmt.Printf("Using DH parameters:\n")
	fmt.Printf("  Prime p: %d bits\n", params.P.BitLen())
	fmt.Printf("  Generator g: %s\n", params.G.String())
	
	// Alice generates her key pair
	fmt.Println("\n1. Alice generates her key pair...")
	aliceKeyPair, err := GenerateDHKeyPair(params)
	if err != nil {
		return fmt.Errorf("Alice key generation failed: %w", err)
	}
	fmt.Printf("  Alice's private key (x): %d bits\n", aliceKeyPair.PrivateKey.BitLen())
	fmt.Printf("  Alice's public key (g^x mod p): %d bits\n", aliceKeyPair.PublicKey.BitLen())
	
	// Bob generates his key pair
	fmt.Println("\n2. Bob generates his key pair...")
	bobKeyPair, err := GenerateDHKeyPair(params)
	if err != nil {
		return fmt.Errorf("Bob key generation failed: %w", err)
	}
	fmt.Printf("  Bob's private key (y): %d bits\n", bobKeyPair.PrivateKey.BitLen())
	fmt.Printf("  Bob's public key (g^y mod p): %d bits\n", bobKeyPair.PublicKey.BitLen())
	
	// Alice and Bob exchange public keys (this would happen over the network)
	fmt.Println("\n3. Public key exchange...")
	fmt.Printf("  Alice sends her public key to Bob\n")
	fmt.Printf("  Bob sends his public key to Alice\n")
	
	// Alice computes the shared secret
	fmt.Println("\n4. Alice computes shared secret...")
	aliceSharedSecret, err := ComputeDHSharedSecret(
		aliceKeyPair.PrivateKey,
		bobKeyPair.PublicKey,
		params,
	)
	if err != nil {
		return fmt.Errorf("Alice shared secret computation failed: %w", err)
	}
	
	// Bob computes the shared secret
	fmt.Println("5. Bob computes shared secret...")
	bobSharedSecret, err := ComputeDHSharedSecret(
		bobKeyPair.PrivateKey,
		aliceKeyPair.PublicKey,
		params,
	)
	if err != nil {
		return fmt.Errorf("Bob shared secret computation failed: %w", err)
	}
	
	// Verify that both parties computed the same shared secret
	fmt.Println("\n6. Verifying shared secrets match...")
	if aliceSharedSecret.Secret.Cmp(bobSharedSecret.Secret) != 0 {
		return errors.New("shared secrets do not match!")
	}
	
	fmt.Printf("✓ Shared secrets match!\n")
	fmt.Printf("  Shared secret: %d bits\n", aliceSharedSecret.Secret.BitLen())
	fmt.Printf("  Derived AES key: %d bytes\n", len(aliceSharedSecret.KeyMaterial))
	
	// Show the mathematical relationship
	fmt.Println("\n=== Mathematical Verification ===")
	fmt.Println("Alice computed: (g^y)^x mod p")
	fmt.Println("Bob computed:   (g^x)^y mod p")
	fmt.Println("Both equal:     g^(xy) mod p")
	fmt.Printf("Result: %s... (truncated)\n", 
		aliceSharedSecret.Secret.String()[:50])
	
	return nil
}

// ModularExponentiation performs fast modular exponentiation: base^exp mod mod
// This demonstrates the mathematical operation at the heart of DH
func ModularExponentiation(base, exp, mod *big.Int) *big.Int {
	// This is what Go's big.Int.Exp does internally, but let's show the concept
	
	// Method: Binary exponentiation (square-and-multiply)
	// This reduces O(n) multiplications to O(log n)
	
	result := big.NewInt(1)
	base = new(big.Int).Mod(base, mod) // Reduce base modulo mod
	
	// Work through bits of exponent from least significant to most significant
	exp = new(big.Int).Set(exp) // Copy to avoid modifying original
	
	for exp.Sign() > 0 {
		// If current bit is 1, multiply result by current base
		if new(big.Int).And(exp, big.NewInt(1)).Cmp(big.NewInt(1)) == 0 {
			result.Mul(result, base)
			result.Mod(result, mod)
		}
		
		// Square the base and shift exponent right by 1 bit
		base.Mul(base, base)
		base.Mod(base, mod)
		exp.Rsh(exp, 1)
	}
	
	return result
}

// DemonstrateModularArithmetic shows the mathematical concepts
func DemonstrateModularArithmetic() {
	fmt.Println("=== Modular Arithmetic Demonstration ===")
	
	// Small example for clarity
	p := big.NewInt(23)  // Small prime
	g := big.NewInt(5)   // Generator
	
	fmt.Printf("Working in the finite field Z_%s with generator %s\n", p, g)
	
	// Show powers of generator
	fmt.Println("\nPowers of generator:")
	for i := 1; i <= 10; i++ {
		exp := big.NewInt(int64(i))
		result := new(big.Int).Exp(g, exp, p)
		fmt.Printf("  %s^%d mod %s = %s\n", g, i, p, result)
	}
	
	// Demonstrate DH with small numbers
	fmt.Println("\nDiffie-Hellman with small numbers:")
	aliceSecret := big.NewInt(6)  // Alice's private key
	bobSecret := big.NewInt(15)   // Bob's private key
	
	// Compute public keys
	alicePublic := new(big.Int).Exp(g, aliceSecret, p)  // g^6 mod 23
	bobPublic := new(big.Int).Exp(g, bobSecret, p)      // g^15 mod 23
	
	fmt.Printf("Alice: private=%s, public=%s^%s mod %s = %s\n", 
		aliceSecret, g, aliceSecret, p, alicePublic)
	fmt.Printf("Bob:   private=%s, public=%s^%s mod %s = %s\n", 
		bobSecret, g, bobSecret, p, bobPublic)
	
	// Compute shared secrets
	aliceShared := new(big.Int).Exp(bobPublic, aliceSecret, p)    // (g^15)^6 mod 23
	bobShared := new(big.Int).Exp(alicePublic, bobSecret, p)      // (g^6)^15 mod 23
	
	fmt.Printf("Alice computes: (%s)^%s mod %s = %s\n", 
		bobPublic, aliceSecret, p, aliceShared)
	fmt.Printf("Bob computes:   (%s)^%s mod %s = %s\n", 
		alicePublic, bobSecret, p, bobShared)
	fmt.Printf("Shared secret: %s\n", aliceShared)
	
	if aliceShared.Cmp(bobShared) == 0 {
		fmt.Println("✓ Shared secrets match!")
	} else {
		fmt.Println("✗ Error: Shared secrets don't match!")
	}
}
