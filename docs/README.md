# Secure Messenger - End-to-End Encrypted Academic Prototype

A minimal end-to-end encrypted messenger built for academic demonstration, showcasing cryptographic primitives implemented using only Go's standard library `crypto/*` packages.

## Project Overview

This project implements a secure messenger with the following key features:

- **End-to-end encryption** using ECDH key exchange and AES-GCM
- **Perfect forward secrecy** via ephemeral keys
- **Authenticated encryption** with nonce reuse prevention
- **Secure local storage** with encrypted SQLite database
- **Academic-compliant implementation** using only Go's built-in crypto primitives
- **Web UI demonstration** showing encrypted vs decrypted data

## Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Web UI        │    │  Go Backend     │    │ Encrypted SQLite│
│   (HTML/JS)     │◄──►│  REST API       │◄──►│   Database      │
│                 │    │                 │    │                 │
└─────────────────┘    └─────────────────┘    └─────────────────┘
                              │
                        ┌─────────────────┐
                        │  CLI Interface  │
                        │   (Demo/Test)   │
                        └─────────────────┘
```

## Cryptographic Implementation

### Key Exchange: ECDH (Elliptic Curve Diffie-Hellman)

- **Curve:** NIST P-256 (secp256r1) 
- **Implementation:** `crypto/ecdsa` and `crypto/elliptic`
- **Process:**
  1. Each user generates an ECDSA key pair
  2. Public keys are exchanged via the server
  3. Shared secret is computed: `sharedSecret = privateKey₁ × publicKey₂`
  4. AES key is derived: `AES_KEY = SHA256(sharedSecret)`

```go
// Key generation
privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

// Shared secret derivation
sharedX, _ := publicKey.Curve.ScalarMult(publicKey.X, publicKey.Y, privateKey.D.Bytes())
aesKey := sha256.Sum256(sharedX.Bytes())
```

### Symmetric Encryption: AES-256-GCM

- **Algorithm:** Advanced Encryption Standard with Galois/Counter Mode
- **Key Size:** 256 bits (derived from ECDH)
- **Implementation:** `crypto/aes` and `crypto/cipher`
- **Features:**
  - Authenticated encryption (confidentiality + integrity)
  - Built-in authentication tag prevents tampering
  - Random nonce per message prevents replay attacks

```go
// Encryption process
block, _ := aes.NewCipher(sessionKey.Key)
gcm, _ := cipher.NewGCM(block)
nonce := make([]byte, gcm.NonceSize())
rand.Read(nonce)
ciphertext := gcm.Seal(nil, nonce, plaintext, nil)
```

### Perfect Forward Secrecy

- **Ephemeral Keys:** New ECDH key pair generated per message session
- **Implementation:** Old keys are deleted after use
- **Benefit:** Past messages remain secure even if long-term keys are compromised
- **Cleanup:** Background routine removes expired ephemeral keys

### Message Authentication

- **GCM Mode:** Provides built-in authentication tags
- **Key Verification:** SHA256 hash of derived keys for verification
- **Tamper Detection:** Any modification to ciphertext fails decryption

### Nonce Management

- **Generation:** Cryptographically secure random nonces via `crypto/rand`
- **Size:** 96-bit nonces (GCM standard)
- **Uniqueness:** Each message gets a unique nonce
- **Storage:** Nonces stored with ciphertext for decryption

## Secure Storage

### Database Encryption

All local data is encrypted at rest using AES-256-GCM:

- **Master Key:** Derived from user password via SHA256
- **Schema:** Separate encryption per table row
- **Data Protected:**
  - User contacts and public keys
  - Message ciphertexts and metadata
  - Session keys (encrypted again)

### Storage Schema

```sql
-- Contacts table (encrypted)
CREATE TABLE contacts (
    user_id TEXT PRIMARY KEY,
    encrypted_data BLOB NOT NULL,  -- JSON: {public_key, nickname, added}
    nonce BLOB NOT NULL,
    created_at INTEGER NOT NULL
);

-- Messages table (encrypted)
CREATE TABLE messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_user TEXT NOT NULL,
    to_user TEXT NOT NULL,
    encrypted_data BLOB NOT NULL,  -- JSON: {ciphertext, nonce, auth_tag, session_hash}
    nonce BLOB NOT NULL,
    created_at INTEGER NOT NULL
);

-- Session keys table (encrypted)
CREATE TABLE session_keys (
    user_pair TEXT PRIMARY KEY,   -- "userA:userB"
    encrypted_data BLOB NOT NULL, -- JSON: {key_data, key_hash, is_ephemeral}
    nonce BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    last_used INTEGER NOT NULL
);
```

## Getting Started

### Prerequisites

- Go 1.18+ installed
- CGO enabled (for SQLite)

### Building and Running

1. **Build the application:**
```bash
cd secure-messenger/backend
go build -o secure-messenger
```

2. **Start the server:**
```bash
./secure-messenger -port 8081
```

3. **Run CLI demo:**
```bash
./secure-messenger -cli -server http://localhost:8081
```

4. **Open Web UI:**
```bash
# In another terminal, serve the UI
cd ../ui
python3 -m http.server 8000
# Open http://localhost:8000 in browser
```

### Command Line Options

```bash
./secure-messenger [options]

Options:
  -port int        HTTP server port (default 8080)
  -db string       SQLite database path (default "messenger.db")
  -dbpass string   Database encryption password
  -cli             Run in CLI test mode
  -server string   Server address for CLI mode
```

## Testing and Demonstration

### CLI Test Output

The CLI demo shows complete end-to-end encryption flow:

```
=== Secure Messenger CLI Test ===

1. Registering users...
✓ Alice registered with public key: BGMmZrGJpr34C0UPEVNv...
✓ Bob registered with public key: BA1wTY0w10HOlNcBqy28...

2. Performing key exchange...
✓ Alice-Bob key exchange successful
✓ Bob-Alice key exchange successful

3. Sending encrypted messages...
✓ Alice → Bob: "Hello Bob! This message is encrypted end-to-end."
  Encrypted: b9nTzkDq6DGq0WViw6/TUvV7Qc8gwG...
✓ Alice → Bob (ephemeral): "Perfect forward secrecy message!"
  Encrypted: 7znphCHq80NQyqdl74/MEozjHkda/k...

4. Retrieving and decrypting messages...
✓ Retrieved 2 messages with successful decryption
```

### Web UI Features

The web interface demonstrates:

- User registration with public key display
- Message encryption with visible ciphertext
- Side-by-side encrypted vs decrypted view
- Ephemeral key toggle for forward secrecy
- Real-time server status monitoring

## API Endpoints

### Core Messaging APIs

### POST /register
Register a new user and generate key pair.

**Request:**
```json
{
    "user_id": "alice",
    "nickname": "Alice Smith"
}
```

**Response:**
```json
{
    "success": true,
    "message": "User registered successfully",
    "public_key": "BGMmZrGJpr34C0UPEVNvYzQw..."
}
```

### POST /key-exchange
Perform ECDH key exchange between users.

**Request:**
```json
{
    "user_id": "alice",
    "public_key": "BA1wTY0w10HOlNcBqy28..."
}
```

### POST /send
Send encrypted message between users.

**Request:**
```json
{
    "from_user": "alice",
    "to_user": "bob", 
    "message": "Hello, this is encrypted!",
    "ephemeral": true
}
```

**Response:**
```json
{
    "success": true,
    "message_id": 123,
    "ciphertext": "b9nTzkDq6DGq0WViw6/TUvV7...",
    "nonce": "1nnJ63I/pG1HIBwi..."
}
```

### POST /messages
Retrieve and decrypt message history.

**Request:**
```json
{
    "user_a": "alice",
    "user_b": "bob",
    "limit": 20
}
```

### GET /users
List all registered users with online status.

### Group Messaging APIs

### POST /group/create
Create a new secure messaging group.

**Request:**
```json
{
    "group_id": "team-alpha",
    "group_name": "Team Alpha",
    "creator_id": "alice"
}
```

**Response:**
```json
{
    "success": true,
    "message": "Group created successfully",
    "group": {
        "group_id": "team-alpha",
        "member_count": 1,
        "key_generation": 1
    }
}
```

### POST /group/add-member
Add a member to a group.

**Request:**
```json
{
    "group_id": "team-alpha",
    "adder_id": "alice",
    "new_user_id": "bob",
    "nickname": "Bob"
}
```

### POST /group/send
Send a message to a group.

**Request:**
```json
{
    "group_id": "team-alpha",
    "sender_id": "alice",
    "content": "Hello team!"
}
```

### GET /group/info?group_id=team-alpha
Get information about a group.

### Double Ratchet APIs

### POST /ratchet/init
Initialize a Double Ratchet session.

**Request:**
```json
{
    "session_id": "alice-bob-ratchet",
    "remote_user_id": "bob",
    "shared_key": "base64-encoded-shared-key"
}
```

### POST /ratchet/send
Send a message using Double Ratchet encryption.

**Request:**
```json
{
    "session_id": "alice-bob-ratchet",
    "plaintext": "Secret message with perfect forward secrecy"
}
```

### Metadata Protection APIs

### POST /metadata/configure
Configure metadata protection settings.

**Request:**
```json
{
    "min_padding": 32,
    "max_padding": 128,
    "timing_jitter_ms": 200,
    "dummy_traffic": true,
    "normalize_size": true,
    "target_size": 2048,
    "cover_traffic_rate": 15.0
}
```

### Secure Storage APIs

### POST /secure-storage/store
Store a key securely with enhanced protection.

**Request:**
```json
{
    "key_id": "session-key-alice-bob",
    "key_data": "base64-encoded-key-data",
    "metadata": {
        "key_type": "session",
        "user_id": "alice",
        "expires_at": 1672531200,
        "backup_level": "encrypted"
    }
}
```

### GET /secure-storage/retrieve?key_id=session-key-alice-bob&user_id=alice
Retrieve a securely stored key.

### Security Monitoring APIs

### POST /security/audit-logs
Retrieve security audit logs for compliance and threat analysis.

## Security Analysis

### Strengths

**Strong Cryptographic Primitives**
- NIST-approved P-256 curve for ECDH
- AES-256-GCM for authenticated encryption
- Cryptographically secure random generation

**Perfect Forward Secrecy**
- Ephemeral keys ensure past message security
- Automatic cleanup of expired keys

**Defense Against Attacks**
- **Replay attacks:** Prevented by unique nonces
- **Tampering:** Detected by GCM authentication tags
- **Man-in-the-middle:** Public key verification
- **Passive eavesdropping:** All data encrypted

**Secure Storage**
- Local encryption of all persistent data
- No plaintext storage anywhere

### Limitations and Future Work

**Current Limitations:**

1. **Key Distribution:** No PKI or key fingerprint verification
2. **Metadata Protection:** Message timing and sizes visible
3. **Group Messaging:** Only supports 1-to-1 conversations
4. **Mobile Security:** No secure enclave usage
5. **Network Security:** No certificate pinning

**Future Enhancements:**

1. **Double Ratchet Protocol** (Signal-style)
   - Continuous key rotation
   - Self-healing key derivation
   - Break-in recovery

2. **Metadata Protection**
   - Message padding and timing obfuscation
   - Onion routing integration
   - Traffic analysis resistance

3. **Advanced Key Management**
   - X3DH key agreement protocol
   - Out-of-band key verification
   - Key backup and recovery

4. **Group Messaging**
   - Sender keys for group encryption
   - Forward-secure group protocols
   - Member addition/removal

5. **Mobile Security**
   - Hardware security module integration
   - Secure key storage
   - Attestation and integrity checking

## Academic Compliance

This implementation satisfies academic project requirements:

- **No high-level crypto libraries** (NaCl, OpenSSL)
- **Go crypto/* packages only**
- **Educational implementation** with clear code flow
- **Demonstrable security properties**
- **Complete source code availability**
- **Comprehensive documentation**

## Development Notes

### Code Organization

```
secure-messenger/
├── backend/              # Go backend application
│   ├── main.go          # Server and CLI interface
│   ├── crypto.go        # Cryptographic primitives
│   ├── storage.go       # Encrypted database layer
│   ├── api.go           # REST API handlers
│   └── go.mod           # Dependencies
├── ui/                  # Web interface
│   └── index.html       # Single-page application
└── docs/               # Documentation
    └── README.md       # This file
```

### Dependencies

**Go Modules:**
- `github.com/mattn/go-sqlite3` - SQLite driver (CGO-based)

**Go Standard Library:**
- `crypto/aes` - AES encryption
- `crypto/cipher` - GCM mode
- `crypto/ecdsa` - ECDSA operations
- `crypto/elliptic` - Elliptic curve math
- `crypto/rand` - Secure randomness
- `crypto/sha256` - Hash functions
- `database/sql` - Database interface
- `net/http` - HTTP server
- `encoding/json` - JSON marshaling

### Testing

Run the complete test suite:

```bash
# Unit tests (if implemented)
go test ./...

# Integration test via CLI
./secure-messenger -cli

# Manual testing via Web UI
open http://localhost:8000
```

## License

This project is created for academic purposes and demonstration of cryptographic concepts. Use in production environments is not recommended without additional security hardening.

## Contributing

This is an academic prototype. For educational improvements:

1. Focus on clarity and security properties
2. Maintain academic compliance (crypto/* only)
3. Add comprehensive comments
4. Include security analysis for changes

## Support

For questions about the cryptographic implementation or academic use cases, refer to:

- Go crypto package documentation: https://pkg.go.dev/crypto
- NIST cryptographic standards: https://csrc.nist.gov/
- Academic cryptography resources: Crypto 101, Applied Cryptography

---

**Security Notice:** This is an educational implementation. Production use requires additional security measures including key distribution infrastructure, certificate validation, traffic analysis protection, and comprehensive security auditing.
