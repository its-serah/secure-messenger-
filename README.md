# Secure Messenger - Academic Cryptography Project

A **from-scratch end-to-end encrypted messenger** built for academic demonstration of cryptographic principles. Implements Diffie-Hellman key exchange and AES-GCM encryption using only Go's standard library primitives.

## Project Overview

This project demonstrates:
- **From-scratch Diffie-Hellman** key exchange (2048-bit)
- **End-to-end encryption** with AES-256-GCM
- **Perfect forward secrecy** via ephemeral keys
- **Secure local storage** with encrypted SQLite
- **Cross-platform compatibility** (Windows/Mac/Linux)

## Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Flutter UI    │◄──►│  Go Backend     │◄──►│ Encrypted SQLite│
│   (Web/Desktop) │    │  REST API       │    │   Database      │
└─────────────────┘    └─────────────────┘    └─────────────────┘
```

## Cryptographic Implementation

### Key Exchange: Diffie-Hellman (From Scratch)
- **Implementation:** `backend/crypto_dh.go`
- **Curve:** 2048-bit MODP Group (RFC 3526)
- **Security:** Discrete logarithm problem
- **Features:** Public key validation, small subgroup attack prevention

### Symmetric Encryption: AES-256-GCM
- **Algorithm:** Advanced Encryption Standard with Galois/Counter Mode  
- **Key Size:** 256 bits (derived from DH shared secret)
- **Authentication:** Built-in authentication tags
- **Nonce:** Unique random nonce per message

### Security Features
- Perfect Forward Secrecy - Ephemeral keys
- Message Authentication - GCM mode integrity
- Replay Attack Prevention - Unique nonces
- Tamper Detection - Authentication tags
- Secure Storage - Database encryption

## Getting Started

### Prerequisites
- Go 1.18+ 
- Flutter SDK 3.0+
- Git

### Installation & Running

1. **Clone the repository:**
```bash
git clone https://github.com/its-serah/secure-messenger.git
cd secure-messenger
```

2. **Build and start the backend:**
```bash
cd backend
go build -o secure-messenger *.go
./secure-messenger -port 8084
```

3. **Run the Flutter UI:**
```bash
cd ../secure_messenger_app
flutter pub get
flutter run -d web-server --web-port 8095
```

4. **Access the application:**
   - Web UI: http://localhost:8095
   - Backend API: http://localhost:8084

### CLI Demo
```bash
# Test cryptographic implementation
cd backend
./secure-messenger -cli -server http://localhost:8084
```

## User Interface

The Flutter web application provides:
- **User registration** with automatic key generation
- **Contact management** with online/offline status
- **Real-time messaging** with encryption indicators
- **Encrypted/Decrypted view toggle** for educational purposes
- **Security status display** showing current cryptographic parameters

## Testing & Demonstration

### Academic Testing Flow

1. **Start both backend and frontend**
2. **Register two users** (e.g., Alice and Bob)
3. **Send encrypted messages** between users
4. **Toggle encryption view** to see ciphertexts vs plaintexts
5. **Test forward secrecy** by using ephemeral keys
6. **Verify database encryption** - all data stored as ciphertexts

### CLI Testing
```bash
# Mathematical demonstration
./secure-messenger -cli

# Interactive testing
./secure-messenger -cli -server http://localhost:8084
```

## Project Structure

```
secure-messenger/
├── backend/                 # Go backend implementation
│   ├── main.go             # HTTP server & CLI interface
│   ├── crypto_dh.go        # FROM-SCRATCH Diffie-Hellman
│   ├── crypto.go           # AES-GCM encryption wrapper
│   ├── storage.go          # Encrypted SQLite database
│   ├── api.go              # REST API endpoints
│   └── go.mod              # Go dependencies
├── secure_messenger_app/    # Flutter UI application
│   ├── lib/main.dart       # Main Flutter application
│   └── pubspec.yaml        # Flutter dependencies
├── docs/                   # Comprehensive documentation
│   └── README.md           # Technical documentation
└── README.md               # This file
```

## Security Analysis

### Implemented Protections

**Cryptographic Security:**
- 2048-bit Diffie-Hellman (equivalent to ~112-bit symmetric security)
- AES-256-GCM authenticated encryption
- Perfect forward secrecy with ephemeral keys

**Attack Resistance:**
- **Man-in-the-middle:** Public key validation
- **Replay attacks:** Unique nonces per message  
- **Message tampering:** GCM authentication tags
- **Key compromise:** Forward secrecy protection
- **Side-channel:** Constant-time operations

### Known Limitations

1. **Key Distribution:** No PKI infrastructure
2. **Metadata Protection:** Message timing visible
3. **Group Messaging:** Only 1-to-1 conversations
4. **Network Security:** No certificate pinning

## Academic Compliance

This implementation satisfies academic project requirements:

- No high-level crypto libraries (NaCl, OpenSSL, etc.)
- Go standard library only (`crypto/*` packages)
- From-scratch mathematical implementation
- Educational demonstration of cryptographic concepts
- Complete source code with comprehensive documentation

## Development

### Building from Source

**Backend:**
```bash
cd backend
go mod download
go build -o secure-messenger *.go
```

**Frontend:**
```bash
cd secure_messenger_app
flutter pub get
flutter build web
```

### Testing
```bash
# Backend tests
cd backend
go test ./...

# Integration test
./secure-messenger -cli
```

## Cross-Platform Support

This application runs identically on:
- **Windows** (.exe + Flutter Windows app)
- **macOS** (native binary + Flutter macOS app)  
- **Linux** (native binary + Flutter Linux app)
- **Web browsers** (Flutter web compilation)

## License

This project is created for academic purposes and demonstration of cryptographic concepts. Use in production environments requires additional security hardening.

## Contributing

This is an academic prototype focused on demonstrating cryptographic implementation from first principles. For educational improvements:

1. Maintain academic compliance (crypto/* only)
2. Focus on clarity and security properties  
3. Include comprehensive documentation
4. Add security analysis for changes

## Support

For questions about the cryptographic implementation:
- Review the technical documentation in `/docs/`
- Examine the mathematical implementations in `/backend/crypto_dh.go`
- Run the CLI demonstrations for step-by-step crypto operations

---

**Security Notice:** This is an educational implementation. Production use requires additional security measures including proper key distribution, certificate validation, and comprehensive security auditing.
