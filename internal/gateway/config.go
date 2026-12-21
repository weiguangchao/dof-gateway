// Package gateway implements dof-gateway, the HTTP login and account
// registration gateway for DNF 1031.
package gateway

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	configFileName     = "Config.json"
	privateKeyFileName = "privatekey.pem"
)

var (
	// ErrInvalidAESKey is returned when aes_key in Config.json is malformed or fails self-test.
	ErrInvalidAESKey = errors.New("gateway: invalid aes_key")
	// ErrInvalidPrivateKey is returned when privatekey.pem cannot be parsed as an RSA private key.
	ErrInvalidPrivateKey = errors.New("gateway: invalid RSA private key PEM")
)

// MySQLConfig mirrors the mysql object in Config.json.
type MySQLConfig struct {
	Host     string `json:"host"`
	Port     uint16 `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
}

// Config holds the runtime configuration loaded from Config.json and privatekey.pem.
type Config struct {
	Port       uint16           `json:"port"`
	AESKeyHex  string           `json:"aes_key"`
	MySQL      MySQLConfig      `json:"mysql"`
	AESKey     [aesKeySize]byte `json:"-"`
	RSAPrivate *rsa.PrivateKey  `json:"-"`
}

// LoadConfig reads Config.json and privatekey.pem from dir, validates the AES
// key with a round-trip test, and parses the RSA private key.
func LoadConfig(dir string) (*Config, error) {
	cfgPath := filepath.Clean(filepath.Join(dir, configFileName))

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", cfgPath, err)
	}

	var cfg Config
	if unmarshalErr := json.Unmarshal(raw, &cfg); unmarshalErr != nil {
		return nil, fmt.Errorf("parse %s: %w", cfgPath, unmarshalErr)
	}

	keyBytes, err := hex.DecodeString(cfg.AESKeyHex)
	if err != nil || len(keyBytes) != aesKeySize {
		return nil, fmt.Errorf("%w: must be %d hex bytes", ErrInvalidAESKey, aesKeySize)
	}
	copy(cfg.AESKey[:], keyBytes)

	testIV, err := GenerateRandomBytes(aesIVSize)
	if err != nil {
		return nil, fmt.Errorf("generate test IV: %w", err)
	}
	if testErr := TestAESKeyIV(cfg.AESKeyHex, hex.EncodeToString(testIV)); testErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAESKey, testErr)
	}

	priv, err := LoadRSAPrivateKey(filepath.Join(dir, privateKeyFileName))
	if err != nil {
		return nil, err
	}
	cfg.RSAPrivate = priv

	return &cfg, nil
}

// LoadRSAPrivateKey reads and parses an RSA private key from a PEM file
// (supports both PKCS#8 "PRIVATE KEY" and PKCS#1 "RSA PRIVATE KEY").
func LoadRSAPrivateKey(path string) (*rsa.PrivateKey, error) {
	cleanPath := filepath.Clean(path)

	data, err := os.ReadFile(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", cleanPath, err)
	}

	return ParseRSAPrivateKey(data)
}

// ParseRSAPrivateKey parses PEM-encoded PKCS#8 or PKCS#1 RSA private key bytes.
func ParseRSAPrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, ErrInvalidPrivateKey
	}

	if keyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		priv, ok := keyAny.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: PKCS#8 key is not RSA", ErrInvalidPrivateKey)
		}
		priv.Precompute()
		return priv, nil
	}

	priv, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPrivateKey, err)
	}
	priv.Precompute()

	return priv, nil
}
