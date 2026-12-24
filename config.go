package main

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
	"strings"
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
	// ErrInvalidServerGroup is returned when an entry of server_groups in Config.json is incomplete or conflicts with another.
	ErrInvalidServerGroup = errors.New("gateway: invalid server_groups")
)

// MySQLConfig mirrors the mysql object in Config.json.
type MySQLConfig struct {
	Host     string `json:"host"`
	Port     uint16 `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
}

// ServerGroupConfig mirrors one entry of server_groups in Config.json.
type ServerGroupConfig struct {
	// ID is what launchers send as server_group; 0 marks the unnamed group of a config without server_groups.
	ID   int32  `json:"id"`
	Name string `json:"name"`
	// IP is the game server address the launcher hands to the client.
	IP             string          `json:"ip"`
	MySQL          MySQLConfig     `json:"mysql"`
	PrivateKeyFile string          `json:"private_key"`
	RSAPrivate     *rsa.PrivateKey `json:"-"`
}

// Config holds the runtime configuration loaded from Config.json and its private keys.
type Config struct {
	Port      uint16 `json:"port"`
	AESKeyHex string `json:"aes_key"`
	// MySQL is only used when server_groups is absent.
	MySQL MySQLConfig `json:"mysql"`
	// ServerGroups always has at least one entry after LoadConfig.
	ServerGroups []ServerGroupConfig `json:"server_groups"`
	AESKey       [aesKeySize]byte    `json:"-"`
}

// LoadConfig reads Config.json from dir, validates the AES key with a
// round-trip test, and loads the RSA private key of every server group.
// Without server_groups, the top-level mysql and privatekey.pem form a single group.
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

	if len(cfg.ServerGroups) == 0 {
		cfg.ServerGroups = []ServerGroupConfig{{MySQL: cfg.MySQL, PrivateKeyFile: privateKeyFileName}}
	} else if groupErr := validateServerGroups(cfg.ServerGroups); groupErr != nil {
		return nil, groupErr
	}

	for i := range cfg.ServerGroups {
		group := &cfg.ServerGroups[i]
		keyPath := group.PrivateKeyFile
		if !filepath.IsAbs(keyPath) {
			keyPath = filepath.Join(dir, keyPath)
		}
		priv, keyErr := LoadRSAPrivateKey(keyPath)
		if keyErr != nil {
			return nil, keyErr
		}
		group.RSAPrivate = priv
	}

	if keyErr := checkSharedKeys(cfg.ServerGroups); keyErr != nil {
		return nil, keyErr
	}

	return &cfg, nil
}

func validateServerGroups(groups []ServerGroupConfig) error {
	seen := make(map[int32]bool, len(groups))
	for i, group := range groups {
		switch {
		case group.ID <= 0:
			return fmt.Errorf("%w: entry %d: id must be a positive integer", ErrInvalidServerGroup, i+1)
		case seen[group.ID]:
			return fmt.Errorf("%w: id %d is used more than once", ErrInvalidServerGroup, group.ID)
		case strings.TrimSpace(group.Name) == "":
			return fmt.Errorf("%w: id %d: name is required", ErrInvalidServerGroup, group.ID)
		case strings.TrimSpace(group.IP) == "":
			return fmt.Errorf("%w: id %d: ip is required", ErrInvalidServerGroup, group.ID)
		case group.MySQL.Host == "":
			return fmt.Errorf("%w: id %d: mysql.host is required", ErrInvalidServerGroup, group.ID)
		case group.PrivateKeyFile == "":
			return fmt.Errorf("%w: id %d: private_key is required", ErrInvalidServerGroup, group.ID)
		}
		seen[group.ID] = true
	}

	return nil
}

// checkSharedKeys rejects groups that share a key but not a database. A login
// token carries only the UID, and every database numbers its accounts from the
// same start, so a token of one group would log in as a stranger in the other.
func checkSharedKeys(groups []ServerGroupConfig) error {
	for i, a := range groups {
		for _, b := range groups[i+1:] {
			sameDatabase := a.MySQL.Host == b.MySQL.Host && a.MySQL.Port == b.MySQL.Port
			if !sameDatabase && a.RSAPrivate.Equal(b.RSAPrivate) {
				return fmt.Errorf(
					"%w: id %d and id %d use different databases and must not share a private key",
					ErrInvalidServerGroup, a.ID, b.ID,
				)
			}
		}
	}

	return nil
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
