package gateway

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const (
	aesKeySize     = 32
	aesIVSize      = 16
	rsaCRTPrimes   = 2
	testAESDataHex = "48656c6c6f2c20576f726c6421" // "Hello, World!" in hex

	// originalDataTemplate is the 256-byte PKCS#1 v1.5 type-1 block
	// (00 01 FF*207 00 <4B BE UID> 01*32 55914510 0104 03 03 0101).
	originalDataTemplate = "0001" +
		"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" +
		"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" +
		"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" +
		"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" +
		"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" +
		"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" +
		"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" +
		"{UID}" +
		"0101010101010101010101010101010101010101010101010101010101010101" +
		"55914510010403030101"
)

var (
	// ErrInvalidKeyLength is returned when an AES key is not 32 bytes.
	ErrInvalidKeyLength = errors.New("gateway: invalid AES-256 key length")
	// ErrInvalidIVLength is returned when an AES IV is not 16 bytes.
	ErrInvalidIVLength = errors.New("gateway: invalid AES IV length")
	// ErrInvalidCiphertext is returned when CBC ciphertext is empty, unaligned, or has invalid PKCS#7 padding.
	ErrInvalidCiphertext = errors.New("gateway: invalid AES-CBC ciphertext or padding")
	// ErrRSAOperation is returned when raw RSA private signing fails.
	ErrRSAOperation = errors.New("gateway: RSA private operation failed")
)

// GenerateRandomBytes returns n cryptographically secure random bytes.
func GenerateRandomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("read random bytes: %w", err)
	}

	return buf, nil
}

// EncryptAES256CBC encrypts plaintext using AES-256-CBC with PKCS#7 padding,
// matching OpenSSL Cipher::aes_256_cbc() default behavior.
func EncryptAES256CBC(plaintext, key, iv []byte) ([]byte, error) {
	if len(key) != aesKeySize {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidKeyLength, len(key))
	}
	if len(iv) != aesIVSize {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidIVLength, len(iv))
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}

	padded := pkcs7Pad(plaintext, aes.BlockSize)
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)

	return ciphertext, nil
}

// DecryptAES256CBC decrypts AES-256-CBC ciphertext and removes PKCS#7 padding.
func DecryptAES256CBC(ciphertext, key, iv []byte) ([]byte, error) {
	if len(key) != aesKeySize {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidKeyLength, len(key))
	}
	if len(iv) != aesIVSize {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidIVLength, len(iv))
	}
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, ErrInvalidCiphertext
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}

	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)

	return pkcs7Unpad(plain, aes.BlockSize)
}

// EncryptAES256CBCHex encrypts hex-encoded data with hex-encoded AES-256 key and IV.
func EncryptAES256CBCHex(dataHex, keyHex, ivHex string) (string, error) {
	data, err := hex.DecodeString(dataHex)
	if err != nil {
		return "", fmt.Errorf("decode data hex: %w", err)
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return "", fmt.Errorf("decode key hex: %w", err)
	}
	iv, err := hex.DecodeString(ivHex)
	if err != nil {
		return "", fmt.Errorf("decode iv hex: %w", err)
	}

	encrypted, err := EncryptAES256CBC(data, key, iv)
	if err != nil {
		return "", err
	}

	return hex.EncodeToString(encrypted), nil
}

// DecryptAES256CBCHex decrypts hex-encoded ciphertext with hex-encoded AES-256 key and IV.
func DecryptAES256CBCHex(cipherHex, keyHex, ivHex string) (string, error) {
	ciphertext, err := hex.DecodeString(cipherHex)
	if err != nil {
		return "", fmt.Errorf("decode ciphertext hex: %w", err)
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return "", fmt.Errorf("decode key hex: %w", err)
	}
	iv, err := hex.DecodeString(ivHex)
	if err != nil {
		return "", fmt.Errorf("decode iv hex: %w", err)
	}

	decrypted, err := DecryptAES256CBC(ciphertext, key, iv)
	if err != nil {
		return "", err
	}

	return hex.EncodeToString(decrypted), nil
}

// TestAESKeyIV verifies that keyHex and ivHex perform a clean AES-256-CBC round-trip.
func TestAESKeyIV(keyHex, ivHex string) error {
	encrypted, err := EncryptAES256CBCHex(testAESDataHex, keyHex, ivHex)
	if err != nil {
		return err
	}
	decrypted, err := DecryptAES256CBCHex(encrypted, keyHex, ivHex)
	if err != nil {
		return err
	}
	if decrypted != testAESDataHex {
		return fmt.Errorf("%w: round-trip mismatch", ErrInvalidAESKey)
	}

	return nil
}

// GenerateLoginKey builds the DNF client login token for uid using raw RSA
// private exponentiation (matching OpenSSL RSA_private_decrypt with RSA_NO_PADDING)
// and returns the standard Base64-encoded signature.
func GenerateLoginKey(priv *rsa.PrivateKey, uid int32) (string, error) {
	if priv == nil || priv.N == nil || priv.D == nil {
		return "", fmt.Errorf("%w: nil private key", ErrRSAOperation)
	}

	uidHex := fmt.Sprintf("%010X", uint32(uid)) //nolint:gosec // matches {:010X} formatting of i32
	originalDataHex := strings.Replace(originalDataTemplate, "{UID}", uidHex, 1)

	msgBytes, err := hex.DecodeString(originalDataHex)
	if err != nil {
		return "", fmt.Errorf("%w: decode template: %w", ErrRSAOperation, err)
	}

	kSize := priv.Size()
	if len(msgBytes) != kSize {
		return "", fmt.Errorf("%w: template size %d != key size %d", ErrRSAOperation, len(msgBytes), kSize)
	}

	c := new(big.Int).SetBytes(msgBytes)
	if c.Cmp(priv.N) >= 0 {
		return "", fmt.Errorf("%w: input exceeds modulus", ErrRSAOperation)
	}

	m := rsaRawPrivate(priv, c)
	out := make([]byte, kSize)
	m.FillBytes(out)

	return base64.StdEncoding.EncodeToString(out), nil
}

// GenerateLoginParams wraps loginKey with a random per-login AES-256 key/IV and
// encrypts that random key/IV pair under the configured gateway AES-256 key.
func GenerateLoginParams(loginKey string, aesKey [aesKeySize]byte) (string, string, string, error) {
	randKey, err := GenerateRandomBytes(aesKeySize)
	if err != nil {
		return "", "", "", err
	}
	randIV, err := GenerateRandomBytes(aesIVSize)
	if err != nil {
		return "", "", "", err
	}

	encLoginKey, err := EncryptAES256CBC([]byte(loginKey), randKey, randIV)
	if err != nil {
		return "", "", "", fmt.Errorf("encrypt login key: %w", err)
	}

	combined := make([]byte, 0, aesKeySize+aesIVSize)
	combined = append(combined, randKey...)
	combined = append(combined, randIV...)

	aesIV, err := GenerateRandomBytes(aesIVSize)
	if err != nil {
		return "", "", "", err
	}

	encCombined, err := EncryptAES256CBC(combined, aesKey[:], aesIV)
	if err != nil {
		return "", "", "", fmt.Errorf("encrypt combined key: %w", err)
	}

	return hex.EncodeToString(encLoginKey), hex.EncodeToString(encCombined), hex.EncodeToString(aesIV), nil
}

// rsaRawPrivate computes c^d mod n using CRT when available.
func rsaRawPrivate(priv *rsa.PrivateKey, c *big.Int) *big.Int {
	if len(priv.Primes) == rsaCRTPrimes &&
		priv.Precomputed.Dp != nil &&
		priv.Precomputed.Dq != nil &&
		priv.Precomputed.Qinv != nil {
		p := priv.Primes[0]
		q := priv.Primes[1]

		m1 := new(big.Int).Exp(c, priv.Precomputed.Dp, p)
		m2 := new(big.Int).Exp(c, priv.Precomputed.Dq, q)

		h := new(big.Int).Sub(m1, m2)
		if h.Sign() < 0 {
			h.Add(h, p)
		}
		h.Mul(h, priv.Precomputed.Qinv)
		h.Mod(h, p)

		m := new(big.Int).Mul(h, q)
		m.Add(m, m2)
		return m
	}

	return new(big.Int).Exp(c, priv.D, priv.N)
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padLen := blockSize - (len(data) % blockSize)
	out := make([]byte, len(data)+padLen)
	copy(out, data)
	copy(out[len(data):], bytes.Repeat([]byte{byte(padLen)}, padLen)) //nolint:gosec // padLen is in [1, aes.BlockSize]

	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, ErrInvalidCiphertext
	}

	padLen := int(data[len(data)-1])
	if padLen == 0 || padLen > blockSize || padLen > len(data) {
		return nil, ErrInvalidCiphertext
	}

	for _, b := range data[len(data)-padLen:] {
		if int(b) != padLen {
			return nil, ErrInvalidCiphertext
		}
	}

	return data[:len(data)-padLen], nil
}
