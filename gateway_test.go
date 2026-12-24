package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testAESKeyHex = "0e1a0dfd7c7d406cc3db4ca41017c46172cb94378962904a5039339c3fe5aade"
	testAESIVHex  = "d1cc3130c1c8111d9383cfd932b702d7"
	testRSAKeyBit = 2048
)

type memAccount struct {
	uid          int32
	passwordHash string
	inited       bool
}

type memStore struct {
	mu        sync.Mutex
	nextUID   int32
	accounts  map[string]*memAccount
	existsErr error
	createErr error
	initErr   error
	findErr   error
}

func newMemStore() *memStore {
	return &memStore{
		nextUID:  18000000,
		accounts: make(map[string]*memAccount),
	}
}

func (m *memStore) UserExists(_ context.Context, username string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.existsErr != nil {
		return false, m.existsErr
	}
	_, ok := m.accounts[username]
	return ok, nil
}

func (m *memStore) CreateAccount(_ context.Context, username, passwordHash string) (int32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.createErr != nil {
		return 0, m.createErr
	}
	uid := m.nextUID
	m.nextUID++
	m.accounts[username] = &memAccount{
		uid:          uid,
		passwordHash: passwordHash,
	}
	return uid, nil
}

func (m *memStore) InitUserData(_ context.Context, uid int32) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.initErr != nil {
		return m.initErr
	}
	for _, acc := range m.accounts {
		if acc.uid == uid {
			acc.inited = true
			return nil
		}
	}
	return errors.New("uid not found")
}

func (m *memStore) FindUserByCredentials(_ context.Context, username, passwordHash string) (int32, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.findErr != nil {
		return 0, false, m.findErr
	}
	acc, ok := m.accounts[username]
	if !ok || acc.passwordHash != passwordHash {
		return 0, false, nil
	}
	return acc.uid, true, nil
}

func (m *memStore) Close() error {
	return nil
}

type garenaAuthData struct {
	UID            uint32
	Timestamp      uint32
	GCAType        uint16
	GoldMemberType uint8
	MobileAuth     uint8
}

// decryptGarenaToken verifies a Base64 login token with an RSA public key using
// OpenSSL-equivalent RSA_public_decrypt(RSA_PKCS1_PADDING) and unpacks the DNF
// GarenaAuthData payload.
func decryptGarenaToken(t *testing.T, pubPEM []byte, tokenB64 string) garenaAuthData {
	t.Helper()

	block, _ := pem.Decode(pubPEM)
	if block == nil {
		t.Fatal("invalid public key PEM")
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse PKIX public key: %v", err)
	}
	pub, ok := pubAny.(*rsa.PublicKey)
	if !ok {
		t.Fatal("public key is not RSA")
	}

	raw, err := base64.StdEncoding.DecodeString(tokenB64)
	if err != nil {
		t.Fatalf("base64 decode token: %v", err)
	}
	k := pub.Size()
	if len(raw) != k {
		t.Fatalf("token raw len = %d, want %d", len(raw), k)
	}

	c := new(big.Int).SetBytes(raw)
	m := new(big.Int).Exp(c, big.NewInt(int64(pub.E)), pub.N)
	em := make([]byte, k)
	m.FillBytes(em)

	if len(em) < 11 || em[0] != 0x00 || em[1] != 0x01 {
		t.Fatalf("invalid PKCS#1 type 1 prefix: %x", em[:min(4, len(em))])
	}
	idx := 2
	for idx < len(em) && em[idx] == 0xff {
		idx++
	}
	if idx-2 < 8 || idx >= len(em) || em[idx] != 0x00 {
		t.Fatalf("invalid PKCS#1 type 1 padding separator at %d", idx)
	}

	plain := em[idx+1:]
	if len(plain) == 0 || len(plain) > 0x68 {
		t.Fatalf("invalid plain len %d", len(plain))
	}

	var buf [0x68]byte
	copy(buf[:], plain[:len(plain)-1])

	return garenaAuthData{
		UID:            binary.BigEndian.Uint32(buf[0:4]),
		Timestamp:      binary.BigEndian.Uint32(buf[0x24:0x28]),
		GCAType:        binary.BigEndian.Uint16(buf[0x28:0x2a]),
		GoldMemberType: buf[0x2a],
		MobileAuth:     buf[0x2c],
	}
}

func mustGenerateTestKey(t *testing.T) (*rsa.PrivateKey, []byte, []byte, []byte) {
	t.Helper()

	priv, err := rsa.GenerateKey(rand.Reader, testRSAKeyBit)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal PKCS8: %v", err)
	}
	pkcs8PEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER})

	pkcs1PEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(priv),
	})

	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal PKIX public key: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	return priv, pkcs8PEM, pkcs1PEM, pubPEM
}

func makeTestConfig(t *testing.T, priv *rsa.PrivateKey) *Config {
	t.Helper()

	keyBytes, err := hex.DecodeString(testAESKeyHex)
	if err != nil {
		t.Fatalf("decode test AES key: %v", err)
	}
	var keyArr [32]byte
	copy(keyArr[:], keyBytes)

	return &Config{
		Port:         8000,
		AESKeyHex:    testAESKeyHex,
		AESKey:       keyArr,
		ServerGroups: []ServerGroupConfig{{RSAPrivate: priv}},
	}
}

// newSingleGroupServer builds the server of a config without server_groups.
func newSingleGroupServer(cfg *Config, store AccountStore) *Server {
	return NewServer(cfg, []ServerGroup{{ServerGroupConfig: cfg.ServerGroups[0], Store: store}}, nil)
}

func signRequest(username, password string, ts int64, nonce string) UserLoginRequest {
	// Sorted keys: "password" < "username".
	msg := password + username + strconv.FormatInt(ts, 10) + nonce + testAESKeyHex
	sum := md5.Sum([]byte(msg))
	return UserLoginRequest{
		Username:  username,
		Password:  password,
		Timestamp: ts,
		Nonce:     nonce,
		Hash:      hex.EncodeToString(sum[:]),
	}
}

func recoverLoginUID(t *testing.T, loginData map[string]any, pubPEM []byte) uint32 {
	t.Helper()

	encLoginKey, _ := loginData["login_key"].(string)
	encCombinedKey, _ := loginData["combined_key"].(string)
	ivHex, _ := loginData["iv"].(string)

	combinedHex, err := DecryptAES256CBCHex(encCombinedKey, testAESKeyHex, ivHex)
	if err != nil {
		t.Fatalf("decrypt combined_key: %v", err)
	}
	combinedBytes, err := hex.DecodeString(combinedHex)
	if err != nil || len(combinedBytes) != 48 {
		t.Fatalf("combined bytes len = %d, err = %v", len(combinedBytes), err)
	}

	encLoginBytes, err := hex.DecodeString(encLoginKey)
	if err != nil {
		t.Fatalf("decode login_key hex: %v", err)
	}
	loginTokenBytes, err := DecryptAES256CBC(encLoginBytes, combinedBytes[:32], combinedBytes[32:])
	if err != nil {
		t.Fatalf("decrypt login_key: %v", err)
	}

	authData := decryptGarenaToken(t, pubPEM, string(loginTokenBytes))
	return authData.UID
}

func doJSONPost(t *testing.T, h http.Handler, path string, body any) *httptest.ResponseRecorder {
	t.Helper()

	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeEnvelope(t *testing.T, body []byte) Response {
	t.Helper()

	var resp Response
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("unmarshal response %q: %v", string(body), err)
	}
	return resp
}

func TestAES256CBCRoundTrip(t *testing.T) {
	t.Parallel()

	const dataHex = "48656c6c6f2c20576f726c6421"

	enc, err := EncryptAES256CBCHex(dataHex, testAESKeyHex, testAESIVHex)
	if err != nil {
		t.Fatalf("EncryptAES256CBCHex: %v", err)
	}
	dec, err := DecryptAES256CBCHex(enc, testAESKeyHex, testAESIVHex)
	if err != nil {
		t.Fatalf("DecryptAES256CBCHex: %v", err)
	}
	if dec != dataHex {
		t.Fatalf("decrypted = %q, want %q", dec, dataHex)
	}

	if testErr := TestAESKeyIV(testAESKeyHex, testAESIVHex); testErr != nil {
		t.Fatalf("TestAESKeyIV: %v", testErr)
	}

	// Verify invalid padding is rejected.
	keyBytes, _ := hex.DecodeString(testAESKeyHex)
	ivBytes, _ := hex.DecodeString(testAESIVHex)
	if _, decErr := DecryptAES256CBC([]byte("short"), keyBytes, ivBytes); !errors.Is(
		decErr,
		ErrInvalidCiphertext,
	) {
		t.Fatalf("short ciphertext err = %v, want ErrInvalidCiphertext", decErr)
	}
}

func TestLoadConfigPKCS8AndPKCS1(t *testing.T) {
	t.Parallel()

	_, pkcs8PEM, pkcs1PEM, _ := mustGenerateTestKey(t)

	for _, tc := range []struct {
		name string
		pem  []byte
	}{
		{name: "pkcs8", pem: pkcs8PEM},
		{name: "pkcs1", pem: pkcs1PEM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			cfgJSON := `{
				"port": 8001,
				"mysql": {"host": "127.0.0.1", "port": 3306, "user": "game", "password": "secret"},
				"aes_key": "` + testAESKeyHex + `"
			}`
			if err := os.WriteFile(filepath.Join(dir, "Config.json"), []byte(cfgJSON), 0o600); err != nil {
				t.Fatalf("write Config.json: %v", err)
			}
			if err := os.WriteFile(filepath.Join(dir, "privatekey.pem"), tc.pem, 0o600); err != nil {
				t.Fatalf("write privatekey.pem: %v", err)
			}

			cfg, err := LoadConfig(dir)
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if cfg.Port != 8001 || cfg.ServerGroups[0].MySQL.Host != "127.0.0.1" ||
				cfg.ServerGroups[0].RSAPrivate == nil {
				t.Fatalf("unexpected config: %+v", cfg)
			}
		})
	}
}

func TestLoadRepoConfigAndKeys(t *testing.T) {
	t.Parallel()

	cfg, err := LoadConfig(".")
	if err != nil {
		t.Fatalf("LoadConfig(.): %v", err)
	}

	pubPEM, err := os.ReadFile("publickey.pem")
	if err != nil {
		t.Fatalf("read publickey.pem: %v", err)
	}

	const uid int32 = 18000001
	token, err := GenerateLoginKey(cfg.ServerGroups[0].RSAPrivate, uid)
	if err != nil {
		t.Fatalf("GenerateLoginKey: %v", err)
	}

	authData := decryptGarenaToken(t, pubPEM, token)
	if authData.UID != uint32(uid) {
		t.Fatalf("decoded UID = %d, want %d", authData.UID, uid)
	}
}

func TestLoadConfigErrors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if _, err := LoadConfig(dir); err == nil {
		t.Fatal("expected error for missing Config.json")
	}

	badAES := `{"port":8000,"mysql":{"host":"127.0.0.1","port":3306,"user":"u","password":"p"},"aes_key":"deadbeef"}`
	if err := os.WriteFile(filepath.Join(dir, "Config.json"), []byte(badAES), 0o600); err != nil {
		t.Fatalf("write Config.json: %v", err)
	}
	if _, err := LoadConfig(dir); !errors.Is(err, ErrInvalidAESKey) {
		t.Fatalf("bad aes_key err = %v, want ErrInvalidAESKey", err)
	}
}

func TestGenerateLoginKeyVerifiedByPublicKey(t *testing.T) {
	t.Parallel()

	priv, _, _, pubPEM := mustGenerateTestKey(t)

	const uid int32 = 18000042
	tokenCRT, err := GenerateLoginKey(priv, uid)
	if err != nil {
		t.Fatalf("GenerateLoginKey (CRT): %v", err)
	}

	// Verify CRT and plain modular exponentiation produce identical tokens.
	privNoCRT := &rsa.PrivateKey{
		PublicKey: priv.PublicKey,
		D:         priv.D,
	}
	tokenPlain, err := GenerateLoginKey(privNoCRT, uid)
	if err != nil {
		t.Fatalf("GenerateLoginKey (plain): %v", err)
	}
	if tokenCRT != tokenPlain {
		t.Fatalf("CRT token != plain token:\nCRT:   %s\nplain: %s", tokenCRT, tokenPlain)
	}

	authData := decryptGarenaToken(t, pubPEM, tokenCRT)
	if authData.UID != uint32(uid) {
		t.Fatalf("decoded UID = %d, want %d", authData.UID, uid)
	}
	if authData.Timestamp != 0x55914510 || authData.GCAType != 0x0104 ||
		authData.GoldMemberType != 0x03 || authData.MobileAuth != 0x01 {
		t.Fatalf("unexpected garenaAuthData: %+v", authData)
	}
}

func TestPingEndpoint(t *testing.T) {
	t.Parallel()

	priv, _, _, _ := mustGenerateTestKey(t)
	srv := newSingleGroupServer(makeTestConfig(t, priv), newMemStore())

	req := httptest.NewRequest(http.MethodGet, "/ping", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != "pang" {
		t.Fatalf("body = %q, want %q", rec.Body.String(), "pang")
	}
}

func TestRegisterAndLoginFlow(t *testing.T) {
	t.Parallel()

	priv, _, _, pubPEM := mustGenerateTestKey(t)
	cfg := makeTestConfig(t, priv)
	store := newMemStore()
	srv := newSingleGroupServer(cfg, store)

	fixedNow := time.Unix(1750000000, 0)
	srv.SetClock(func() time.Time { return fixedNow })
	h := srv.Handler()

	// 1. Register a new account.
	regReq := signRequest("testuser1", "password123", fixedNow.Unix(), "abc123")
	rec := doJSONPost(t, h, "/register", regReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("register status = %d, want 200", rec.Code)
	}
	resp := decodeEnvelope(t, rec.Body.Bytes())
	if resp.Code != 0 || resp.Msg != "success" {
		t.Fatalf("register response = %+v", resp)
	}
	dataMap, ok := resp.Data.(map[string]any)
	if !ok || dataMap["username"] != "testuser1" {
		t.Fatalf("register data = %#v", resp.Data)
	}
	if acc := store.accounts["testuser1"]; acc == nil || acc.uid != 18000000 || !acc.inited {
		t.Fatalf("account state unexpected: %+v", acc)
	}

	// 2. Duplicate registration fails with exact error message and data: null.
	recDup := doJSONPost(t, h, "/register", regReq)
	if !strings.Contains(recDup.Body.String(), `"data":null`) {
		t.Fatalf("expected explicit data:null in %s", recDup.Body.String())
	}
	respDup := decodeEnvelope(t, recDup.Body.Bytes())
	if respDup.Code != -1 || respDup.Msg != "用户已存在!" {
		t.Fatalf("duplicate response = %+v", respDup)
	}

	// 3. Login with wrong password fails.
	badLogin := signRequest("testuser1", "wrongpass9", fixedNow.Unix(), "xyz789")
	recBad := doJSONPost(t, h, "/login", badLogin)
	respBad := decodeEnvelope(t, recBad.Body.Bytes())
	if respBad.Code != -1 || respBad.Msg != "账户密码错误!" {
		t.Fatalf("wrong password response = %+v", respBad)
	}

	// 4. Login with correct credentials and decrypt login_key just like dof-launcher.
	loginReq := signRequest("testuser1", "password123", fixedNow.Unix(), "qwe456")
	// Uppercase hex hash must also be accepted.
	loginReq.Hash = strings.ToUpper(loginReq.Hash)
	recLogin := doJSONPost(t, h, "/login", loginReq)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("login status = %d, want 200", recLogin.Code)
	}
	respLogin := decodeEnvelope(t, recLogin.Body.Bytes())
	if respLogin.Code != 0 || respLogin.Msg != "success" {
		t.Fatalf("login response = %+v", respLogin)
	}
	loginData, ok := respLogin.Data.(map[string]any)
	if !ok {
		t.Fatalf("login data not object: %#v", respLogin.Data)
	}
	if uid := recoverLoginUID(t, loginData, pubPEM); uid != 18000000 {
		t.Fatalf("recovered UID = %d, want 18000000", uid)
	}
}

func TestValidationAuthAndHTTPErrors(t *testing.T) {
	t.Parallel()

	priv, _, _, _ := mustGenerateTestKey(t)
	srv := newSingleGroupServer(makeTestConfig(t, priv), newMemStore())
	fixedNow := time.Unix(1750000000, 0)
	srv.SetClock(func() time.Time { return fixedNow })
	h := srv.Handler()

	// Missing Content-Type -> 404.
	reqNoCT := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(`{}`))
	recNoCT := httptest.NewRecorder()
	h.ServeHTTP(recNoCT, reqNoCT)
	if recNoCT.Code != http.StatusNotFound {
		t.Fatalf("no content-type status = %d, want 404", recNoCT.Code)
	}

	// Malformed JSON -> 400.
	reqBadJSON := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(`{bad`))
	reqBadJSON.Header.Set("Content-Type", "application/json")
	recBadJSON := httptest.NewRecorder()
	h.ServeHTTP(recBadJSON, reqBadJSON)
	if recBadJSON.Code != http.StatusBadRequest {
		t.Fatalf("malformed json status = %d, want 400", recBadJSON.Code)
	}

	// Missing required fields -> 422.
	recMissing := doJSONPost(t, h, "/login", map[string]any{"username": "testuser1"})
	if recMissing.Code != http.StatusUnprocessableEntity {
		t.Fatalf("missing fields status = %d, want 422", recMissing.Code)
	}

	// Validation error (username too short) -> 200 with code -1.
	shortUser := signRequest("abc", "password123", fixedNow.Unix(), "abc123")
	recShort := doJSONPost(t, h, "/register", shortUser)
	if resp := decodeEnvelope(t, recShort.Body.Bytes()); recShort.Code != http.StatusOK || resp.Code != -1 {
		t.Fatalf("short username = status %d resp %+v", recShort.Code, resp)
	}

	// Expired timestamp (> 300s) -> 200 with "请求已过期!".
	expired := signRequest("testuser1", "password123", fixedNow.Unix()-301, "abc123")
	recExpired := doJSONPost(t, h, "/login", expired)
	if resp := decodeEnvelope(t, recExpired.Body.Bytes()); resp.Code != -1 || resp.Msg != "请求已过期!" {
		t.Fatalf("expired response = %+v", resp)
	}

	// Boundary timestamp (== 300s) passes auth and hits credentials check.
	boundary := signRequest("testuser1", "password123", fixedNow.Unix()-300, "abc123")
	recBoundary := doJSONPost(t, h, "/login", boundary)
	if resp := decodeEnvelope(t, recBoundary.Body.Bytes()); resp.Code != -1 || resp.Msg != "账户密码错误!" {
		t.Fatalf("boundary response = %+v, want 账户密码错误!", resp)
	}

	// Non-hex 32-char hash returns 认证失败! cleanly without panicking.
	badHex := signRequest("testuser1", "password123", fixedNow.Unix(), "abc123")
	badHex.Hash = strings.Repeat("z", 32)
	recBadHex := doJSONPost(t, h, "/login", badHex)
	if resp := decodeEnvelope(t, recBadHex.Body.Bytes()); resp.Code != -1 || resp.Msg != "认证失败!" {
		t.Fatalf("non-hex hash response = %+v, want 认证失败!", resp)
	}
}

func TestStoreErrorMapping(t *testing.T) {
	t.Parallel()

	priv, _, _, _ := mustGenerateTestKey(t)
	fixedNow := time.Unix(1750000000, 0)
	req := signRequest("testuser1", "password123", fixedNow.Unix(), "abc123")

	cases := []struct {
		name    string
		path    string
		setup   func(*memStore)
		wantMsg string
	}{
		{
			name:    "register exists err",
			path:    "/register",
			setup:   func(s *memStore) { s.existsErr = errors.New("db down") },
			wantMsg: "查询用户信息失败!",
		},
		{
			name:    "register create err",
			path:    "/register",
			setup:   func(s *memStore) { s.createErr = errors.New("db down") },
			wantMsg: "用户创建失败!",
		},
		{
			name:    "register init err",
			path:    "/register",
			setup:   func(s *memStore) { s.initErr = errors.New("db down") },
			wantMsg: "用户创建失败!",
		},
		{
			name:    "login query err",
			path:    "/login",
			setup:   func(s *memStore) { s.findErr = errors.New("db down") },
			wantMsg: "查询用户信息失败!",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := newMemStore()
			tc.setup(store)
			srv := newSingleGroupServer(makeTestConfig(t, priv), store)
			srv.SetClock(func() time.Time { return fixedNow })

			rec := doJSONPost(t, srv.Handler(), tc.path, req)
			resp := decodeEnvelope(t, rec.Body.Bytes())
			if resp.Code != -1 || resp.Msg != tc.wantMsg {
				t.Fatalf("resp = %+v, want msg %q", resp, tc.wantMsg)
			}
		})
	}
}

func signGroupRequest(password string, group int32, ts int64) UserLoginRequest {
	const username, nonce = "player01", "abc123"
	// Sorted keys: "password" < "server_group" < "username".
	msg := password + strconv.Itoa(int(group)) + username + strconv.FormatInt(ts, 10) + nonce + testAESKeyHex
	sum := md5.Sum([]byte(msg))
	return UserLoginRequest{
		Username:    username,
		Password:    password,
		Timestamp:   ts,
		Nonce:       nonce,
		Hash:        hex.EncodeToString(sum[:]),
		ServerGroup: &group,
	}
}

func TestServerGroupsAreIsolated(t *testing.T) {
	t.Parallel()

	cainKey, _, _, cainPub := mustGenerateTestKey(t)
	sirocoKey, _, _, sirocoPub := mustGenerateTestKey(t)
	cain, siroco := newMemStore(), newMemStore()
	groups := []ServerGroup{
		{ID: 1, Name: "卡恩", IP: "10.0.0.1", RSAPrivate: cainKey, Store: cain},
		{ID: 3, Name: "希洛克", IP: "10.0.0.3", RSAPrivate: sirocoKey, Store: siroco},
	}
	srv := NewServer(makeTestConfig(t, cainKey), groups, nil)
	now := time.Unix(1750000000, 0)
	srv.SetClock(func() time.Time { return now })
	h := srv.Handler()
	post := func(path string, req UserLoginRequest) Response {
		return decodeEnvelope(t, doJSONPost(t, h, path, req).Body.Bytes())
	}

	list := httptest.NewRecorder()
	h.ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/server_groups", nil))
	const wantList = `{"code":0,"msg":"success","data":[{"id":1,"name":"卡恩"},{"id":3,"name":"希洛克"}]}`
	if list.Body.String() != wantList {
		t.Fatalf("server groups = %s, want %s", list.Body.String(), wantList)
	}

	// The same username is a separate account, with its own password, in each group.
	if resp := post("/register", signGroupRequest("password1", 1, now.Unix())); resp.Code != 0 {
		t.Fatalf("register in group 1 = %+v", resp)
	}
	if siroco.accounts["player01"] != nil {
		t.Fatal("registering in group 1 created an account in group 3")
	}
	if resp := post("/login", signGroupRequest("password1", 3, now.Unix())); resp.Msg != msgInvalidAccount {
		t.Fatalf("login in group 3 before registering = %+v", resp)
	}
	if resp := post("/register", signGroupRequest("password3", 3, now.Unix())); resp.Code != 0 {
		t.Fatalf("register in group 3 = %+v", resp)
	}

	// Each token is signed with the key of its own group and comes with that group's address.
	for _, tc := range []struct {
		group    int32
		password string
		ip       string
		pubPEM   []byte
	}{
		{1, "password1", "10.0.0.1", cainPub},
		{3, "password3", "10.0.0.3", sirocoPub},
	} {
		resp := post("/login", signGroupRequest(tc.password, tc.group, now.Unix()))
		data, ok := resp.Data.(map[string]any)
		if !ok || data["server_ip"] != tc.ip {
			t.Fatalf("login in group %d = %+v, want server_ip %s", tc.group, resp, tc.ip)
		}
		if uid := recoverLoginUID(t, data, tc.pubPEM); uid != 18000000 {
			t.Fatalf("group %d UID = %d, want 18000000", tc.group, uid)
		}
	}

	if resp := post(
		"/login",
		signRequest("player01", "password1", now.Unix(), "abc123"),
	); resp.Msg != msgGroupRequired {
		t.Fatalf("login without group = %+v", resp)
	}
	if resp := post("/login", signGroupRequest("password1", 2, now.Unix())); resp.Msg != msgGroupNotFound {
		t.Fatalf("login in unknown group = %+v", resp)
	}

	// The group is covered by the signature.
	tampered := signGroupRequest("password1", 1, now.Unix())
	*tampered.ServerGroup = 3
	if resp := post("/login", tampered); resp.Msg != msgAuthFailed {
		t.Fatalf("tampered group = %+v", resp)
	}
}

func TestSingleGroupWithoutServerGroups(t *testing.T) {
	t.Parallel()

	priv, _, _, _ := mustGenerateTestKey(t)
	srv := newSingleGroupServer(makeTestConfig(t, priv), newMemStore())
	now := time.Unix(1750000000, 0)
	srv.SetClock(func() time.Time { return now })
	h := srv.Handler()

	list := httptest.NewRecorder()
	h.ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/server_groups", nil))
	if !strings.Contains(list.Body.String(), `"data":[]`) {
		t.Fatalf("server groups = %s, want an empty list", list.Body.String())
	}

	doJSONPost(t, h, "/register", signRequest("player01", "password1", now.Unix(), "abc123"))
	rec := doJSONPost(t, h, "/login", signRequest("player01", "password1", now.Unix(), "abc123"))
	if resp := decodeEnvelope(t, rec.Body.Bytes()); resp.Code != 0 || strings.Contains(rec.Body.String(), "server_ip") {
		t.Fatalf("login = %s, want success without server_ip", rec.Body.String())
	}

	for _, id := range []int32{0, 3} {
		rec = doJSONPost(t, h, "/login", signGroupRequest("password1", id, now.Unix()))
		if resp := decodeEnvelope(t, rec.Body.Bytes()); resp.Msg != msgGroupNotFound {
			t.Fatalf("login in group %d = %+v", id, resp)
		}
	}
}

func TestLoadConfigServerGroups(t *testing.T) {
	t.Parallel()

	_, keyA, _, _ := mustGenerateTestKey(t)
	_, keyB, _, _ := mustGenerateTestKey(t)
	dir := t.TempDir()
	for name, content := range map[string][]byte{"a.pem": keyA, "b.pem": keyB} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	entry := func(id int, name, ip, host, key string) string {
		return `{"id":` + strconv.Itoa(id) + `,"name":"` + name + `","ip":"` + ip +
			`","mysql":{"host":"` + host + `","port":3306},"private_key":"` + key + `"}`
	}
	valid := entry(1, "卡恩", "10.0.0.1", "db1", "a.pem")

	cases := []struct {
		name    string
		groups  string
		wantErr string
	}{
		{"own database and key", valid + "," + entry(3, "希洛克", "10.0.0.3", "db3", "b.pem"), ""},
		{"shared database and key", valid + "," + entry(3, "希洛克", "10.0.0.3", "db1", "a.pem"), ""},
		{"shared key only", valid + "," + entry(3, "希洛克", "10.0.0.3", "db3", "a.pem"), "must not share a private key"},
		{"duplicate id", valid + "," + entry(1, "希洛克", "10.0.0.3", "db3", "b.pem"), "more than once"},
		{"zero id", entry(0, "卡恩", "10.0.0.1", "db1", "a.pem"), "id must be"},
		{"no name", entry(1, " ", "10.0.0.1", "db1", "a.pem"), "name is required"},
		{"no ip", entry(1, "卡恩", "", "db1", "a.pem"), "ip is required"},
		{"no database", entry(1, "卡恩", "10.0.0.1", "", "a.pem"), "mysql.host is required"},
		{"no key", entry(1, "卡恩", "10.0.0.1", "db1", ""), "private_key is required"},
	}
	for _, tc := range cases {
		raw := `{"port":8000,"aes_key":"` + testAESKeyHex + `","server_groups":[` + tc.groups + `]}`
		if err := os.WriteFile(filepath.Join(dir, "Config.json"), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig(dir)
		if tc.wantErr == "" && err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		if tc.wantErr != "" && (!errors.Is(err, ErrInvalidServerGroup) || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.wantErr)
		}
	}
}
