package main

import (
	"context"
	"crypto/md5" //nolint:gosec // legacy dof-gateway auth hash and DNF password MD5
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	usernameMinLen = 6
	usernameMaxLen = 12
	passwordMinLen = 8
	passwordMaxLen = 16
	nonceExactLen  = 6
	hashExactLen   = 32

	authWindowSeconds = 300
	maxBodyBytes      = 1 << 20 // 1 MiB
	readHeaderTimeout = 10 * time.Second
	shutdownTimeout   = 5 * time.Second

	responseCodeOK  = 0
	responseCodeErr = -1

	msgRequestExpired = "请求已过期!"
	msgAuthFailed     = "认证失败!"
	msgQueryUserErr   = "查询用户信息失败!"
	msgUserExists     = "用户已存在!"
	msgCreateUserErr  = "用户创建失败!"
	msgInvalidAccount = "账户密码错误!"
	msgLoginKeyErr    = "登录失败!"
	msgLoginEncrypt   = "登录失败"
	msgGroupRequired  = "请选择大区! 如果没有大区选项, 请更新登录器"
	msgGroupNotFound  = "大区不存在, 请重新选择!"
)

// apiError carries an exact client-facing message matching dof-gateway's Response.msg.
type apiError struct {
	msg string
}

func (e apiError) Error() string {
	return e.msg
}

// Response matches the JSON envelope returned by dof-gateway.
type Response struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data any    `json:"data"`
}

// UserLoginRequest is the request payload accepted by POST /register and POST /login.
type UserLoginRequest struct {
	Username  string `json:"username"`
	Password  string `json:"password"`
	Timestamp int64  `json:"timestamp"`
	Nonce     string `json:"nonce"`
	Hash      string `json:"hash"`
	// ServerGroup is nil for launchers without server group support.
	ServerGroup *int32 `json:"server_group,omitempty"`
}

type rawUserLoginRequest struct {
	Username  *string `json:"username"`
	Password  *string `json:"password"`
	Timestamp *int64  `json:"timestamp"`
	Nonce     *string `json:"nonce"`
	Hash      *string `json:"hash"`

	ServerGroup *int32 `json:"server_group"`
}

// ServerGroup is a configured server group with its own account store.
type ServerGroup struct {
	ServerGroupConfig

	Store AccountStore
}

// Server serves the dof-gateway HTTP API (/ping, /server_groups, /register, /login).
type Server struct {
	cfg    *Config
	groups []ServerGroup
	logger *slog.Logger
	now    func() time.Time
}

// NewServer constructs a Server from validated config and its server groups.
func NewServer(cfg *Config, groups []ServerGroup, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	return &Server{
		cfg:    cfg,
		groups: groups,
		logger: logger,
		now:    time.Now,
	}
}

// Run loads configuration from dir, connects to MySQL, and serves HTTP until ctx is canceled.
func Run(ctx context.Context, dir string, logOut io.Writer) error {
	logger := slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := LoadConfig(dir)
	if err != nil {
		logger.ErrorContext(ctx, "配置加载失败", "err", err)
		return err
	}
	logger.InfoContext(ctx, "配置与RSA私钥加载成功", "port", cfg.Port)

	groups, err := openServerGroups(ctx, cfg, logger)
	defer func() {
		for _, group := range groups {
			if closeErr := group.Store.Close(); closeErr != nil {
				logger.WarnContext(ctx, "关闭MySQL连接池失败", "err", closeErr)
			}
		}
	}()
	if err != nil {
		logger.ErrorContext(ctx, "连接MySQL失败", "err", err)
		return err
	}

	srv := NewServer(cfg, groups, logger)

	listenAddr := net.JoinHostPort("0.0.0.0", strconv.Itoa(int(cfg.Port)))
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listenAddr, err)
	}

	httpServer := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: readHeaderTimeout,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.InfoContext(ctx, "Gateway 已启动", "addr", ln.Addr().String())
		if serveErr := httpServer.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	select {
	case serveErr := <-errCh:
		return serveErr
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
		return <-errCh
	}
}

// openServerGroups opens the account store of every server group. An
// unreachable database is fatal only when it is the only one, so that one
// group being down does not take the others with it. The groups opened so far
// are returned even on error; the caller closes them.
func openServerGroups(ctx context.Context, cfg *Config, logger *slog.Logger) ([]ServerGroup, error) {
	groups := make([]ServerGroup, 0, len(cfg.ServerGroups))
	stores := make([]*MySQLStore, 0, len(cfg.ServerGroups))
	for _, groupCfg := range cfg.ServerGroups {
		store, err := OpenMySQL(groupCfg.MySQL)
		if err != nil {
			return groups, err
		}
		groups = append(groups, ServerGroup{ServerGroupConfig: groupCfg, Store: store})
		stores = append(stores, store)
	}

	if len(stores) == 1 {
		return groups, stores[0].Ping(ctx)
	}

	var wg sync.WaitGroup
	for i, store := range stores {
		wg.Go(func() {
			group := groups[i]
			if err := store.Ping(ctx); err != nil {
				logger.WarnContext(ctx, "大区MySQL暂时无法连接", "server_group", group.ID, "name", group.Name, "err", err)
				return
			}
			logger.InfoContext(ctx, "大区已就绪", "server_group", group.ID, "name", group.Name)
		})
	}
	wg.Wait()

	return groups, nil
}

// Handler builds the HTTP router for /ping, /server_groups, /register, and /login.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ping", s.handlePing)
	mux.HandleFunc("GET /server_groups", s.handleServerGroups)
	mux.HandleFunc("POST /register", s.handleRegister)
	mux.HandleFunc("POST /login", s.handleLogin)

	return mux
}

// SetClock overrides the clock used for timestamp expiration checks (intended for tests).
func (s *Server) SetClock(fn func() time.Time) {
	if fn != nil {
		s.now = fn
	}
}

// CheckAuthParams verifies the timestamp window (±300s) and MD5 request signature.
func (s *Server) CheckAuthParams(params map[string]string, timestamp int64, nonce, hash string) error {
	nowUnix := s.now().Unix()
	diff := nowUnix - timestamp
	if diff < 0 {
		diff = -diff
	}
	if diff > authWindowSeconds {
		return apiError{msg: msgRequestExpired}
	}

	keys := make([]string, 0, len(params))
	for k := range params {
		if k == "timestamp" || k == "nonce" || k == "hash" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var data strings.Builder
	for _, k := range keys {
		data.WriteString(params[k])
	}
	data.WriteString(strconv.FormatInt(timestamp, 10))
	data.WriteString(nonce)
	data.WriteString(s.cfg.AESKeyHex)

	computed := md5.Sum([]byte(data.String())) //nolint:gosec // legacy dof-gateway auth hash

	hashBytes, err := hex.DecodeString(hash)
	if err != nil || len(hashBytes) != md5.Size || subtle.ConstantTimeCompare(computed[:], hashBytes) != 1 {
		return apiError{msg: msgAuthFailed}
	}

	return nil
}

func (s *Server) handlePing(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("pang"))
}

// handleServerGroups lists the selectable server groups; the list is empty when none are configured.
func (s *Server) handleServerGroups(w http.ResponseWriter, _ *http.Request) {
	type item struct {
		ID   int32  `json:"id"`
		Name string `json:"name"`
	}

	items := make([]item, 0, len(s.groups))
	for _, group := range s.groups {
		if group.ID != 0 {
			items = append(items, item{ID: group.ID, Name: group.Name})
		}
	}
	writeJSONSuccess(w, items)
}

// findServerGroup resolves the requested server group. Launchers that send none
// still work as long as there is only one group.
func (s *Server) findServerGroup(id *int32) (*ServerGroup, error) {
	if id == nil {
		if len(s.groups) == 1 {
			return &s.groups[0], nil
		}
		return nil, apiError{msg: msgGroupRequired}
	}
	for i := range s.groups {
		if *id != 0 && s.groups[i].ID == *id {
			return &s.groups[i], nil
		}
	}

	return nil, apiError{msg: msgGroupNotFound}
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	req, status, err := decodeUserLoginRequest(r)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}

	if valErr := validateUserLogin(req); valErr != nil {
		writeJSONError(w, valErr.Error())
		return
	}

	if authErr := s.checkLoginRequestAuth(req); authErr != nil {
		writeJSONError(w, authErr.Error())
		return
	}

	group, err := s.findServerGroup(req.ServerGroup)
	if err != nil {
		writeJSONError(w, err.Error())
		return
	}

	username, err := s.register(r.Context(), group, req.Username, req.Password)
	if err != nil {
		writeJSONError(w, err.Error())
		return
	}

	writeJSONSuccess(w, map[string]string{"username": username})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	req, status, err := decodeUserLoginRequest(r)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}

	if valErr := validateUserLogin(req); valErr != nil {
		writeJSONError(w, valErr.Error())
		return
	}

	if authErr := s.checkLoginRequestAuth(req); authErr != nil {
		writeJSONError(w, authErr.Error())
		return
	}

	group, err := s.findServerGroup(req.ServerGroup)
	if err != nil {
		writeJSONError(w, err.Error())
		return
	}

	ctx := r.Context()

	uid, err := s.login(ctx, group, req.Username, req.Password)
	if err != nil {
		writeJSONError(w, err.Error())
		return
	}

	loginKeyArg, err := GenerateLoginKey(group.RSAPrivate, uid)
	if err != nil {
		s.logger.WarnContext(ctx, "生成登录Token失败", "username", req.Username, "uid", uid, "err", err)
		writeJSONError(w, msgLoginKeyErr)
		return
	}

	encLoginKey, encCombinedKey, ivHex, err := GenerateLoginParams(loginKeyArg, s.cfg.AESKey)
	if err != nil {
		s.logger.WarnContext(ctx, "加密登录参数失败", "username", req.Username, "uid", uid, "err", err)
		writeJSONError(w, msgLoginEncrypt)
		return
	}

	s.logger.InfoContext(ctx, "用户登录成功", "username", req.Username, "uid", uid, "server_group", group.ID)
	data := map[string]string{
		"login_key":    encLoginKey,
		"combined_key": encCombinedKey,
		"iv":           ivHex,
	}
	if group.IP != "" {
		data["server_ip"] = group.IP
	}
	writeJSONSuccess(w, data)
}

func (s *Server) checkLoginRequestAuth(req UserLoginRequest) error {
	params := map[string]string{
		"username": req.Username,
		"password": req.Password,
	}
	if req.ServerGroup != nil {
		params["server_group"] = strconv.FormatInt(int64(*req.ServerGroup), 10)
	}

	return s.CheckAuthParams(params, req.Timestamp, req.Nonce, req.Hash)
}

func (s *Server) register(ctx context.Context, group *ServerGroup, username, password string) (string, error) {
	s.logger.InfoContext(ctx, "开始注册用户", "username", username, "server_group", group.ID)

	exists, err := group.Store.UserExists(ctx, username)
	if err != nil {
		s.logger.WarnContext(ctx, "查询用户信息失败", "username", username, "err", err)
		return "", apiError{msg: msgQueryUserErr}
	}
	if exists {
		s.logger.WarnContext(ctx, "用户已存在", "username", username)
		return "", apiError{msg: msgUserExists}
	}

	passwordHash := md5Hex(password)

	uid, err := group.Store.CreateAccount(ctx, username, passwordHash)
	if err != nil {
		s.logger.WarnContext(ctx, "插入账号表失败", "username", username, "err", err)
		return "", apiError{msg: msgCreateUserErr}
	}

	if initErr := group.Store.InitUserData(ctx, uid); initErr != nil {
		s.logger.WarnContext(ctx, "初始化用户数据失败", "username", username, "uid", uid, "err", initErr)
		return "", apiError{msg: msgCreateUserErr}
	}

	s.logger.InfoContext(ctx, "用户注册成功", "username", username, "uid", uid)

	return username, nil
}

func (s *Server) login(ctx context.Context, group *ServerGroup, username, password string) (int32, error) {
	s.logger.InfoContext(ctx, "登录用户", "username", username, "server_group", group.ID)

	uid, found, err := group.Store.FindUserByCredentials(ctx, username, md5Hex(password))
	if err != nil {
		s.logger.WarnContext(ctx, "查询用户信息失败", "username", username, "err", err)
		return 0, apiError{msg: msgQueryUserErr}
	}
	if !found {
		s.logger.WarnContext(ctx, "账户密码错误", "username", username)
		return 0, apiError{msg: msgInvalidAccount}
	}

	return uid, nil
}

func decodeUserLoginRequest(r *http.Request) (UserLoginRequest, int, error) {
	if !isJSONContentType(r.Header.Get("Content-Type")) {
		return UserLoginRequest{}, http.StatusNotFound, errors.New("content type must be application/json")
	}

	body := io.LimitReader(r.Body, maxBodyBytes)
	dec := json.NewDecoder(body)

	var raw rawUserLoginRequest
	if err := dec.Decode(&raw); err != nil {
		if _, ok := errors.AsType[*json.UnmarshalTypeError](err); ok {
			return UserLoginRequest{}, http.StatusUnprocessableEntity, fmt.Errorf("invalid field type: %w", err)
		}
		return UserLoginRequest{}, http.StatusBadRequest, fmt.Errorf("invalid json: %w", err)
	}

	if raw.Username == nil || raw.Password == nil || raw.Timestamp == nil || raw.Nonce == nil || raw.Hash == nil {
		return UserLoginRequest{}, http.StatusUnprocessableEntity, errors.New("missing required fields")
	}

	return UserLoginRequest{
		Username:  *raw.Username,
		Password:  *raw.Password,
		Timestamp: *raw.Timestamp,
		Nonce:     *raw.Nonce,
		Hash:      *raw.Hash,

		ServerGroup: raw.ServerGroup,
	}, http.StatusOK, nil
}

func isJSONContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}

	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

func validateUserLogin(req UserLoginRequest) error {
	var errs []string

	userLen := utf8.RuneCountInString(req.Username)
	if userLen < usernameMinLen || userLen > usernameMaxLen {
		errs = append(errs, fmt.Sprintf("username: length must be between %d and %d", usernameMinLen, usernameMaxLen))
	}

	passLen := utf8.RuneCountInString(req.Password)
	if passLen < passwordMinLen || passLen > passwordMaxLen {
		errs = append(errs, fmt.Sprintf("password: length must be between %d and %d", passwordMinLen, passwordMaxLen))
	}

	if req.Timestamp < 0 {
		errs = append(errs, "timestamp: must be >= 0")
	}

	if utf8.RuneCountInString(req.Nonce) != nonceExactLen {
		errs = append(errs, fmt.Sprintf("nonce: length must be %d", nonceExactLen))
	}

	if utf8.RuneCountInString(req.Hash) != hashExactLen {
		errs = append(errs, fmt.Sprintf("hash: length must be %d", hashExactLen))
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}

	return nil
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s)) //nolint:gosec // legacy DNF accounts.password MD5
	return hex.EncodeToString(sum[:])
}

func writeJSONSuccess(w http.ResponseWriter, data any) {
	writeJSONResponse(w, Response{
		Code: responseCodeOK,
		Msg:  "success",
		Data: data,
	})
}

func writeJSONError(w http.ResponseWriter, msg string) {
	writeJSONResponse(w, Response{
		Code: responseCodeErr,
		Msg:  msg,
		Data: nil,
	})
}

func writeJSONResponse(w http.ResponseWriter, resp Response) {
	payload, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}
