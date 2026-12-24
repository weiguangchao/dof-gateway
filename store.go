package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/go-sql-driver/mysql"
)

const (
	uidStart         int32 = 18000000
	defaultDBName          = "d_taiwan"
	dbConnectTimeout       = 10 * time.Second
	dbQueryTimeout         = 10 * time.Second
	dbMaxOpenConns         = 16
	dbMaxIdleConns         = 4
	dbConnMaxLife          = 5 * time.Minute
)

// AccountStore abstracts the MySQL operations used by the login/register flows.
type AccountStore interface {
	UserExists(ctx context.Context, username string) (bool, error)
	CreateAccount(ctx context.Context, username, passwordHash string) (int32, error)
	InitUserData(ctx context.Context, uid int32) error
	FindUserByCredentials(ctx context.Context, username, passwordHash string) (int32, bool, error)
	Close() error
}

// MySQLStore implements AccountStore against the DNF MySQL databases.
type MySQLStore struct {
	db   *sql.DB
	addr string
}

// OpenMySQL creates a MySQL connection pool for d_taiwan. Connections are made
// on demand, so an unreachable server is only reported by Ping or a query.
func OpenMySQL(cfg MySQLConfig) (*MySQLStore, error) {
	mc := mysql.NewConfig()
	mc.User = cfg.User
	mc.Passwd = cfg.Password
	mc.Net = "tcp"
	mc.Addr = net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port)))
	mc.DBName = defaultDBName
	mc.Timeout = dbConnectTimeout
	mc.ReadTimeout = dbQueryTimeout
	mc.WriteTimeout = dbQueryTimeout
	mc.AllowNativePasswords = true

	db, err := sql.Open("mysql", mc.FormatDSN())
	if err != nil {
		return nil, fmt.Errorf("open mysql: %w", err)
	}

	db.SetMaxOpenConns(dbMaxOpenConns)
	db.SetMaxIdleConns(dbMaxIdleConns)
	db.SetConnMaxLifetime(dbConnMaxLife)

	return &MySQLStore{db: db, addr: mc.Addr}, nil
}

// Ping verifies that the MySQL server is reachable.
func (s *MySQLStore) Ping(ctx context.Context) error {
	pingCtx, cancel := context.WithTimeout(ctx, dbConnectTimeout)
	defer cancel()

	if err := s.db.PingContext(pingCtx); err != nil {
		return fmt.Errorf("ping mysql %s/%s: %w", s.addr, defaultDBName, err)
	}

	return nil
}

// Close closes the underlying MySQL connection pool.
func (s *MySQLStore) Close() error {
	return s.db.Close()
}

// UserExists reports whether accountname already exists in d_taiwan.accounts.
func (s *MySQLStore) UserExists(ctx context.Context, username string) (bool, error) {
	var uid int32

	err := s.db.QueryRowContext(
		ctx,
		"SELECT UID FROM d_taiwan.accounts WHERE accountname = ? LIMIT 1",
		username,
	).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("select account %q: %w", username, err)
	}

	return true, nil
}

// CreateAccount allocates the next UID (starting at 18000000) and inserts a row into d_taiwan.accounts.
func (s *MySQLStore) CreateAccount(ctx context.Context, username, passwordHash string) (int32, error) {
	var lastUID int32

	uid := uidStart
	err := s.db.QueryRowContext(
		ctx,
		"SELECT UID FROM d_taiwan.accounts ORDER BY UID DESC LIMIT 1",
	).Scan(&lastUID)
	if err == nil {
		uid = lastUID + 1
	} else if !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("select latest UID: %w", err)
	}

	_, err = s.db.ExecContext(
		ctx,
		"INSERT INTO d_taiwan.accounts (UID, accountname, password) VALUES (?, ?, ?)",
		uid,
		username,
		passwordHash,
	)
	if err != nil {
		return 0, fmt.Errorf("insert account %q (uid %d): %w", username, uid, err)
	}

	return uid, nil
}

// InitUserData populates the auxiliary DNF account tables for a newly registered UID.
func (s *MySQLStore) InitUserData(ctx context.Context, uid int32) error {
	type initQuery struct {
		sql  string
		args []any
	}

	queries := []initQuery{
		{"INSERT INTO d_taiwan.limit_create_character (m_id) VALUES (?)", []any{uid}},
		{"INSERT INTO d_taiwan.member_info (m_id, user_id) VALUES (?, ?)", []any{uid, uid}},
		{"INSERT INTO d_taiwan.member_join_info (m_id) VALUES (?)", []any{uid}},
		{"INSERT INTO d_taiwan.member_miles (m_id) VALUES (?)", []any{uid}},
		{"INSERT INTO d_taiwan.member_white_account (m_id) VALUES (?)", []any{uid}},
		{"INSERT INTO taiwan_login.member_login (m_id) VALUES (?)", []any{uid}},
		{"INSERT INTO taiwan_billing.cash_cera (account, cera) VALUES (?, 0)", []any{uid}},
		{"INSERT INTO taiwan_billing.cash_cera_point (account, cera_point) VALUES (?, 0)", []any{uid}},
		{"DELETE FROM taiwan_login.member_play_info WHERE m_id = ?", []any{uid}},
	}

	for _, q := range queries {
		if _, err := s.db.ExecContext(ctx, q.sql, q.args...); err != nil {
			return fmt.Errorf("init user data (%s): %w", q.sql, err)
		}
	}

	return nil
}

// FindUserByCredentials returns the UID for a matching accountname and MD5 password hash.
func (s *MySQLStore) FindUserByCredentials(ctx context.Context, username, passwordHash string) (int32, bool, error) {
	var uid int32

	err := s.db.QueryRowContext(
		ctx,
		"SELECT UID FROM d_taiwan.accounts WHERE accountname = ? AND password = ?",
		username,
		passwordHash,
	).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("select account credentials %q: %w", username, err)
	}

	return uid, true, nil
}
