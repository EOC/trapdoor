// Package store persists offenders, issued canaries and the append-only event
// log in SQLite (pure-Go driver, WAL mode so the CLI can read while serving).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

type State string

const (
	StateTarpit  State = "tarpit"
	StateBan     State = "ban"
	StateExpired State = "expired"
	StateCleared State = "cleared"
	// StateNone is the "synced" value before anything was pushed to the edge.
	StateNone State = ""
)

// Active reports whether the state should be enforced at the edge.
func (s State) Active() bool { return s == StateTarpit || s == StateBan }

type Offender struct {
	CIDR      string
	TierMax   int
	Bans      int // number of bans so far; drives TTL escalation
	State     State
	ExpiresAt time.Time
	PoolID    string
	// What the edge currently has, so the syncer can reconcile.
	SyncedState     State
	SyncedExpiresAt time.Time
	UpdatedAt       time.Time
}

func (o Offender) NeedsSync() bool {
	return o.State != o.SyncedState || !o.ExpiresAt.Equal(o.SyncedExpiresAt)
}

type Canary struct {
	ID       string // tdk_ payload id or AWS access key id
	IssuedTo string
	IssuedAt time.Time
	Path     string
}

type Event struct {
	ID     int64
	TS     time.Time
	CIDR   string
	Host   string
	Path   string
	Tier   int
	Action string
	Bypass bool
	Detail string // JSON
}

type Store struct{ db *sql.DB }

var ErrNotFound = errors.New("not found")

const schema = `
CREATE TABLE IF NOT EXISTS offenders (
  cidr TEXT PRIMARY KEY,
  tier_max INTEGER NOT NULL,
  bans INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  pool_id TEXT NOT NULL DEFAULT '',
  synced_state TEXT NOT NULL DEFAULT '',
  synced_expires_at INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS offenders_state ON offenders(state, expires_at);
CREATE TABLE IF NOT EXISTS canaries (
  id TEXT PRIMARY KEY,
  issued_to TEXT NOT NULL,
  issued_at INTEGER NOT NULL,
  path TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  cidr TEXT NOT NULL,
  host TEXT NOT NULL,
  path TEXT NOT NULL,
  tier INTEGER NOT NULL,
  action TEXT NOT NULL,
  bypass INTEGER NOT NULL,
  detail TEXT NOT NULL DEFAULT '{}'
);
CREATE TRIGGER IF NOT EXISTS events_append_only_u BEFORE UPDATE ON events
  BEGIN SELECT RAISE(ABORT, 'events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_append_only_d BEFORE DELETE ON events
  BEGIN SELECT RAISE(ABORT, 'events is append-only'); END;
`

func Open(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// SQLite allows one writer; serialising in the pool avoids SQLITE_BUSY storms.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// Tx runs fn in a transaction so read-modify-write on offenders is atomic.
func (s *Store) Tx(ctx context.Context, fn func(*Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(&Tx{tx}); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

type Tx struct{ tx *sql.Tx }

type querier interface {
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}

func (t *Tx) GetOffender(ctx context.Context, cidr string) (Offender, error) {
	return getOffender(ctx, t.tx, cidr)
}
func (s *Store) GetOffender(ctx context.Context, cidr string) (Offender, error) {
	return getOffender(ctx, s.db, cidr)
}

func getOffender(ctx context.Context, q querier, cidr string) (Offender, error) {
	row := q.QueryRowContext(ctx, `SELECT cidr, tier_max, bans, state, expires_at, pool_id,
		synced_state, synced_expires_at, updated_at FROM offenders WHERE cidr = ?`, cidr)
	o, err := scanOffender(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Offender{}, ErrNotFound
	}
	return o, err
}

func (t *Tx) PutOffender(ctx context.Context, o Offender) error {
	_, err := t.tx.ExecContext(ctx, `INSERT INTO offenders
		(cidr, tier_max, bans, state, expires_at, pool_id, synced_state, synced_expires_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(cidr) DO UPDATE SET tier_max=excluded.tier_max, bans=excluded.bans,
		  state=excluded.state, expires_at=excluded.expires_at, pool_id=excluded.pool_id,
		  updated_at=excluded.updated_at`,
		o.CIDR, o.TierMax, o.Bans, string(o.State), o.ExpiresAt.Unix(), o.PoolID,
		string(o.SyncedState), unixOrZero(o.SyncedExpiresAt), o.UpdatedAt.Unix())
	return err
}

func (t *Tx) AddEvent(ctx context.Context, e Event) error { return addEvent(ctx, t.tx, e) }
func (s *Store) AddEvent(ctx context.Context, e Event) error {
	return addEvent(ctx, s.db, e)
}

func addEvent(ctx context.Context, q querier, e Event) error {
	if e.Detail == "" {
		e.Detail = "{}"
	}
	_, err := q.ExecContext(ctx, `INSERT INTO events (ts, cidr, host, path, tier, action, bypass, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.TS.Unix(), e.CIDR, e.Host, e.Path, e.Tier, e.Action, boolInt(e.Bypass), e.Detail)
	return err
}

func (s *Store) PutCanary(ctx context.Context, c Canary) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO canaries (id, issued_to, issued_at, path)
		VALUES (?, ?, ?, ?)`, c.ID, c.IssuedTo, c.IssuedAt.Unix(), c.Path)
	return err
}

func (s *Store) GetCanary(ctx context.Context, id string) (Canary, error) {
	var c Canary
	var at int64
	err := s.db.QueryRowContext(ctx, `SELECT id, issued_to, issued_at, path FROM canaries WHERE id = ?`, id).
		Scan(&c.ID, &c.IssuedTo, &at, &c.Path)
	if errors.Is(err, sql.ErrNoRows) {
		return Canary{}, ErrNotFound
	}
	c.IssuedAt = time.Unix(at, 0)
	return c, err
}

// ListOffenders returns offenders in any of the given states (all if none).
func (s *Store) ListOffenders(ctx context.Context, states ...State) ([]Offender, error) {
	q := `SELECT cidr, tier_max, bans, state, expires_at, pool_id, synced_state, synced_expires_at, updated_at
		FROM offenders`
	var args []any
	if len(states) > 0 {
		q += ` WHERE state IN (?` + repeat(",?", len(states)-1) + `)`
		for _, st := range states {
			args = append(args, string(st))
		}
	}
	q += ` ORDER BY expires_at DESC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Offender
	for rows.Next() {
		o, err := scanOffender(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// ExpireDue flips active offenders past their expiry to expired.
func (s *Store) ExpireDue(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE offenders SET state = ?, updated_at = ?
		WHERE state IN (?, ?) AND expires_at <= ?`,
		string(StateExpired), now.Unix(), string(StateTarpit), string(StateBan), now.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Clear manually lifts an offender. Bans count is kept so repeat offences
// still escalate.
func (s *Store) Clear(ctx context.Context, cidr string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE offenders SET state = ?, updated_at = ? WHERE cidr = ?`,
		string(StateCleared), now.Unix(), cidr)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Unsynced returns offenders whose edge state differs from the desired state.
func (s *Store) Unsynced(ctx context.Context) ([]Offender, error) {
	all, err := s.ListOffenders(ctx)
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, o := range all {
		if o.NeedsSync() {
			out = append(out, o)
		}
	}
	return out, nil
}

// MarkSynced records what was pushed, but only if the offender hasn't changed
// since (compare-and-set on state+expiry), so a concurrent escalation is not lost.
func (s *Store) MarkSynced(ctx context.Context, o Offender) error {
	_, err := s.db.ExecContext(ctx, `UPDATE offenders SET synced_state = ?, synced_expires_at = ?
		WHERE cidr = ? AND state = ? AND expires_at = ?`,
		string(o.State), o.ExpiresAt.Unix(), o.CIDR, string(o.State), o.ExpiresAt.Unix())
	return err
}

func (s *Store) Events(ctx context.Context, afterID int64, limit int) ([]Event, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, ts, cidr, host, path, tier, action, bypass, detail
		FROM events WHERE id > ? ORDER BY id LIMIT ?`, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var ts int64
		var bp int
		if err := rows.Scan(&e.ID, &ts, &e.CIDR, &e.Host, &e.Path, &e.Tier, &e.Action, &bp, &e.Detail); err != nil {
			return nil, err
		}
		e.TS, e.Bypass = time.Unix(ts, 0), bp == 1
		out = append(out, e)
	}
	return out, rows.Err()
}

// LastEventID is the starting point for tailing.
func (s *Store) LastEventID(ctx context.Context, back int) (int64, error) {
	var id sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT MAX(id) FROM events`).Scan(&id)
	if err != nil || !id.Valid {
		return 0, err
	}
	return max(id.Int64-int64(back), 0), nil
}

func scanOffender(scan func(...any) error) (Offender, error) {
	var o Offender
	var st, synced string
	var exp, sexp, upd int64
	if err := scan(&o.CIDR, &o.TierMax, &o.Bans, &st, &exp, &o.PoolID, &synced, &sexp, &upd); err != nil {
		return Offender{}, err
	}
	o.State, o.SyncedState = State(st), State(synced)
	o.ExpiresAt, o.UpdatedAt = time.Unix(exp, 0), time.Unix(upd, 0)
	if sexp != 0 {
		o.SyncedExpiresAt = time.Unix(sexp, 0)
	}
	return o, nil
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func repeat(s string, n int) string {
	out := ""
	for range n {
		out += s
	}
	return out
}
