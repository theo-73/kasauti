package auditlog

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"kasauti/internal/identity"
)

// GenesisPrevHash is the prev_hash value for seq 1.
var GenesisPrevHash = strings.Repeat("0", 64)

// Entry is one immutable line in the hash-chained JSONL audit log.
type Entry struct {
	Seq      uint64         `json:"seq"`
	Time     string         `json:"time"`
	PrevHash string         `json:"prev_hash"`
	Hash     string         `json:"hash"`
	Actor    string         `json:"actor"`
	Action   string         `json:"action"`
	Reason   string         `json:"reason"`
	Data     jsontext.Value `json:"data,omitzero"`
}

func computeHash(e Entry) (string, error) {
	e.Hash = ""
	raw, err := identity.MarshalStrict(e)
	if err != nil {
		return "", fmt.Errorf("marshal entry for hashing: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Log is an append-only, fsynced, hash-chained JSONL writer.
type Log struct {
	mu       sync.Mutex
	path     string
	file     *os.File
	nextSeq  uint64
	lastHash string
	onAppend func(Entry)
}

// Open opens or creates path. If non-empty, the existing hash chain is verified first
// so new entries can never be appended to a tampered log.
func Open(path string) (*Log, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}
	entries, err := Replay(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("verify existing log: %w", err)
	}
	nextSeq := uint64(1)
	lastHash := GenesisPrevHash
	if n := len(entries); n > 0 {
		nextSeq = entries[n-1].Seq + 1
		lastHash = entries[n-1].Hash
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return &Log{
		path:     path,
		file:     f,
		nextSeq:  nextSeq,
		lastHash: lastHash,
	}, nil
}

// SetOnAppend registers a callback invoked outside the log mutex after durable write.
func (l *Log) SetOnAppend(fn func(Entry)) {
	l.mu.Lock()
	l.onAppend = fn
	l.mu.Unlock()
}

// Path returns the filesystem path of the log.
func (l *Log) Path() string {
	return l.path
}

// Append hashes, writes, and fsyncs one new audit log entry.
func (l *Log) Append(actor, action, reason string, data any) (Entry, error) {
	var rawData jsontext.Value
	if data != nil {
		b, err := identity.MarshalStrict(data)
		if err != nil {
			return Entry{}, fmt.Errorf("marshal entry data: %w", err)
		}
		rawData = jsontext.Value(b)
	}

	l.mu.Lock()
	if l.file == nil {
		l.mu.Unlock()
		return Entry{}, errors.New("audit log is closed")
	}
	e := Entry{
		Seq:      l.nextSeq,
		Time:     time.Now().UTC().Format(time.RFC3339Nano),
		PrevHash: l.lastHash,
		Actor:    actor,
		Action:   action,
		Reason:   reason,
		Data:     rawData,
	}
	h, err := computeHash(e)
	if err != nil {
		l.mu.Unlock()
		return Entry{}, err
	}
	e.Hash = h
	line, err := identity.MarshalStrict(e)
	if err != nil {
		l.mu.Unlock()
		return Entry{}, fmt.Errorf("marshal entry line: %w", err)
	}
	line = append(line, '\n')
	if _, err := l.file.Write(line); err != nil {
		l.mu.Unlock()
		return Entry{}, fmt.Errorf("write audit log: %w", err)
	}
	if err := l.file.Sync(); err != nil {
		l.mu.Unlock()
		return Entry{}, fmt.Errorf("sync audit log: %w", err)
	}
	l.nextSeq++
	l.lastHash = e.Hash
	cb := l.onAppend
	l.mu.Unlock()

	if cb != nil {
		cb(e)
	}
	return e, nil
}

// Close closes the underlying log file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

// ReadAll acquires the log mutex before replaying so reads never race with Append.
func (l *Log) ReadAll() ([]Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Replay(l.path)
}

// VerifyFile checks JSON validity, sequential numbering, prev_hash links, and SHA-256 hashes.
// It uses bufio.Reader.ReadBytes so lines larger than 64 KB (e.g. CSV payloads) work safely.
func VerifyFile(path string) (uint64, error) {
	entries, err := Replay(path)
	if err != nil {
		return 0, err
	}
	return uint64(len(entries)), nil
}

// Replay verifies the entire hash chain and returns all ordered entries.
func Replay(path string) ([]Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	reader := bufio.NewReaderSize(f, 64*1024)
	var entries []Entry
	expectedSeq := uint64(1)
	expectedPrev := GenesisPrevHash

	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimRight(line, "\r\n")
			if len(trimmed) == 0 {
				return nil, fmt.Errorf("seq %d: unexpected blank line", expectedSeq)
			}
			var e Entry
			if err := identity.UnmarshalStrict(trimmed, &e); err != nil {
				return nil, fmt.Errorf("seq %d: invalid JSON entry: %w", expectedSeq, err)
			}
			if e.Seq != expectedSeq {
				return nil, fmt.Errorf("seq %d: got seq %d", expectedSeq, e.Seq)
			}
			if e.PrevHash != expectedPrev {
				return nil, fmt.Errorf("seq %d: prev_hash mismatch (want %s, got %s)", expectedSeq, expectedPrev, e.PrevHash)
			}
			wantHash, err := computeHash(e)
			if err != nil {
				return nil, fmt.Errorf("seq %d: %w", expectedSeq, err)
			}
			if e.Hash != wantHash {
				return nil, fmt.Errorf("seq %d: hash mismatch (want %s, got %s)", expectedSeq, wantHash, e.Hash)
			}
			entries = append(entries, e)
			expectedSeq++
			expectedPrev = e.Hash
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("read audit log: %w", readErr)
		}
	}
	return entries, nil
}
