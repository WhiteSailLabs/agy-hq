package taint

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// NormThreadKey trims whitespace and strips a single leading `<lower(conn)>:thread:`
// or `<lower(conn)>:space:` prefix (case-insensitive). Empty results return "".
func NormThreadKey(conn, raw string) string {
	s := strings.TrimSpace(raw)
	c := strings.ToLower(strings.TrimSpace(conn))
	if s == "" || c == "" {
		return s
	}
	lower := strings.ToLower(s)
	for _, pfx := range []string{c + ":thread:", c + ":space:"} {
		if strings.HasPrefix(lower, pfx) {
			return strings.TrimSpace(s[len(pfx):])
		}
	}
	return s
}

// CanonicalThreadAnchor returns `thread:<connector>:<24-hex>` using
// SHA-256(lower(trim(conn)) + "\x00" + lower(trim(acct)) + "\x00" + NormThreadKey(conn, threadKey))[:12].
// Returns "" when conn or normalized threadKey is empty.
func CanonicalThreadAnchor(conn, acct, threadKey string) string {
	c := strings.ToLower(strings.TrimSpace(conn))
	a := strings.ToLower(strings.TrimSpace(acct))
	tk := NormThreadKey(c, threadKey)
	if c == "" || tk == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(c + "\x00" + a + "\x00" + tk))
	return "thread:" + c + ":" + hex.EncodeToString(sum[:12])
}

// CanonicalGChatAnchor returns `gchat:<24-hex>` using
// SHA-256(lower(trim(acct)) + "\x00" + trim(space) + "\x00" + trim(thread))[:12].
// Returns "" when space is empty.
func CanonicalGChatAnchor(acct, space, thread string) string {
	a := strings.ToLower(strings.TrimSpace(acct))
	sp := strings.TrimSpace(space)
	th := strings.TrimSpace(thread)
	if sp == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(a + "\x00" + sp + "\x00" + th))
	return "gchat:" + hex.EncodeToString(sum[:12])
}

// IsQualifyingQuarantinedReader reports whether rec strictly resolves to ProfileQuarantinedReader
// (!IsFailClosed && Grant == nil && SchemaVersion < SchemaVersion) and covers the normalized
// (conn, resolvedAcct, threadKey) triple without wildcarding an empty rec.Account against a
// non-empty resolvedAcct (RFC-0040 §3.2, §4.3).
func IsQualifyingQuarantinedReader(rec Record, tainted bool, conn, resolvedAcct, threadKey string) bool {
	if !tainted {
		return false
	}
	if rec.IsFailClosed() || rec.Grant != nil || rec.SchemaVersion >= SchemaVersion {
		return false
	}
	c := strings.ToLower(strings.TrimSpace(conn))
	a := strings.ToLower(strings.TrimSpace(resolvedAcct))
	tk := NormThreadKey(c, threadKey)
	if c == "" || tk == "" {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(rec.Connector), c) {
		return false
	}
	recAcct := strings.ToLower(strings.TrimSpace(rec.Account))
	if recAcct != a {
		return false
	}
	for _, k := range rec.ItemKeys {
		if nk := NormThreadKey(c, k); nk != "" && nk == tk {
			return true
		}
	}
	return false
}
