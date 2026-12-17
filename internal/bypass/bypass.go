// Package bypass signs and verifies the header authorised scanners (atomic,
// contracted pentesters) send so their decoy hits are logged but never punished.
//
// Header: X-Trapdoor-Auth: <unix_ts>.<hex hmac_sha256(secret, "<unix_ts>|<host>")>
package bypass

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

const Header = "X-Trapdoor-Auth"

// clockSkew tolerates scanners whose clocks run slightly ahead.
const clockSkew = 30 * time.Second

func Sign(secret []byte, host string, now time.Time) string {
	ts := strconv.FormatInt(now.Unix(), 10)
	return ts + "." + mac(secret, ts, host)
}

func Verify(secret []byte, header, host string, now time.Time, maxAge time.Duration) bool {
	ts, sig, ok := strings.Cut(header, ".")
	if !ok || len(secret) == 0 {
		return false
	}
	unix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	age := now.Sub(time.Unix(unix, 0))
	if age > maxAge || age < -clockSkew {
		return false
	}
	return hmac.Equal([]byte(sig), []byte(mac(secret, ts, host)))
}

func mac(secret []byte, ts, host string) string {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(ts + "|" + strings.ToLower(host)))
	return hex.EncodeToString(h.Sum(nil))
}
