// Package canary mints per-requester fake credentials. A tdk_ token encodes
// the ban key it was issued to, so when it comes back from a different IP we
// can link the two addresses into one attacker pool without a lookup.
//
// tdk_<base32(ver|fam|addr|issued_unix|nonce)>.<base32(hmac[:15])>
//
// AWS-style pairs can't carry a payload in 16 chars. Their id is a nonce plus a
// short MAC, so it is recognisable as ours; who it went to is in the store.
package canary

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const (
	prefix  = "tdk_"
	version = 1
	macLen  = 15

	awsPrefix   = "AKIA"
	awsNonceLen = 5
	awsMACLen   = 5
)

var (
	b32       = base32.StdEncoding.WithPadding(base32.NoPadding)
	tokenRe   = regexp.MustCompile(`tdk_[a-z2-7]{16,40}\.[a-z2-7]{24}`)
	awsKeyRe  = regexp.MustCompile(`AKIA[A-Z2-7]{16}`)
	ErrBadTok = errors.New("invalid canary token")
)

type Info struct {
	ID       string // payload part, unique per token
	Key      netip.Prefix
	IssuedAt time.Time
}

// Issue mints a token bound to key.
func Issue(secret []byte, key netip.Prefix, now time.Time) (string, Info, error) {
	a := key.Addr()
	var payload []byte
	if a.Is4() {
		b := a.As4()
		payload = append([]byte{version, 4}, b[:]...)
	} else {
		b := a.As16()
		payload = append([]byte{version, 6}, b[:8]...)
	}
	payload = binary.BigEndian.AppendUint32(payload, uint32(now.Unix()))
	nonce := make([]byte, 6)
	if _, err := rand.Read(nonce); err != nil {
		return "", Info{}, err
	}
	payload = append(payload, nonce...)
	id := strings.ToLower(b32.EncodeToString(payload))
	tok := prefix + id + "." + strings.ToLower(b32.EncodeToString(sum(secret, payload)))
	return tok, Info{ID: id, Key: key, IssuedAt: time.Unix(int64(uint32(now.Unix())), 0)}, nil
}

// Decode verifies the MAC and recovers who the token was issued to.
func Decode(secret []byte, tok string) (Info, error) {
	body, ok := strings.CutPrefix(tok, prefix)
	if !ok {
		return Info{}, ErrBadTok
	}
	idPart, macPart, ok := strings.Cut(body, ".")
	if !ok {
		return Info{}, ErrBadTok
	}
	payload, err := b32.DecodeString(strings.ToUpper(idPart))
	if err != nil {
		return Info{}, ErrBadTok
	}
	gotMAC, err := b32.DecodeString(strings.ToUpper(macPart))
	if err != nil || !hmac.Equal(gotMAC, sum(secret, payload)) {
		return Info{}, ErrBadTok
	}
	if len(payload) < 2 || payload[0] != version {
		return Info{}, ErrBadTok
	}
	var key netip.Prefix
	rest := payload[2:]
	switch payload[1] {
	case 4:
		if len(rest) != 4+4+6 {
			return Info{}, ErrBadTok
		}
		key = netip.PrefixFrom(netip.AddrFrom4([4]byte(rest[:4])), 32)
		rest = rest[4:]
	case 6:
		if len(rest) != 8+4+6 {
			return Info{}, ErrBadTok
		}
		var b [16]byte
		copy(b[:8], rest[:8])
		key = netip.PrefixFrom(netip.AddrFrom16(b), 64)
		rest = rest[8:]
	default:
		return Info{}, ErrBadTok
	}
	issued := time.Unix(int64(binary.BigEndian.Uint32(rest[:4])), 0)
	return Info{ID: strings.ToLower(idPart), Key: key, IssuedAt: issued}, nil
}

// FindTokens returns tdk_ tokens appearing anywhere in s.
func FindTokens(s string) []string { return dedupe(tokenRe.FindAllString(s, -1)) }

// FindAWSKeyIDs returns AKIA… access key IDs appearing in s.
func FindAWSKeyIDs(s string) []string { return dedupe(awsKeyRe.FindAllString(s, -1)) }

// NewAWSPair mints a fake access key id / secret. The secret is derived from
// the id so it needn't be stored; only id → issued key goes in the store.
func NewAWSPair(secret []byte) (keyID, secretKey string, err error) {
	raw := make([]byte, awsNonceLen, awsNonceLen+awsMACLen)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	keyID = awsPrefix + b32.EncodeToString(append(raw, awsMAC(secret, raw)...))
	secretKey = base64.StdEncoding.EncodeToString(sum(secret, []byte("aws|"+keyID))[:30])
	return keyID, secretKey, nil
}

// IsOurAWSKeyID reports whether id was minted with secret. The Worker does the
// same check, since it has no store.
func IsOurAWSKeyID(secret []byte, id string) bool {
	raw, err := b32.DecodeString(strings.TrimPrefix(id, awsPrefix))
	if err != nil || len(raw) != awsNonceLen+awsMACLen {
		return false
	}
	return hmac.Equal(raw[awsNonceLen:], awsMAC(secret, raw[:awsNonceLen]))
}

func awsMAC(secret, nonce []byte) []byte {
	return sum(secret, append([]byte("awsid|"), nonce...))[:awsMACLen]
}

func sum(secret, msg []byte) []byte {
	h := hmac.New(sha256.New, secret)
	h.Write(msg)
	return h.Sum(nil)[:macLen]
}

func dedupe(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := in[:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
