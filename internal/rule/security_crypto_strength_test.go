// Package rule tests the security warnings developers receive for weak cryptography.
//
// These cases distinguish storage buckets from password, token, and key material.
package rule

import (
	"fmt"
	"testing"
)

// TestWeakCryptoRule checks that MD5 or SHA-1 on passwords and tokens, DES, RC4 and 1024-bit RSA keys each get one weak-crypto finding.
// Plain checksums and 2048-bit RSA keys stay quiet, so a failure means gruff-go analyse gives the wrong security advice.
// Returns no value.
func TestWeakCryptoRule(t *testing.T) {
	tests := []struct {
		name string
		code string
		want int
	}{
		{
			name: "md5 password hash",
			code: `// Package sample is a test package.
package sample

import "crypto/md5"

func HashPassword(password string) [16]byte {
	return md5.Sum([]byte(password))
}
`,
			want: 1,
		},
		{
			name: "sha1 token signature",
			code: `// Package sample is a test package.
package sample

import "crypto/sha1"

func tokenSignature(token string) [20]byte {
	digest := sha1.Sum([]byte(token))
	return digest
}
`,
			want: 1,
		},
		{
			name: "des cipher",
			code: `// Package sample is a test package.
package sample

import "crypto/des"

func buildCipher(key []byte) {
	_, _ = des.NewCipher(key)
}
`,
			want: 1,
		},
		{
			name: "rc4 cipher",
			code: `// Package sample is a test package.
package sample

import "crypto/rc4"

func buildCipher(key []byte) {
	_, _ = rc4.NewCipher(key)
}
`,
			want: 1,
		},
		{
			name: "small rsa key",
			code: `// Package sample is a test package.
package sample

import (
	"crypto/rand"
	"crypto/rsa"
)

func buildKey() {
	_, _ = rsa.GenerateKey(rand.Reader, 1024)
}
`,
			want: 1,
		},
		{
			name: "websocket handshake answer",
			code: `// Package sample is a test package.
package sample

import "crypto/sha1"

var keyGUID = []byte("258EAFA5-E914-47DA-95CA-C5AB0DC85B11")

func acceptKey(challengeKey string) []byte {
	_ = sha1.Sum([]byte(challengeKey))
	hash := sha1.New()
	hash.Write([]byte(challengeKey))
	hash.Write(keyGUID)
	return hash.Sum(nil)
}
`,
			want: 1,
		},
		{
			name: "websocket handshake written through io",
			code: `package sample
import ("crypto/sha1"; writer "io")
func acceptKey(challengeKey string) []byte {
	hash := sha1.New()
	writer.WriteString(hash, challengeKey)
	writer.WriteString(hash, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
	return hash.Sum(nil)
}`, want: 0,
		},
		{
			name: "digest taken before the websocket suffix",
			code: `package sample
import "crypto/sha1"
func acceptKey(challengeKey string, early bool) []byte {
	hash := sha1.New()
	hash.Write([]byte(challengeKey))
	if early { return hash.Sum(nil) }
	hash.Write([]byte("258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return hash.Sum(nil)
}`, want: 1,
		},
		{
			name: "websocket suffix declared beside the value that is hashed",
			code: `package sample
import "crypto/sha1"
func acceptKey(challengeKey string) [20]byte {
	var suffix, input = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", challengeKey
	_ = suffix
	return sha1.Sum([]byte(input))
}`, want: 1,
		},
		{
			name: "cache key",
			code: `// Package sample is a test package.
package sample

import "crypto/md5"

func SearchCacheKey(keyword string) [16]byte {
	return md5.Sum([]byte(keyword))
}
`,
			want: 0,
		},
		{
			name: "cache key made from a token",
			code: `// Package sample is a test package.
package sample

import "crypto/md5"

func SearchCacheKey(accessToken string) [16]byte {
	return md5.Sum([]byte(accessToken))
}
`,
			want: 1,
		},
		{
			name: "md5 checksum",
			code: `// Package sample is a test package.
package sample

import "crypto/md5"

func checksum(data []byte) [16]byte {
	return md5.Sum(data)
}
`,
			want: 0,
		},
		{
			name: "sha1 checksum",
			code: `// Package sample is a test package.
package sample

import "crypto/sha1"

func contentDigest(data []byte) [20]byte {
	sum := sha1.Sum(data)
	return sum
}
`,
			want: 0,
		},
		{
			name: "rsa 2048 key",
			code: `// Package sample is a test package.
package sample

import (
	"crypto/rand"
	"crypto/rsa"
)

func buildKey() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
}
`,
			want: 0,
		},
	}
	// Scan each weak primitive and safe checksum fixture against its expected warning count.
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			unit := parseOne(t, "crypto.go", testCase.code)
			findings := WeakCryptoRule{}.AnalyzeUnit(unit, Context{})
			// A count mismatch changes the security advice the developer receives.
			if len(findings) != testCase.want {
				t.Fatalf("findings = %#v, want %d", findings, testCase.want)
			}
		})
	}
}

// TestWeakCryptoRulePreservesKeyContext checks that MD5 or SHA-1 in a function named for a key, like deriveKey or keyDigest, gets one finding.
// A neutral checksum function hashing the same input stays outside the contextual rule and gets none.
// Returns no value.
func TestWeakCryptoRulePreservesKeyContext(t *testing.T) {
	tests := []struct {
		name string
		code string
		want int
	}{
		{
			name: "md5 key derivation",
			code: `package sample

import "crypto/md5"

func deriveKey(input []byte) [16]byte {
	return md5.Sum(input)
}

`,
			want: 1,
		},
		{
			name: "sha1 key digest",
			code: `package sample

import "crypto/sha1"

func keyDigest(input []byte) [20]byte {
	return sha1.Sum(input)
}
`,
			want: 1,
		},
		{
			name: "neutral checksum",
			code: `package sample

import "crypto/md5"

func checksum(input []byte) [16]byte {
	return md5.Sum(input)
}
`,
			want: 0,
		},
	}
	// Check that key derivation stays visible while a neutral checksum remains quiet.
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			unit := parseOne(t, "crypto.go", test.code)
			findings := WeakCryptoRule{}.AnalyzeUnit(unit, Context{})
			// A key-shaped digest must retain the expected security warning.
			if len(findings) != test.want {
				t.Fatalf("findings = %#v, want %d", findings, test.want)
			}
		})
	}
}

// TestWeakCryptoBucketProofRejectsEscapingValues checks that a one-byte MD5 bucket index still gets one finding when its proof breaks.
// Secret aliases, rebound or borrowed inputs, unknown byte consumers and a shadowed uint8 each break the storage-only proof.
// Returns no value.
func TestWeakCryptoBucketProofRejectsEscapingValues(t *testing.T) {
	tests := []struct {
		name  string
		input string
		index string
	}{
		{"secret through alias", "input := []byte(secretToken)", "digest.Sum(nil)[0]"},
		{"rebound input", "input := []byte(itemID); input = []byte(secretToken)", "digest.Sum(nil)[0]"},
		{"rebound parameter", "itemID = secretToken; input := []byte(itemID)", "digest.Sum(nil)[0]"},
		{"borrowed input", "input := []byte(itemID); change(input)", "digest.Sum(nil)[0]"},
		{"unknown byte consumer", "input := []byte(itemID)", "saveToken(digest.Sum(nil)[0])"},
		{"shadowed byte conversion", "uint8 := saveToken; input := []byte(itemID)", "uint8(digest.Sum(nil)[0])"},
	}
	// Try each alias or escaping value that prevents a complete storage-only proof.
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			code := fmt.Sprintf(`package sample
import ("crypto/md5"; "strconv")
func BucketKey(itemID, secretToken string) string {
    digest := md5.New()
    %s
    _, _ = digest.Write(input)
    bucketIndex := %s
    return "bucket" + strconv.Itoa(int(bucketIndex))
}
`, test.input, test.index)
			findings := WeakCryptoRule{}.AnalyzeUnit(parseOne(t, "crypto.go", code), Context{})
			// An unproved bucket-shaped flow must still show the developer one weak-crypto warning.
			if len(findings) != 1 {
				t.Fatalf("got %d weak-crypto warnings, want 1", len(findings))
			}
		})
	}
}

// TestWeakCryptoRuleDistinguishesBucketIndexFromKeyMaterial checks what a developer sees when a storage bucket uses one digest byte.
// A full digest key or secret input still needs a security warning.
// Returns no value.
func TestWeakCryptoRuleDistinguishesBucketIndexFromKeyMaterial(t *testing.T) {
	tests := []struct {
		name string
		code string
		want int
	}{
		{
			name: "storage bucket index",
			code: `package sample
import (
    "crypto/md5"
    "strconv"
)
type StoragePacker struct { viewPrefix string }
// BucketKey returns the storage key of the bucket where the item will be stored.
func (s *StoragePacker) BucketKey(itemID string) string {
    hf := md5.New()
    input := []byte(itemID)
    _, _ = hf.Write(input)
    index := uint8(hf.Sum(nil)[0])
    return s.viewPrefix + strconv.Itoa(int(index))
}
`,
			want: 0,
		},
		{
			name: "aliased sha1 bucket index",
			code: `package sample
import (
    hash "crypto/sha1"
    "strconv"
)
type Store struct { prefix string }
func (s *Store) BucketKey(itemID string) string {
    digest := hash.New()
    _, _ = digest.Write([]byte(itemID))
    bucketIndex := digest.Sum(nil)[0]
    return s.prefix + strconv.Itoa(int(bucketIndex))
}
`,
			want: 0,
		},
		{
			name: "full digest key",
			code: `package sample
import (
    "crypto/md5"
    "encoding/hex"
)
func BucketKey(itemID string) string {
    digest := md5.New()
    _, _ = digest.Write([]byte(itemID))
    return hex.EncodeToString(digest.Sum(nil))
}
`,
			want: 1,
		},
		{
			name: "secret input to bucket index",
			code: `package sample
import (
    "crypto/md5"
    "strconv"
)
func BucketKey(secretToken string) string {
    digest := md5.New()
    _, _ = digest.Write([]byte(secretToken))
    bucketIndex := digest.Sum(nil)[0]
    return "bucket" + strconv.Itoa(int(bucketIndex))
}
`,
			want: 1,
		},
		{
			name: "authentication bucket key",
			code: `package sample
import (
    "crypto/md5"
    "strconv"
)
func AuthBucketKey(itemID string) string {
    digest := md5.New()
    _, _ = digest.Write([]byte(itemID))
    bucketIndex := digest.Sum(nil)[0]
    return "bucket" + strconv.Itoa(int(bucketIndex))
}
`,
			want: 1,
		},
		{
			name: "authentication suffix after bucket key",
			code: `package sample
import (
    "crypto/md5"
    "strconv"
)
func BucketKeyAuth(itemID string) string {
    digest := md5.New()
    _, _ = digest.Write([]byte(itemID))
    bucketIndex := digest.Sum(nil)[0]
    return "bucket" + strconv.Itoa(int(bucketIndex))
}
`,
			want: 1,
		},
		{
			name: "security named hasher in bucket flow",
			code: `package sample
import (
    "crypto/md5"
    "strconv"
)
func BucketKey(itemID string) string {
    keyHasher := md5.New()
    _, _ = keyHasher.Write([]byte(itemID))
    bucketIndex := keyHasher.Sum(nil)[0]
    return "bucket" + strconv.Itoa(int(bucketIndex))
}
`,
			want: 1,
		},
		{
			name: "authentication comment on bucket index",
			code: `package sample
import (
    "crypto/md5"
    "strconv"
)
// BucketKey builds a token for authentication.
func BucketKey(itemID string) string {
    digest := md5.New()
    _, _ = digest.Write([]byte(itemID))
    bucketIndex := digest.Sum(nil)[0]
    return "bucket" + strconv.Itoa(int(bucketIndex))
}
`,
			want: 1,
		},
		{
			name: "bucket index reused as token",
			code: `package sample
import (
    "crypto/md5"
    "strconv"
)
func BucketKey(itemID string) string {
    digest := md5.New()
    _, _ = digest.Write([]byte(itemID))
    bucketIndex := digest.Sum(nil)[0]
    token := strconv.Itoa(int(bucketIndex))
    _ = token
    return "bucket" + strconv.Itoa(int(bucketIndex))
}
`,
			want: 1,
		},
		{
			name: "local conversion shadows strconv",
			code: `package sample
import (
    "crypto/md5"
    "strconv"
)
var _ = strconv.Itoa
type localFormatter struct{}
func (localFormatter) Itoa(value int) string { return "credential" }
func BucketKey(itemID string) string {
    strconv := localFormatter{}
    digest := md5.New()
    _, _ = digest.Write([]byte(itemID))
    bucketIndex := digest.Sum(nil)[0]
    return "bucket" + strconv.Itoa(int(bucketIndex))
}
`,
			want: 1,
		},
	}
	// Compare storage-only bucket flows with nearby uses that return key material.
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			unit := parseOne(t, "crypto.go", test.code)
			findings := WeakCryptoRule{}.AnalyzeUnit(unit, Context{})
			// The warning count must match the value's proved role in the scanned function.
			if len(findings) != test.want {
				t.Fatalf("findings = %#v, want %d", findings, test.want)
			}
		})
	}
}

// TestWeakCryptoBucketInputLengthObservations checks that Vault's len(input) check after Write keeps a bucket digest quiet.
// A len shadowed globally or locally to mutate the input, or an input rebound to a secret, brings back one finding.
// Returns no value.
func TestWeakCryptoBucketInputLengthObservations(t *testing.T) {
	tests := []struct {
		name        string
		declaration string
		extraUse    string
		want        int
	}{
		{name: "built-in input length", want: 0},
		{name: "global shadowed length", declaration: "func len(value []byte) int { value[0] = 0; return 0 }", want: 1},
		{name: "local shadowed length", extraUse: "len := func(value []byte) int { value[0] = 0; return 0 }", want: 1},
		{name: "input rebound before length", extraUse: "input = []byte(secretToken)", want: 1},
	}
	// Check ordinary length reads alongside shadowed or mutating lookalikes.
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			code := fmt.Sprintf(`package sample
import ("crypto/md5"; "strconv")
type StoragePacker struct { viewPrefix string }
%s
// BucketKey returns the storage key of the bucket where the given item will be stored.
func (s *StoragePacker) BucketKey(itemID string) string {
 hf := md5.New()
 input := []byte(itemID)
 %s
 n, err := hf.Write(input)
 if err != nil || n != len(input) { return "" }
 index := uint8(hf.Sum(nil)[0])
 return s.viewPrefix + strconv.Itoa(int(index))
}
`, test.declaration, test.extraUse)
			got := WeakCryptoRule{}.AnalyzeUnit(parseOne(t, "crypto.go", code), Context{})
			// Only a proved nonmutating input read may keep the bucket-shaped digest quiet.
			if len(got) != test.want {
				t.Fatalf("got %d weak-crypto warnings, want %d", len(got), test.want)
			}
		})
	}
}
