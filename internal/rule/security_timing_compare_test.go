// Package rule tests security.timing-safe-comparison.
//
// These fixtures pin which comparisons of a computed MAC or hash become a finding, and which digest-free or safe comparisons stay quiet.
package rule

import (
	"testing"

	"github.com/blundergoat/gruff-go/internal/parser"
)

// TestTimingSafeComparisonRule checks the finding a developer sees when a secret digest is compared with ==, != or bytes.Equal.
//
// An HMAC with a salt key and a plain hash report only beside a secret word.
// The safe comparison functions, constants, names without a computed digest, public-content hashes and digest-free helpers stay quiet.
// Returns no value.
func TestTimingSafeComparisonRule(t *testing.T) {
	tests := []struct {
		name string
		code string
		want int
	}{
		{
			name: "an inner binding does not inherit a digest from its namesake",
			code: `package sample
import "crypto/sha256"
func matches(data []byte, secret string) bool {
	value := sha256.Sum256(data)
	_ = value
	return func(value string) bool { return value == secret }("ready")
}
`,
			want: 0,
		},
		{
			name: "hex hmac compared with a request header reports",
			code: `package sample

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
)

func verify(r *http.Request, key, body []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	return r.Header.Get("X-Signature") == expected
}
`,
			want: 1,
		},
		{
			name: "hmac sum in bytes.Equal reports",
			code: `package sample

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
)

func verify(key, body, given []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return bytes.Equal(mac.Sum(nil), given)
}
`,
			want: 1,
		},
		{
			name: "public host fingerprint using an HMAC and a salt stays quiet",
			code: `package sample

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
)

type hashedHost struct{ salt, hash []byte }

func hashHost(hostname string, salt []byte) []byte {
	hasher := hmac.New(sha1.New, salt)
	hasher.Write([]byte(hostname))
	return hasher.Sum(nil)
}

func (host *hashedHost) match(name string) bool {
	return bytes.Equal(hashHost(name, host.salt), host.hash)
}
`,
			want: 0,
		},
		{
			name: "same-package Md5Sum helper compared with an OTP reports",
			code: `package sample

import (
	"crypto/md5"
	"encoding/hex"
)

func Md5Sum(text string) string {
	digest := md5.Sum([]byte(text))
	return hex.EncodeToString(digest[:])
}

func check(sotp, otp string) bool {
	return sotp != Md5Sum(otp)
}
`,
			want: 1,
		},
		{
			name: "same-package Md5Sum helper compared with != reports",
			code: `package sample

import (
	"crypto/md5"
	"encoding/hex"
)

func Md5Sum(text string) string {
	hasher := md5.New()
	hasher.Write([]byte(text))
	return hex.EncodeToString(hasher.Sum(nil))
}

func check(uid, sign string) bool {
	signature := Md5Sum(uid)
	if sign != signature {
		return false
	}
	return true
}
`,
			want: 1,
		},
		{
			name: "plain hash beside a secret name in bytes.Equal reports",
			code: `package sample

import (
	"bytes"
	"crypto/sha256"
)

func matches(presented, storedSecret []byte) bool {
	sum := sha256.Sum256(presented)
	return bytes.Equal(sum[:], storedSecret)
}
`,
			want: 1,
		},
		{
			name: "pagination token compared with a content hash stays quiet",
			code: `package sample

import (
	"crypto/sha256"
	"encoding/hex"
)

func groupNextToken(file, group string) string {
	h := sha256.New()
	h.Write([]byte(file + ";" + group))
	return hex.EncodeToString(h.Sum(nil))
}

func atCursor(nextToken, file, group string) bool {
	return nextToken == groupNextToken(file, group)
}
`,
			want: 0,
		},
		{
			name: "helper with any name that returns an HMAC reports",
			code: `package sample

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
)

func expected(key, body []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return mac.Sum(nil)
}

func verify(key, body, given []byte) bool {
	return bytes.Equal(expected(key, body), given)
}
`,
			want: 1,
		},
		{
			name: "plain hashes of public content stay quiet",
			code: `package sample

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
)

type item struct{ hash [32]byte }

func unchanged(w http.ResponseWriter, r *http.Request, body []byte, cached *item) bool {
	responseHash := sha256.Sum256(body)
	if etag := r.Header.Get("If-None-Match"); etag == fmt.Sprintf("\"%X\"", responseHash) {
		w.WriteHeader(http.StatusNotModified)
		return true
	}
	hash := sha256.Sum256(body)
	return bytes.Equal(cached.hash[:], hash[:])
}
`,
			want: 0,
		},
		{
			name: "helper that returns an error stays quiet",
			code: `package sample

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
)

var errIncorrectPassword = errors.New("incorrect password")

func verifyMac(expected, message, password []byte) error {
	mac := hmac.New(sha256.New, password)
	mac.Write(message)
	if !hmac.Equal(mac.Sum(nil), expected) {
		return errIncorrectPassword
	}
	return nil
}

func decode(expected, message, password []byte) bool {
	err := verifyMac(expected, message, password)
	return err == errIncorrectPassword
}
`,
			want: 0,
		},
		{
			name: "base64 and Sprintf encodings report",
			code: `package sample

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

func verify(key, body []byte, given, givenHex string) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	if base64.StdEncoding.EncodeToString(mac.Sum(nil)) != given {
		return false
	}
	return fmt.Sprintf("%x", mac.Sum(nil)) == givenHex
}
`,
			want: 2,
		},
		{
			name: "comparison inside a function literal reports",
			code: `package sample

import (
	"crypto/hmac"
	"crypto/sha256"
	"net/http"
)

func handler(key []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		mac := hmac.New(sha256.New, key)
		if string(mac.Sum(nil)) != r.Header.Get("X-Signature") {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}
}
`,
			want: 1,
		},
		{
			name: "hmac.Equal stays quiet",
			code: `package sample

import (
	"crypto/hmac"
	"crypto/sha256"
)

func verify(key, body, given []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return hmac.Equal(mac.Sum(nil), given)
}
`,
			want: 0,
		},
		{
			name: "subtle.ConstantTimeCompare stays quiet",
			code: `package sample

import (
	"crypto/sha256"
	"crypto/subtle"
)

func matches(token, stored []byte) bool {
	sum := sha256.Sum256(token)
	return subtle.ConstantTimeCompare(sum[:], stored) == 1
}
`,
			want: 0,
		},
		{
			name: "signature names without a computed digest stay quiet",
			code: `package sample

const proxyProtoV2Sig = "\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A"

func detect(header []byte, sign, signature string) bool {
	if string(header[:12]) != proxyProtoV2Sig {
		return false
	}
	return sign == signature
}
`,
			want: 0,
		},
		{
			name: "shadowed constant and standard library SHA-3 report",
			code: `package sample
import ("bytes"; "crypto/hmac"; "crypto/sha256"; "crypto/sha3")
const expected = "known"
func check(message, key, expected []byte, passwordHash [32]byte) bool {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(message)
	return bytes.Equal(mac.Sum(nil), expected) || sha3.Sum256(message) == passwordHash
}
`,
			want: 2,
		},
		{
			name: "digest compared with constants stays quiet",
			code: `package sample

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

const knownDigest = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

func check(key []byte) bool {
	mac := hmac.New(sha256.New, key)
	if mac.Sum(nil) == nil {
		return false
	}
	encoded := hex.EncodeToString(mac.Sum(nil))
	return encoded != "" && encoded == knownDigest
}
`,
			want: 0,
		},
		{
			name: "helper that returns no digest or lives in another package stays quiet",
			code: `package sample

import "example.com/digests"

func checksum(data []byte) uint32 { return uint32(len(data)) }

func check(data []byte, expected uint32, given string) bool {
	if checksum(data) != expected {
		return false
	}
	return digests.Md5Sum(string(data)) == given // a helper in another package is never read
}
`,
			want: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unit := parseOne(t, "sample.go", tt.code)
			findings := TimingSafeComparisonRule{}.AnalyzeUnit(unit, Context{})
			if len(findings) != tt.want {
				t.Fatalf("findings = %#v, want %d", findings, tt.want)
			}
		})
	}
}

// TestTimingSafeComparisonReadsSiblingFiles checks that a digest helper or constant declared in another file of the package is seen.
//
// A helper in a sibling file that returns a hash makes a password comparison report; a constant in a sibling file keeps it quiet.
// A helper in another package does not count, even when its file shares the directory as an external test package does.
// Returns no value.
func TestTimingSafeComparisonReadsSiblingFiles(t *testing.T) {
	helper := parseOne(t, "pkg/helper.go", `package sample

import "crypto/sha256"

const pinnedDigest = "pinned"

func passwordSum(password string) string {
	sum := sha256.Sum256([]byte(password))
	return string(sum[:])
}
`)
	otherPackage := parseOne(t, "other/helper.go", `package other

import "crypto/sha256"

func passwordSum(password string) string {
	sum := sha256.Sum256([]byte(password))
	return string(sum[:])
}
`)
	externalTestPackage := parseOne(t, "pkg/helper_external.go", `package sample_test

import "crypto/sha256"

func passwordSum(password string) string {
	sum := sha256.Sum256([]byte(password))
	return string(sum[:])
}
`)
	tests := []struct {
		name     string
		siblings []parser.Unit
		code     string
		want     int
	}{
		{"sibling hash helper reports", []parser.Unit{helper}, "package sample\n\nfunc check(password, given string) bool { return passwordSum(password) == given }\n", 1},
		{"callback shadows sibling helper", []parser.Unit{helper}, "package sample\n\nfunc check(passwordSum func(string) string, password, given string) bool { return passwordSum(password) == given }\n", 0},
		{"sibling constant stays quiet", []parser.Unit{helper}, "package sample\n\nfunc check(password string) bool { return passwordSum(password) == pinnedDigest }\n", 0},
		{"helper in another package stays quiet", []parser.Unit{otherPackage}, "package sample\n\nfunc check(password, given string) bool { return passwordSum(password) == given }\n", 0},
		{"helper of another package in the same directory stays quiet", []parser.Unit{externalTestPackage}, "package sample\n\nfunc check(password, given string) bool { return passwordSum(password) == given }\n", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unit := parseOne(t, "pkg/check.go", tt.code)
			findings := TimingSafeComparisonRule{}.AnalyzeUnit(unit, Context{ProjectUnits: tt.siblings})
			if len(findings) != tt.want {
				t.Fatalf("findings = %#v, want %d", findings, tt.want)
			}
		})
	}
}
