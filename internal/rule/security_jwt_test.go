// Package rule tests security.jwt-verify-bypass.
//
// These fixtures pin when a JWT read without signature verification becomes a finding, and when a verified or log-only flow stays quiet.
package rule

import "testing"

// TestJWTVerifyBypassRule checks the finding a developer sees when JWT signature verification is off or skipped.
//
// A no-verify mode always reports. A decode-only call reports when its claims are branched on, passed to a non-logging call,
// or passed to a method named like a logger whose result the function uses.
//
// Verified flows, logging and direct returns stay quiet, as do files without a JWT library import.
// Returns no value.
func TestJWTVerifyBypassRule(t *testing.T) {
	tests := []struct {
		name string
		code string
		want int
	}{
		{
			name: "golang-jwt ParseUnverified claims used in an assignment reports",
			code: `package sample

import "github.com/golang-jwt/jwt/v5"

func role(tokenString string) string {
	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser().ParseUnverified(tokenString, claims)
	if err != nil {
		return ""
	}
	name, _ := claims["role"].(string)
	return name
}
`,
			want: 1,
		},
		{
			name: "go-jose unverified claims returned directly stay quiet",
			code: `package sample

import "github.com/go-jose/go-jose/v3/jwt"

func tokenID(token string) *string {
	parsed, err := jwt.ParseSigned(token)
	if err != nil {
		return nil
	}
	var claims jwt.Claims
	if err = parsed.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return nil
	}
	return &claims.ID
}
`,
			want: 0,
		},
		{
			name: "go-jose unverified address used in client configuration reports",
			code: `package sample

import "github.com/go-jose/go-jose/v3/jwt"

func configureClient(parsed *jwt.JSONWebToken) error {
	claims := map[string]any{}
	if err := parsed.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return err
	}
	address, _ := claims["addr"].(string)
	return setClientAddress(address)
}
`,
			want: 1,
		},
		{
			name: "go-jose claims used before they are returned still report",
			code: `package sample

import "github.com/go-jose/go-jose/v3/jwt"

func tokenID(parsed *jwt.JSONWebToken) *string {
	var claims jwt.Claims
	if err := parsed.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return nil
	}
	if claims.ID == "" {
		return nil
	}
	return &claims.ID
}
`,
			want: 1,
		},
		{
			name: "jwx ParseInsecure token used in a branch reports",
			code: `package sample

import "github.com/lestrrat-go/jwx/v2/jwt"

func isAdmin(data []byte) bool {
	token, err := jwt.ParseInsecure(data)
	if err != nil {
		return false
	}
	return token.Subject() == "admin"
}
`,
			want: 1,
		},
		{
			name: "jwx WithVerify(false) reports",
			code: `package sample

import "github.com/lestrrat-go/jwx/v2/jwt"

func subject(data []byte) (string, error) {
	token, err := jwt.Parse(data, jwt.WithVerify(false))
	if err != nil {
		return "", err
	}
	return token.Subject(), nil
}
`,
			want: 1,
		},
		{
			name: "aliased golang-jwt none signature key reports",
			code: `package sample

import jwtlib "github.com/golang-jwt/jwt/v4"

func parse(tokenString string) (*jwtlib.Token, error) {
	return jwtlib.Parse(tokenString, func(*jwtlib.Token) (interface{}, error) {
		return jwtlib.UnsafeAllowNoneSignatureType, nil
	})
}
`,
			want: 1,
		},
		{
			name: "claims passed to a method that only starts like a logger word report",
			code: `package sample

import "github.com/golang-jwt/jwt/v5"

type sessions interface{ Login(subject any) }

func signIn(tokenString string, store sessions) {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(tokenString, claims); err != nil {
		return
	}
	store.Login(claims["sub"])
}
`,
			want: 1,
		},
		{
			name: "claims passed to a logger-named method whose result is used report",
			code: `package sample

import "github.com/golang-jwt/jwt/v5"

type directory interface{ Info(subject any) (string, error) }

func lookup(tokenString string, users directory) (string, error) {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(tokenString, claims); err != nil {
		return "", err
	}
	user, err := users.Info(claims["sub"])
	return user, err
}
`,
			want: 1,
		},
		{
			name: "decode-only claims that only reach logging stay quiet",
			code: `package sample

import (
	"log"

	"github.com/golang-jwt/jwt/v5"
)

type logger interface {
	Info(msg string, args ...any)
	Debugf(format string, args ...any)
}

func logSubject(tokenString string, events logger) {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(tokenString, claims); err != nil {
		return
	}
	log.Printf("token subject %v", claims["sub"])
	events.Info("token seen", "issuer", claims["iss"])
	events.Debugf("token audience %v", claims["aud"])
}
`,
			want: 0,
		},
		{
			name: "verifying another token does not clear unverified claim use",
			code: `package sample
import jwt "github.com/golang-jwt/jwt/v5"
func subject(incoming, other string, keyfunc jwt.Keyfunc) string {
	if _, err := jwt.Parse(other, keyfunc); err != nil { return "" }
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(incoming, claims); err != nil { return "" }
	value, _ := claims["sub"].(string)
	return value
}
`,
			want: 1,
		},
		{
			name: "key lookup before a verifying parse stays quiet",
			code: `package sample

import "github.com/golang-jwt/jwt/v5"

func verify(tokenString string, keys map[string]any) (*jwt.Token, error) {
	unverified, _, err := jwt.NewParser().ParseUnverified(tokenString, jwt.MapClaims{})
	if err != nil {
		return nil, err
	}
	keyID, _ := unverified.Header["kid"].(string)
	return jwt.Parse(tokenString, func(*jwt.Token) (interface{}, error) { return keys[keyID], nil })
}
`,
			want: 0,
		},
		{
			name: "go-jose verified claims stay quiet",
			code: `package sample

import "github.com/go-jose/go-jose/v3/jwt"

func subject(token string, key any) (string, error) {
	parsed, err := jwt.ParseSigned(token)
	if err != nil {
		return "", err
	}
	var claims jwt.Claims
	if err := parsed.Claims(key, &claims); err != nil {
		return "", err
	}
	return claims.Subject, nil
}
`,
			want: 0,
		},
		{
			name: "jwx WithVerify(true) stays quiet",
			code: `package sample

import "github.com/lestrrat-go/jwx/v2/jwt"

func subject(data []byte) (string, error) {
	token, err := jwt.Parse(data, jwt.WithVerify(true))
	if err != nil {
		return "", err
	}
	return token.Subject(), nil
}
`,
			want: 0,
		},
		{
			name: "same method name without a JWT import stays quiet",
			code: `package sample

type parser struct{}

func (parser) ParseUnverified(text string) (string, error) { return text, nil }

func read(text string) string {
	value, _ := parser{}.ParseUnverified(text)
	return value
}
`,
			want: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unit := parseOne(t, "sample.go", tt.code)
			findings := JWTVerifyBypassRule{}.AnalyzeUnit(unit, Context{})
			if len(findings) != tt.want {
				t.Fatalf("findings = %#v, want %d", findings, tt.want)
			}
		})
	}
}
