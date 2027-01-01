// Package remoteauth verifies remote MCP resource tokens and exchanges them
// for BFF-bound tokens according to RFC 8707 / RFC 9728 / RFC 8693.
//
// 包 remoteauth 校验远程 MCP 资源令牌，并按 RFC 8707/9728/8693 换取面向 BFF 的受限令牌。
package remoteauth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Claims: 远程 MCP 资源令牌声明
//
// Claims: claims of a remote MCP resource token
type Claims struct {
	// Iss: 签发方
	//
	// Iss: issuer
	Iss string `json:"iss"`
	// Sub: 用户 sub
	//
	// Sub: user subject
	Sub string `json:"sub"`
	// Aud: 资源受众
	//
	// Aud: resource audience
	Aud string `json:"aud"`
	// ClientID: 宿主客户端 ID
	//
	// ClientID: host client ID
	ClientID string `json:"client_id"`
	// ConnectionID: 绑定连接
	//
	// ConnectionID: bound connection
	ConnectionID string `json:"connection_id"`
	// Scope: 授权范围
	//
	// Scope: granted scope
	Scope string `json:"scope"`
	// Resource: RFC 8707 资源指示
	//
	// Resource: RFC 8707 resource indicator
	Resource string `json:"resource"`
	// TokenUse: 令牌用途
	//
	// TokenUse: token purpose
	TokenUse string `json:"token_use"`
	// Exp: 过期时间
	//
	// Exp: expiration unix seconds
	Exp int64 `json:"exp"`
}

// Verifier: 使用 BFF JWKS 校验资源令牌并做受限令牌交换
//
// Verifier: verify resource tokens via BFF JWKS and perform restricted token exchange
type Verifier struct {
	// BFFURL: 目标 BFF 地址
	//
	// BFFURL: target BFF base URL
	BFFURL string
	// ResourceURL: 本入口公开资源地址
	//
	// ResourceURL: public resource URL of this MCP entry
	ResourceURL string
	// Issuer: 可信签发方
	//
	// Issuer: trusted issuer
	Issuer string
	// httpClient: 受限 HTTP 客户端
	//
	// httpClient: bounded HTTP client
	httpClient *http.Client

	mu     sync.Mutex
	key    *rsa.PublicKey
	kid    string
	keyExp time.Time
}

// NewVerifier: 构造远程令牌校验器
//
// NewVerifier: construct a remote token verifier
func NewVerifier(bffURL, resourceURL, issuer string) *Verifier {
	return &Verifier{
		BFFURL:      strings.TrimRight(bffURL, "/"),
		ResourceURL: strings.TrimRight(resourceURL, "/"),
		Issuer:      strings.TrimRight(issuer, "/"),
		httpClient:  &http.Client{Timeout: 10 * time.Second},
	}
}

// Authenticate: 校验资源令牌并换取 BFF 受限令牌
//
// Authenticate: verify the resource token and exchange it for a BFF-bound token
func (v *Verifier) Authenticate(ctx context.Context, raw string) (*Claims, string, error) {
	cl, err := v.Verify(ctx, raw)
	if err != nil {
		return nil, "", err
	}
	form := url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":      {raw},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"audience":           {v.BFFURL + "/api/v1/mcp"},
		"resource":           {v.ResourceURL},
		"scope":              {cl.Scope},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.BFFURL+"/oauth/mcp/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("token exchange failed (HTTP %d)", resp.StatusCode)
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil || out.AccessToken == "" {
		return nil, "", errors.New("invalid token exchange response")
	}
	return cl, out.AccessToken, nil
}

// Verify: 校验签名、签发方、受众、资源、用途与有效期
//
// Verify: verify signature, issuer, audience, resource, purpose and expiry
func (v *Verifier) Verify(ctx context.Context, raw string) (*Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed bearer token")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Alg != "RS256" {
		return nil, errors.New("unsupported token algorithm")
	}
	pub, err := v.publicKey(ctx, header.Kid)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) != nil {
		return nil, errors.New("invalid token signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var cl Claims
	if err := json.Unmarshal(payload, &cl); err != nil {
		return nil, err
	}
	if cl.Exp <= time.Now().Unix() || cl.TokenUse != "resource" || cl.Aud != v.ResourceURL ||
		cl.Resource != v.ResourceURL || (v.Issuer != "" && cl.Iss != v.Issuer) || cl.Sub == "" || cl.ConnectionID == "" {
		return nil, errors.New("invalid token claims")
	}
	return &cl, nil
}

func (v *Verifier) publicKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	if v.key != nil && v.kid == kid && time.Now().Before(v.keyExp) {
		key := v.key
		v.mu.Unlock()
		return key, nil
	}
	v.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.BFFURL+"/.well-known/jwks.json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks HTTP %d", resp.StatusCode)
	}
	var jwks struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&jwks); err != nil {
		return nil, err
	}
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" || k.Kid != kid {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		pub := &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: int(new(big.Int).SetBytes(eBytes).Int64()),
		}
		v.mu.Lock()
		v.key, v.kid, v.keyExp = pub, kid, time.Now().Add(10*time.Minute)
		v.mu.Unlock()
		return pub, nil
	}
	return nil, errors.New("signing key not found in JWKS")
}
