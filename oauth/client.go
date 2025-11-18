package oauth

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Client represents an OAuth 2.1 client with support for Dynamic Client Registration
type Client struct {
	Metadata      *AuthServerMetadata
	ClientID      string
	RedirectURI   string
	RegistryURL   string
	Scope         string
}

// RegistrationRequest represents a Dynamic Client Registration request (RFC 7591)
type RegistrationRequest struct {
	RedirectURIs             []string `json:"redirect_uris"`
	ClientName               string   `json:"client_name,omitempty"`
	GrantTypes               []string `json:"grant_types"`
	ResponseTypes            []string `json:"response_types"`
	TokenEndpointAuthMethod  string   `json:"token_endpoint_auth_method"`
	Scope                    string   `json:"scope,omitempty"`
}

// RegistrationResponse represents a Dynamic Client Registration response
type RegistrationResponse struct {
	ClientID                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	ClientSecretExpiresAt   int64    `json:"client_secret_expires_at,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	ClientName              string   `json:"client_name,omitempty"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	RegistrationAccessToken string   `json:"registration_access_token,omitempty"`
	RegistrationClientURI   string   `json:"registration_client_uri,omitempty"`
}

// TokenResponse represents an OAuth token endpoint response
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// NewClient creates a new OAuth client
func NewClient(metadata *AuthServerMetadata, registryURL, redirectURI, scope string) *Client {
	return &Client{
		Metadata:    metadata,
		RedirectURI: redirectURI,
		RegistryURL: registryURL,
		Scope:       scope,
	}
}

// Register performs Dynamic Client Registration with the authorization server
func (c *Client) Register() error {
	if c.Metadata.RegistrationEndpoint == "" {
		return fmt.Errorf("authorization server does not support dynamic client registration")
	}

	// Build registration request
	req := RegistrationRequest{
		RedirectURIs:            []string{c.RedirectURI},
		ClientName:              "MCP Registry Client PoC",
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "none", // Public client
		Scope:                   c.Scope,
	}

	reqBody, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("failed to marshal registration request: %w", err)
	}

	// Send registration request
	httpReq, err := http.NewRequest("POST", c.Metadata.RegistrationEndpoint, bytes.NewReader(reqBody))
	if err != nil {
		return fmt.Errorf("failed to create registration request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	httpResp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("failed to send registration request: %w", err)
	}
	defer httpResp.Body.Close()

	respBody, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return fmt.Errorf("failed to read registration response: %w", err)
	}

	if httpResp.StatusCode != http.StatusOK && httpResp.StatusCode != http.StatusCreated {
		return fmt.Errorf("registration failed with status %d: %s", httpResp.StatusCode, string(respBody))
	}

	// Parse registration response
	var resp RegistrationResponse
	if err := json.Unmarshal(respBody, &resp); err != nil {
		return fmt.Errorf("failed to parse registration response: %w", err)
	}

	c.ClientID = resp.ClientID
	return nil
}

// BuildAuthorizationURL constructs the OAuth authorization URL with PKCE
func (c *Client) BuildAuthorizationURL(pkce *PKCEChallenge, state string) (string, error) {
	if c.ClientID == "" {
		return "", fmt.Errorf("client not registered (missing client_id)")
	}

	// Normalize registry URL for resource parameter
	resourceURL, err := NormalizeURL(c.RegistryURL)
	if err != nil {
		return "", fmt.Errorf("failed to normalize registry URL: %w", err)
	}

	// Build authorization URL with all required parameters
	authURL, err := url.Parse(c.Metadata.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("invalid authorization endpoint: %w", err)
	}

	query := authURL.Query()
	query.Set("response_type", "code")
	query.Set("client_id", c.ClientID)
	query.Set("redirect_uri", c.RedirectURI)
	query.Set("scope", c.Scope)
	query.Set("state", state)
	query.Set("code_challenge", pkce.Challenge)
	query.Set("code_challenge_method", pkce.Method)
	query.Set("resource", resourceURL)

	authURL.RawQuery = query.Encode()
	return authURL.String(), nil
}

// ExchangeCodeForToken exchanges an authorization code for an access token
func (c *Client) ExchangeCodeForToken(code string, pkce *PKCEChallenge) (*TokenResponse, error) {
	// Normalize registry URL for resource parameter
	resourceURL, err := NormalizeURL(c.RegistryURL)
	if err != nil {
		return nil, fmt.Errorf("failed to normalize registry URL: %w", err)
	}

	// Build token request
	data := url.Values{}
	data.Set("grant_type", "authorization_code")
	data.Set("code", code)
	data.Set("redirect_uri", c.RedirectURI)
	data.Set("client_id", c.ClientID)
	data.Set("code_verifier", pkce.Verifier)
	data.Set("resource", resourceURL)

	// Send token request
	httpReq, err := http.NewRequest("POST", c.Metadata.TokenEndpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create token request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	httpResp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to send token request: %w", err)
	}
	defer httpResp.Body.Close()

	respBody, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read token response: %w", err)
	}

	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token exchange failed with status %d: %s", httpResp.StatusCode, string(respBody))
	}

	// Parse token response
	var tokenResp TokenResponse
	if err := json.Unmarshal(respBody, &tokenResp); err != nil {
		return nil, fmt.Errorf("failed to parse token response: %w", err)
	}

	return &tokenResp, nil
}

// GenerateState creates a cryptographically random state parameter for CSRF protection
func GenerateState() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
