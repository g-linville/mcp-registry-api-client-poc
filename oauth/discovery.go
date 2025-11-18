package oauth

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// AuthServerMetadata represents the OAuth 2.0 Authorization Server Metadata
// as defined in RFC 8414 and OpenID Connect Discovery
type AuthServerMetadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	RegistrationEndpoint              string   `json:"registration_endpoint,omitempty"`
	ScopesSupported                   []string `json:"scopes_supported,omitempty"`
	ResponseTypesSupported            []string `json:"response_types_supported,omitempty"`
	GrantTypesSupported               []string `json:"grant_types_supported,omitempty"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported,omitempty"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`
}

// DiscoverAuthServer discovers OAuth authorization server metadata for the given registry URL.
// It follows the discovery process defined in RFC 8414 with fallback to OpenID Connect Discovery.
func DiscoverAuthServer(registryURL string) (*AuthServerMetadata, error) {
	// Parse the registry URL to construct well-known URLs
	parsedURL, err := url.Parse(registryURL)
	if err != nil {
		return nil, fmt.Errorf("invalid registry URL: %w", err)
	}

	baseURL := fmt.Sprintf("%s://%s", parsedURL.Scheme, parsedURL.Host)
	path := parsedURL.Path

	// Try discovery URLs in order of preference
	discoveryURLs := buildDiscoveryURLs(baseURL, path)

	var lastErr error
	for _, discoveryURL := range discoveryURLs {
		metadata, err := fetchMetadata(discoveryURL)
		if err == nil {
			return metadata, nil
		}
		lastErr = err
	}

	return nil, fmt.Errorf("failed to discover authorization server metadata: %w", lastErr)
}

// buildDiscoveryURLs constructs the list of well-known URLs to try for discovery
func buildDiscoveryURLs(baseURL, path string) []string {
	var urls []string

	// For URLs with paths (e.g., https://auth.example.com/tenant1)
	if path != "" && path != "/" {
		// Try: /.well-known/oauth-authorization-server{path}
		urls = append(urls, fmt.Sprintf("%s/.well-known/oauth-authorization-server%s", baseURL, path))
		// Try: /.well-known/openid-configuration{path}
		urls = append(urls, fmt.Sprintf("%s/.well-known/openid-configuration%s", baseURL, path))
		// Try: {path}/.well-known/openid-configuration
		urls = append(urls, fmt.Sprintf("%s%s/.well-known/openid-configuration", baseURL, path))
	}

	// For URLs without paths (e.g., https://auth.example.com)
	// Try: /.well-known/oauth-authorization-server
	urls = append(urls, fmt.Sprintf("%s/.well-known/oauth-authorization-server", baseURL))
	// Try: /.well-known/openid-configuration
	urls = append(urls, fmt.Sprintf("%s/.well-known/openid-configuration", baseURL))

	return urls
}

// fetchMetadata retrieves and parses OAuth server metadata from a well-known URL
func fetchMetadata(discoveryURL string) (*AuthServerMetadata, error) {
	resp, err := http.Get(discoveryURL)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch metadata from %s: %w", discoveryURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("metadata endpoint returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read metadata response: %w", err)
	}

	var metadata AuthServerMetadata
	if err := json.Unmarshal(body, &metadata); err != nil {
		return nil, fmt.Errorf("failed to parse metadata JSON: %w", err)
	}

	// Validate required fields
	if metadata.AuthorizationEndpoint == "" {
		return nil, fmt.Errorf("missing required field: authorization_endpoint")
	}
	if metadata.TokenEndpoint == "" {
		return nil, fmt.Errorf("missing required field: token_endpoint")
	}

	return &metadata, nil
}

// NormalizeURL converts a URL to its canonical form for OAuth resource parameter
// (lowercase scheme and host, no fragments)
func NormalizeURL(rawURL string) (string, error) {
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}

	// Lowercase scheme and host
	parsedURL.Scheme = strings.ToLower(parsedURL.Scheme)
	parsedURL.Host = strings.ToLower(parsedURL.Host)

	// Remove fragment
	parsedURL.Fragment = ""

	return parsedURL.String(), nil
}
