package registry

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// Client represents an MCP registry API client
type Client struct {
	BaseURL     string
	AccessToken string
}

// ServerList represents the response from /v0/servers endpoint
type ServerList struct {
	Servers  []ServerResponse `json:"servers"`
	Metadata *Metadata        `json:"metadata,omitempty"`
}

// ServerResponse represents a single server in the registry
type ServerResponse struct {
	Server json.RawMessage `json:"server"`
	Meta   json.RawMessage `json:"_meta"`
}

// Metadata represents pagination metadata
type Metadata struct {
	NextCursor string `json:"nextCursor,omitempty"`
	Count      int    `json:"count,omitempty"`
}

// NewClient creates a new registry API client
func NewClient(baseURL, accessToken string) *Client {
	return &Client{
		BaseURL:     baseURL,
		AccessToken: accessToken,
	}
}

// ListServers retrieves the list of servers from the registry
func (c *Client) ListServers() (*ServerList, error) {
	// Build request URL
	url := fmt.Sprintf("%s/v0/servers", c.BaseURL)

	// Create HTTP request
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Add authorization header with bearer token
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", c.AccessToken))
	req.Header.Set("Accept", "application/json")

	// Send request
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	// Read response body
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	// Check for non-200 status codes
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("API returned status %d: %s", resp.StatusCode, string(body))
	}

	// Parse response
	var serverList ServerList
	if err := json.Unmarshal(body, &serverList); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}

	return &serverList, nil
}
