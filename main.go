package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os/exec"
	"runtime"
	"time"

	"mcp-registry-client/oauth"
	"mcp-registry-client/registry"
)

const (
	registryURL  = "http://localhost:8080"
	callbackPort = 3000
	callbackPath = "/callback"
	scope        = "mcp-registry:read"
)

func main() {
	if err := run(); err != nil {
		log.Fatalf("Error: %v\n", err)
	}
}

func run() error {
	fmt.Println("MCP Registry OAuth Client PoC")
	fmt.Println("==============================")
	fmt.Printf("Registry URL: %s\n", registryURL)
	fmt.Printf("Scope: %s\n\n", scope)

	// Step 1: Discover OAuth authorization server metadata
	fmt.Println("Step 1: Discovering OAuth authorization server...")
	metadata, err := oauth.DiscoverAuthServer(registryURL)
	if err != nil {
		return fmt.Errorf("failed to discover auth server: %w", err)
	}
	fmt.Printf("✓ Found authorization server: %s\n", metadata.Issuer)
	fmt.Printf("  - Authorization endpoint: %s\n", metadata.AuthorizationEndpoint)
	fmt.Printf("  - Token endpoint: %s\n", metadata.TokenEndpoint)
	if metadata.RegistrationEndpoint != "" {
		fmt.Printf("  - Registration endpoint: %s\n", metadata.RegistrationEndpoint)
	}
	fmt.Println()

	// Step 2: Generate PKCE challenge
	fmt.Println("Step 2: Generating PKCE challenge...")
	pkce, err := oauth.GeneratePKCEChallenge()
	if err != nil {
		return fmt.Errorf("failed to generate PKCE: %w", err)
	}
	fmt.Printf("✓ Generated PKCE challenge (method: %s)\n", pkce.Method)
	fmt.Println()

	// Step 3: Register OAuth client dynamically
	redirectURI := fmt.Sprintf("http://localhost:%d%s", callbackPort, callbackPath)
	client := oauth.NewClient(metadata, registryURL, redirectURI, scope)

	fmt.Println("Step 3: Registering OAuth client...")
	if err := client.Register(); err != nil {
		return fmt.Errorf("failed to register client: %w", err)
	}
	fmt.Printf("✓ Client registered with ID: %s\n", client.ClientID)
	fmt.Println()

	// Step 4: Generate state parameter for CSRF protection
	fmt.Println("Step 4: Generating state parameter...")
	state, err := oauth.GenerateState()
	if err != nil {
		return fmt.Errorf("failed to generate state: %w", err)
	}
	fmt.Printf("✓ Generated state parameter\n")
	fmt.Println()

	// Step 5: Start OAuth callback server
	fmt.Println("Step 5: Starting OAuth callback server...")
	callbackServer := oauth.NewCallbackServer(callbackPort, state)
	if err := callbackServer.Start(); err != nil {
		return fmt.Errorf("failed to start callback server: %w", err)
	}
	fmt.Printf("✓ Callback server listening on http://localhost:%d%s\n", callbackPort, callbackPath)
	fmt.Println()

	// Ensure callback server shuts down on exit
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		callbackServer.Shutdown(ctx)
	}()

	// Step 6: Build authorization URL and open browser
	fmt.Println("Step 6: Building authorization URL...")
	authURL, err := client.BuildAuthorizationURL(pkce, state)
	if err != nil {
		return fmt.Errorf("failed to build authorization URL: %w", err)
	}
	fmt.Printf("✓ Authorization URL built\n")
	fmt.Println()

	fmt.Println("Step 7: Opening browser for authorization...")
	fmt.Printf("Please authorize the application in your browser.\n")
	fmt.Printf("If the browser doesn't open automatically, visit:\n%s\n\n", authURL)

	if err := openBrowser(authURL); err != nil {
		fmt.Printf("Warning: Could not open browser automatically: %v\n", err)
		fmt.Printf("Please open the URL manually.\n\n")
	}

	// Step 8: Wait for OAuth callback
	fmt.Println("Step 8: Waiting for OAuth callback...")
	result, err := callbackServer.WaitForCallback(5 * time.Minute)
	if err != nil {
		return fmt.Errorf("failed to receive callback: %w", err)
	}

	if result.Error != "" {
		return fmt.Errorf("OAuth callback error: %s", result.Error)
	}

	fmt.Printf("✓ Received authorization code\n")
	fmt.Println()

	// Step 9: Exchange authorization code for access token
	fmt.Println("Step 9: Exchanging authorization code for access token...")
	tokenResp, err := client.ExchangeCodeForToken(result.Code, pkce)
	if err != nil {
		return fmt.Errorf("failed to exchange code for token: %w", err)
	}
	fmt.Printf("✓ Received access token (type: %s, expires in: %d seconds)\n", tokenResp.TokenType, tokenResp.ExpiresIn)
	fmt.Println()

	// Step 10: Call registry API to list servers
	fmt.Println("Step 10: Calling registry API (/v0/servers)...")
	registryClient := registry.NewClient(registryURL, tokenResp.AccessToken)
	serverList, err := registryClient.ListServers()
	if err != nil {
		return fmt.Errorf("failed to list servers: %w", err)
	}
	fmt.Printf("✓ Successfully retrieved server list\n")
	fmt.Println()

	// Step 11: Print results to stdout
	fmt.Println("Results:")
	fmt.Println("========")
	output, err := json.MarshalIndent(serverList, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal output: %w", err)
	}
	fmt.Println(string(output))

	return nil
}

// openBrowser attempts to open the default browser with the given URL
func openBrowser(url string) error {
	var cmd *exec.Cmd

	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "linux":
		cmd = exec.Command("xdg-open", url)
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", url)
	default:
		return fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}

	return cmd.Start()
}
