# MCP Registry OAuth Client - Proof of Concept

A Go-based proof-of-concept client that demonstrates the complete OAuth 2.1 authorization flow with Dynamic Client Registration (DCR) for accessing an MCP registry API.

> Note: This entire repo was generated with Claude Code. The code has not been thoroughly reviewed for security. Do not use in production environments. Use with a locally running server only.

## Features

- **Full OAuth 2.1 Support**: Implements the complete authorization code flow with PKCE (S256)
- **Dynamic Client Registration**: Automatically registers with the OAuth server using RFC 7591
- **OAuth Discovery**: Discovers authorization server metadata via RFC 8414
- **Local Callback Server**: Handles OAuth callbacks on `localhost:3000`
- **MCP Registry API**: Calls `/v0/servers` endpoint with bearer token authentication
- **Security**: Implements PKCE, state parameter for CSRF protection, and follows MCP Authorization Specification

## Architecture

```
.
├── main.go              # CLI orchestration and main flow
├── oauth/
│   ├── pkce.go         # PKCE code verifier/challenge generation
│   ├── discovery.go    # OAuth server discovery (RFC 8414)
│   ├── client.go       # OAuth client with DCR and token exchange
│   └── callback.go     # Local HTTP server for OAuth callbacks
└── registry/
    └── client.go       # MCP Registry API client
```

## Requirements

- Go 1.21 or later
- OAuth server running at `http://localhost:8080` with:
  - `/.well-known/oauth-authorization-server` or `/.well-known/openid-configuration`
  - Dynamic Client Registration endpoint
  - Support for PKCE with S256 method
  - `mcp-registry:read` scope

## Build

```bash
go build -o mcp-registry-client
```

## Run

```bash
./mcp-registry-client
```

## OAuth Flow

The application performs the following steps:

1. **Discovery**: Fetches OAuth server metadata from well-known endpoints
2. **PKCE Generation**: Creates cryptographically random code verifier (128 chars) and S256 challenge
3. **Client Registration**: Dynamically registers as an OAuth client using RFC 7591
4. **Callback Server**: Starts local HTTP server on port 3000
5. **Authorization**: Opens browser to authorization URL with PKCE and state parameters
6. **User Authorization**: User authenticates and grants consent
7. **Callback**: Receives authorization code via callback, validates state parameter
8. **Token Exchange**: Exchanges authorization code for access token using PKCE verifier
9. **API Call**: Calls `/v0/servers` with bearer token
10. **Output**: Prints JSON response to stdout and exits

## Configuration

All configuration is hardcoded for this PoC:

- **Registry URL**: `http://localhost:8080`
- **Callback Port**: `3000`
- **Callback Path**: `/callback`
- **Scope**: `mcp-registry:read`

To modify these values, edit the constants in `main.go`:

```go
const (
    registryURL  = "http://localhost:8080"
    callbackPort = 3000
    callbackPath = "/callback"
    scope        = "mcp-registry:read"
)
```

## Security Features

- **PKCE (S256)**: Mandatory proof key for code exchange using SHA-256
- **State Parameter**: Random CSRF token validated on callback
- **Bearer Token**: Access token sent only in Authorization header (never in URLs)
- **Resource Parameter**: Includes canonical registry URI in authorization and token requests
- **Exact Redirect URI Matching**: Validates callback URL matches registration

## MCP Authorization Specification Compliance

This implementation follows the [MCP Authorization Specification](https://modelcontextprotocol.io/specification/draft/basic/authorization):

- ✓ OAuth 2.1 with mandatory PKCE (S256 method)
- ✓ RFC 8414 OAuth Authorization Server Metadata discovery
- ✓ RFC 7591 Dynamic Client Registration
- ✓ RFC 8707 Resource Indicators (`resource` parameter)
- ✓ State parameter for CSRF protection
- ✓ Public client (no client secret)
- ✓ Bearer token authentication

## Example Output

```
MCP Registry OAuth Client PoC
==============================
Registry URL: http://localhost:8080
Scope: mcp-registry:read

Step 1: Discovering OAuth authorization server...
✓ Found authorization server: http://localhost:8080
  - Authorization endpoint: http://localhost:8080/oauth/authorize
  - Token endpoint: http://localhost:8080/oauth/token
  - Registration endpoint: http://localhost:8080/oauth/register

Step 2: Generating PKCE challenge...
✓ Generated PKCE challenge (method: S256)

Step 3: Registering OAuth client...
✓ Client registered with ID: abc123def456

...

Results:
========
{
  "servers": [
    {
      "server": { ... },
      "_meta": { ... }
    }
  ],
  "metadata": {
    "count": 10
  }
}
```

## Troubleshooting

### Browser doesn't open automatically

If the browser fails to open, the application will print the authorization URL. Copy and paste it into your browser manually.

### Port 3000 already in use

Change the `callbackPort` constant in `main.go` and rebuild.

### OAuth server not found

Ensure the registry is running at `http://localhost:8080` and exposes OAuth discovery endpoints.

## License

This is a proof-of-concept demonstration. Use at your own discretion.
