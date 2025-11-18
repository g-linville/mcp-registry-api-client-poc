package oauth

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// CallbackResult represents the result of an OAuth callback
type CallbackResult struct {
	Code  string
	State string
	Error string
}

// CallbackServer manages a temporary HTTP server for OAuth callbacks
type CallbackServer struct {
	server       *http.Server
	resultChan   chan CallbackResult
	expectedState string
}

// NewCallbackServer creates a new callback server listening on the specified port
func NewCallbackServer(port int, expectedState string) *CallbackServer {
	cs := &CallbackServer{
		resultChan:   make(chan CallbackResult, 1),
		expectedState: expectedState,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", cs.handleCallback)

	cs.server = &http.Server{
		Addr:    fmt.Sprintf(":%d", port),
		Handler: mux,
	}

	return cs
}

// Start begins listening for OAuth callbacks
func (cs *CallbackServer) Start() error {
	go func() {
		if err := cs.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			cs.resultChan <- CallbackResult{
				Error: fmt.Sprintf("callback server error: %v", err),
			}
		}
	}()

	// Give the server a moment to start
	time.Sleep(100 * time.Millisecond)
	return nil
}

// WaitForCallback waits for an OAuth callback and returns the result
func (cs *CallbackServer) WaitForCallback(timeout time.Duration) (*CallbackResult, error) {
	select {
	case result := <-cs.resultChan:
		return &result, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("timeout waiting for OAuth callback")
	}
}

// Shutdown gracefully stops the callback server
func (cs *CallbackServer) Shutdown(ctx context.Context) error {
	return cs.server.Shutdown(ctx)
}

// handleCallback processes the OAuth callback request
func (cs *CallbackServer) handleCallback(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()

	// Check for OAuth error response
	if errCode := query.Get("error"); errCode != "" {
		errDesc := query.Get("error_description")
		cs.resultChan <- CallbackResult{
			Error: fmt.Sprintf("OAuth error: %s - %s", errCode, errDesc),
		}
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, "<html><body><h1>Authorization Failed</h1><p>Error: %s</p><p>%s</p></body></html>",
			errCode, errDesc)
		return
	}

	// Extract code and state
	code := query.Get("code")
	state := query.Get("state")

	// Validate state parameter (CSRF protection)
	if state != cs.expectedState {
		cs.resultChan <- CallbackResult{
			Error: "state parameter mismatch (possible CSRF attack)",
		}
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, "<html><body><h1>Authorization Failed</h1><p>State validation failed</p></body></html>")
		return
	}

	// Validate code parameter
	if code == "" {
		cs.resultChan <- CallbackResult{
			Error: "missing authorization code in callback",
		}
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, "<html><body><h1>Authorization Failed</h1><p>Missing authorization code</p></body></html>")
		return
	}

	// Send successful result
	cs.resultChan <- CallbackResult{
		Code:  code,
		State: state,
	}

	// Display success page
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `<html>
<body>
<h1>Authorization Successful</h1>
<p>You can close this window and return to the terminal.</p>
</body>
</html>`)
}
