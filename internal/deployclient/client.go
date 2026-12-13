// Package deployclient calls a caddygee server's /deploy endpoint.
package deployclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// ServiceNameRE is the rule /deploy applies to X-Service-Name.
var ServiceNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// Fragment is a stored fragment as listed by GET /deploy.
type Fragment struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// ListResponse is the body of GET /deploy.
type ListResponse struct {
	Fragments []Fragment `json:"fragments"`
}

// Hash is the digest GET /deploy reports for a fragment's content.
func Hash(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// StatusError is a non-200 response from /deploy.
type StatusError struct {
	Code int
	Body string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.Code, e.Body)
}

// ErrListUnsupported means the server predates GET /deploy.
var ErrListUnsupported = errors.New("server does not support listing fragments (GET /deploy); upgrade caddygee")

type Client struct {
	url    string
	tokens oauth2.TokenSource
	http   *http.Client
}

// New returns a client for deployURL, the full URL of the /deploy endpoint.
// Plain HTTP is refused unless insecure is set, because every request carries
// a bearer token.
func New(deployURL string, tokens oauth2.TokenSource, insecure bool) (*Client, error) {
	u, err := url.Parse(deployURL)
	if err != nil {
		return nil, fmt.Errorf("parsing URL: %w", err)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && insecure:
	default:
		return nil, fmt.Errorf("URL %q must use https (--insecure allows http for local testing)", deployURL)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("URL %q has no host", deployURL)
	}
	return &Client{
		url:    deployURL,
		tokens: tokens,
		http: &http.Client{
			// A deploy validates the merged config and reloads Caddy.
			Timeout: 2 * time.Minute,
			// A redirect could take the token somewhere else, or drop to http.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// List returns the fragments stored for the caller's project.
func (c *Client) List(ctx context.Context) ([]Fragment, error) {
	code, body, err := c.do(ctx, http.MethodGet, "", nil)
	if err != nil {
		return nil, err
	}
	if code == http.StatusMethodNotAllowed {
		return nil, ErrListUnsupported
	}
	if code != http.StatusOK {
		return nil, &StatusError{Code: code, Body: body}
	}
	var resp ListResponse
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		return nil, fmt.Errorf("decoding GET /deploy response: %w", err)
	}
	return resp.Fragments, nil
}

// Deploy creates or replaces the fragment stored as name.
func (c *Client) Deploy(ctx context.Context, name string, fragment []byte) error {
	return c.send(ctx, http.MethodPost, name, fragment)
}

// Remove deletes the fragment stored as name. A *StatusError with Code 404
// means it was already gone.
func (c *Client) Remove(ctx context.Context, name string) error {
	return c.send(ctx, http.MethodDelete, name, nil)
}

func (c *Client) send(ctx context.Context, method, name string, body []byte) error {
	code, respBody, err := c.do(ctx, method, name, body)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return &StatusError{Code: code, Body: respBody}
	}
	return nil
}

func (c *Client) do(ctx context.Context, method, name string, body []byte) (int, string, error) {
	tok, err := c.tokens.Token()
	if err != nil {
		return 0, "", fmt.Errorf("getting ID token: %w", err)
	}
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url, r)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	if name != "" {
		req.Header.Set("X-Service-Name", name)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, "", fmt.Errorf("reading response: %w", err)
	}
	return resp.StatusCode, strings.TrimSpace(string(b)), nil
}
