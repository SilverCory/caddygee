package deployclient

import "net/http"

// SetHTTPClient swaps in a client that trusts the test server, keeping the
// redirect and timeout policy.
func SetHTTPClient(c *Client, hc *http.Client) {
	hc.CheckRedirect = c.http.CheckRedirect
	hc.Timeout = c.http.Timeout
	c.http = hc
}
