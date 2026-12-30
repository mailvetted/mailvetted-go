// Package mailvetted is the official Go client for the Mailvetted email verification API.
//
//	client := mailvetted.New("ev_live_...") // or "" to read MAILVETTED_API_KEY
//	r, err := client.Verify(ctx, "jane@example.com")
//	fmt.Println(r.State) // deliverable / undeliverable / risky / unknown
//
// Test keys (ev_test_...) never use credits: the part before @ picks the sample result
// (deliverable@, undeliverable@, risky@, catchall@, disposable@, role@, unknown@).
package mailvetted

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Version of this client.
const Version = "0.1.0"

// BatchMax is the largest number of addresses one batch accepts.
const BatchMax = 500

// Result is the verification result of one address.
type Result struct {
	Email         string  `json:"email"`
	User          *string `json:"user"`
	Domain        *string `json:"domain"`
	State         string  `json:"state"`    // deliverable, undeliverable, risky, unknown
	Category      string  `json:"category"` // valid, invalid, catch_all, risky, do_not_mail, unknown ...
	Reason        string  `json:"reason"`
	Score         int     `json:"score"`
	AcceptAll     bool    `json:"accept_all"`
	CatchAllFinal bool    `json:"catch_all_final"`
	Disposable    bool    `json:"disposable"`
	Role          bool    `json:"role"`
	Free          bool    `json:"free"`
	MXRecord      *string `json:"mx_record"`
	SMTPProvider  *string `json:"smtp_provider"`
	DidYouMean    *string `json:"did_you_mean"`
	Activity      string  `json:"activity,omitempty"`
	Risk          *Risk   `json:"risk,omitempty"`
	Duration      float64 `json:"duration,omitempty"`
	Test          bool    `json:"test,omitempty"`
}

// Risk is the risky-address score, when enabled for the account.
type Risk struct {
	Level   string   `json:"level"`
	Reasons []string `json:"reasons"`
}

// Batch is a bulk verification.
type Batch struct {
	ID            int64    `json:"id"`
	Status        string   `json:"status"` // queued, processing, paused, completed, cancelled, failed
	Total         int      `json:"total"`
	Processed     int      `json:"processed"`
	Progress      float64  `json:"progress"`
	CreatedAt     *string  `json:"created_at"`
	FinishedAt    *string  `json:"finished_at"`
	CatchAllFinal *bool    `json:"catch_all_final"`
	Counts        *Counts  `json:"counts,omitempty"`
	Emails        []Result `json:"emails,omitempty"`
	Test          bool     `json:"test,omitempty"`
}

// Counts per state in a batch.
type Counts struct {
	Deliverable   int `json:"deliverable"`
	Undeliverable int `json:"undeliverable"`
	Risky         int `json:"risky"`
	Unknown       int `json:"unknown"`
}

// Account is the credit balance of the key's account.
type Account struct {
	Email            string `json:"email"`
	Credits          *int64 `json:"credits"`
	AvailableCredits *int64 `json:"available_credits"`
	Unlimited        bool   `json:"unlimited,omitempty"`
	TestKey          bool   `json:"test_key,omitempty"`
}

// FindRequest identifies a person: FullName or FirstName+LastName, and Domain or Company.
type FindRequest struct {
	FullName  string `json:"full_name,omitempty"`
	FirstName string `json:"first_name,omitempty"`
	LastName  string `json:"last_name,omitempty"`
	Domain    string `json:"domain,omitempty"`
	Company   string `json:"company,omitempty"`
}

// FindResult is the outcome of an email search.
type FindResult struct {
	Status     string  `json:"status"`
	Email      *string `json:"email"`
	Domain     *string `json:"domain"`
	Confidence int     `json:"confidence"`
	Pattern    *string `json:"pattern"`
	Test       bool    `json:"test,omitempty"`
}

// Error is returned for API errors. Use errors.As to inspect it.
type Error struct {
	Status     int    // HTTP status; 0 when the request never got a response
	Code       string // API error code, e.g. "invalid_email_format", "insufficient_credits"
	Message    string
	RetryAfter time.Duration // set on 429
}

func (e *Error) Error() string {
	if e.Status == 0 {
		return "mailvetted: " + e.Message
	}
	return fmt.Sprintf("mailvetted: %d %s: %s", e.Status, e.Code, e.Message)
}

// IsRateLimited, IsInsufficientCredits, IsInvalidRequest and IsAuthentication check an error's status.
func IsRateLimited(err error) bool         { return statusOf(err) == 429 }
func IsInsufficientCredits(err error) bool { return statusOf(err) == 402 }
func IsInvalidRequest(err error) bool      { return statusOf(err) == 422 }
func IsAuthentication(err error) bool      { return statusOf(err) == 401 }

func statusOf(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return -1
}

// RateLimit holds the rate-limit headers of the last response.
type RateLimit struct{ Limit, Remaining, Reset int }

// Client talks to the API. It is safe for concurrent use.
type Client struct {
	APIKey     string
	BaseURL    string
	HTTPClient *http.Client
	MaxRetries int
	// LastRateLimit is updated after every response (not synchronised; read it from one goroutine).
	LastRateLimit RateLimit
}

// New returns a client. An empty key falls back to MAILVETTED_API_KEY.
func New(apiKey string) *Client {
	if apiKey == "" {
		apiKey = os.Getenv("MAILVETTED_API_KEY")
	}
	base := os.Getenv("MAILVETTED_BASE_URL")
	if base == "" {
		base = "https://mailvetted.com"
	}
	return &Client{APIKey: apiKey, BaseURL: strings.TrimRight(base, "/"),
		HTTPClient: &http.Client{Timeout: 40 * time.Second}, MaxRetries: 2}
}

// Verify checks one address.
func (c *Client) Verify(ctx context.Context, email string) (*Result, error) {
	var r Result
	return &r, c.do(ctx, http.MethodGet, "/api/v1/verify", url.Values{"email": {email}}, nil, &r)
}

// VerifyWithActivity also returns whether the address received mail recently (when available).
func (c *Client) VerifyWithActivity(ctx context.Context, email string) (*Result, error) {
	var r Result
	return &r, c.do(ctx, http.MethodGet, "/api/v1/verify", url.Values{"email": {email}, "activity": {"true"}}, nil, &r)
}

// BatchOptions are optional settings for CreateBatch.
type BatchOptions struct {
	CallbackURL string // https URL that receives the finished batch (check it with VerifyWebhook)
	Activity    bool
}

// CreateBatch starts a bulk verification of up to 500 addresses.
func (c *Client) CreateBatch(ctx context.Context, emails []string, opts *BatchOptions) (*Batch, error) {
	if len(emails) > BatchMax {
		return nil, &Error{Message: fmt.Sprintf("a batch takes at most %d addresses; use VerifyMany", BatchMax)}
	}
	body := map[string]any{"emails": emails}
	if opts != nil {
		if opts.CallbackURL != "" {
			body["callback_url"] = opts.CallbackURL
		}
		if opts.Activity {
			body["activity"] = true
		}
	}
	var b Batch
	return &b, c.do(ctx, http.MethodPost, "/api/v1/batch", nil, body, &b)
}

// GetBatch returns a batch; once completed, Emails holds every result.
func (c *Client) GetBatch(ctx context.Context, id int64) (*Batch, error) {
	var b Batch
	return &b, c.do(ctx, http.MethodGet, "/api/v1/batch/"+strconv.FormatInt(id, 10), nil, nil, &b)
}

// ListBatches lists recent batches, newest first (without results). status and limit are optional.
func (c *Client) ListBatches(ctx context.Context, status string, limit int) ([]Batch, error) {
	q := url.Values{}
	if status != "" {
		q.Set("status", status)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var out struct {
		Batches []Batch `json:"batches"`
	}
	return out.Batches, c.do(ctx, http.MethodGet, "/api/v1/batches", q, nil, &out)
}

// WaitForBatch polls until the batch is finished, including the second check of catch-all addresses.
// Cancel ctx (or give it a deadline) to stop waiting.
func (c *Client) WaitForBatch(ctx context.Context, id int64, interval time.Duration) (*Batch, error) {
	if interval < time.Second {
		interval = 5 * time.Second
	}
	for {
		b, err := c.GetBatch(ctx, id)
		if err != nil {
			return nil, err
		}
		final := b.Status == "completed" || b.Status == "cancelled" || b.Status == "failed"
		if final && (b.Status != "completed" || b.CatchAllFinal == nil || *b.CatchAllFinal) {
			return b, nil
		}
		select {
		case <-ctx.Done():
			return b, ctx.Err()
		case <-time.After(interval):
		}
		if interval < 30*time.Second {
			interval = time.Duration(float64(interval) * 1.5)
		}
	}
}

// VerifyMany verifies any number of addresses in batches of 500 and returns one result per input, in order.
func (c *Client) VerifyMany(ctx context.Context, emails []string) ([]Result, error) {
	var given, unique []string
	seen := map[string]bool{}
	for _, e := range emails {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		given = append(given, e)
		if k := strings.ToLower(e); !seen[k] {
			seen[k] = true
			unique = append(unique, e)
		}
	}
	byEmail := map[string]Result{}
	for i := 0; i < len(unique); i += BatchMax {
		end := i + BatchMax
		if end > len(unique) {
			end = len(unique)
		}
		b, err := c.CreateBatch(ctx, unique[i:end], nil)
		if err != nil {
			return nil, err
		}
		done, err := c.WaitForBatch(ctx, b.ID, 5*time.Second)
		if err != nil {
			return nil, err
		}
		for _, r := range done.Emails {
			byEmail[strings.ToLower(r.Email)] = r
		}
	}
	out := make([]Result, 0, len(given))
	for _, e := range given {
		r, ok := byEmail[strings.ToLower(e)]
		if !ok {
			r = Result{Email: e, State: "unknown", Reason: "not_returned"}
		}
		out = append(out, r)
	}
	return out, nil
}

// Account returns the credit balance.
func (c *Client) Account(ctx context.Context) (*Account, error) {
	var a Account
	return &a, c.do(ctx, http.MethodGet, "/api/v1/account", nil, nil, &a)
}

// Find looks up a person's work email. Credits are only used when an address is found.
func (c *Client) Find(ctx context.Context, p FindRequest) (*FindResult, error) {
	q := url.Values{}
	for k, v := range map[string]string{"full_name": p.FullName, "first_name": p.FirstName, "last_name": p.LastName,
		"domain": p.Domain, "company": p.Company} {
		if v != "" {
			q.Set(k, v)
		}
	}
	var r FindResult
	return &r, c.do(ctx, http.MethodGet, "/api/v1/find", q, nil, &r)
}

func (c *Client) do(ctx context.Context, method, path string, q url.Values, body any, out any) error {
	if c.APIKey == "" {
		return &Error{Message: "no API key: pass one to New or set MAILVETTED_API_KEY"}
	}
	u := strings.TrimRight(c.BaseURL, "/") + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}
	hc := c.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	for attempt := 0; ; attempt++ {
		var rd io.Reader
		if payload != nil {
			rd = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, u, rd)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "mailvetted-go/"+Version)
		req.Header.Set("X-Client", "mailvetted-go/"+Version)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := hc.Do(req)
		if err != nil {
			// A POST may have reached the server; repeating it would start a second batch.
			if method == http.MethodGet && attempt < c.MaxRetries && ctx.Err() == nil {
				if werr := wait(ctx, backoff(attempt+1, 0)); werr != nil {
					return werr
				}
				continue
			}
			return &Error{Message: "could not reach " + c.BaseURL + ": " + err.Error()}
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		c.rememberLimits(resp.Header)
		if resp.StatusCode < 300 {
			if out == nil || len(raw) == 0 {
				return nil
			}
			if err := json.Unmarshal(raw, out); err != nil {
				return &Error{Status: resp.StatusCode, Code: "bad_response", Message: "the API returned something that isn't valid JSON"}
			}
			return nil
		}
		apiErr := toError(resp, raw)
		retry := resp.StatusCode == 429 || (resp.StatusCode >= 500 && method == http.MethodGet)
		if retry && attempt < c.MaxRetries {
			if werr := wait(ctx, backoff(attempt+1, apiErr.RetryAfter)); werr != nil {
				return werr
			}
			continue
		}
		return apiErr
	}
}

func (c *Client) rememberLimits(h http.Header) {
	get := func(k string) int { v, _ := strconv.Atoi(h.Get(k)); return v }
	if h.Get("X-RateLimit-Limit") != "" {
		c.LastRateLimit = RateLimit{get("X-RateLimit-Limit"), get("X-RateLimit-Remaining"), get("X-RateLimit-Reset")}
	}
}

func toError(resp *http.Response, raw []byte) *Error {
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &body)
	e := &Error{Status: resp.StatusCode, Code: body.Error.Code, Message: body.Error.Message}
	if e.Message == "" {
		e.Message = http.StatusText(resp.StatusCode)
	}
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil {
		e.RetryAfter = time.Duration(s) * time.Second
	}
	return e
}

func backoff(attempt int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		if retryAfter > time.Minute {
			return time.Minute
		}
		return retryAfter
	}
	d := time.Duration(math.Min(500*math.Pow(2, float64(attempt)), 8000)) * time.Millisecond
	return d + time.Duration(rand.Intn(250))*time.Millisecond
}

func wait(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// VerifyWebhook reports whether signatureHeader (the X-Signature header) was made with secret for this raw body.
// Signatures older than tolerance (default 5 minutes when zero) are rejected.
func VerifyWebhook(secret string, body []byte, signatureHeader string, tolerance time.Duration) bool {
	return verifyWebhookAt(secret, body, signatureHeader, tolerance, time.Now())
}

func verifyWebhookAt(secret string, body []byte, header string, tolerance time.Duration, now time.Time) bool {
	if secret == "" || header == "" {
		return false
	}
	if tolerance <= 0 {
		tolerance = 5 * time.Minute
	}
	parts := map[string]string{}
	for _, p := range strings.Split(header, ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(p), "="); ok {
			parts[k] = v
		}
	}
	ts, err := strconv.ParseInt(parts["t"], 10, 64)
	if err != nil || parts["v1"] == "" {
		return false
	}
	if d := now.Sub(time.Unix(ts, 0)); d > tolerance || d < -tolerance {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(ts, 10) + "."))
	mac.Write(body)
	return hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil))), []byte(parts["v1"]))
}
