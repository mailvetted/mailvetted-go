package mailvetted

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func server(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	c := New("ev_test_x")
	c.BaseURL = ts.URL
	return c
}

func TestVerifyHeaders(t *testing.T) {
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ev_test_x" || r.Header.Get("X-Client") != "mailvetted-go/"+Version {
			t.Errorf("bad headers: %v", r.Header)
		}
		if r.URL.Query().Get("email") != "jane@example.com" {
			t.Errorf("bad query %s", r.URL.RawQuery)
		}
		w.Header().Set("X-RateLimit-Limit", "60")
		w.Header().Set("X-RateLimit-Remaining", "59")
		fmt.Fprint(w, `{"email":"jane@example.com","state":"deliverable","score":96}`)
	})
	r, err := c.Verify(context.Background(), "jane@example.com")
	if err != nil || r.State != "deliverable" || r.Score != 96 {
		t.Fatalf("got %+v %v", r, err)
	}
	if c.LastRateLimit.Remaining != 59 {
		t.Fatalf("rate limit not recorded: %+v", c.LastRateLimit)
	}
}

func TestErrors(t *testing.T) {
	for _, st := range []int{401, 402, 422} {
		c := server(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(st)
			fmt.Fprint(w, `{"error":{"code":"c","message":"m"}}`)
		})
		_, err := c.Verify(context.Background(), "x")
		var e *Error
		if !errors.As(err, &e) || e.Status != st || e.Code != "c" || e.Message != "m" {
			t.Fatalf("status %d: %v", st, err)
		}
	}
	c := server(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(402); fmt.Fprint(w, `{}`) })
	if _, err := c.Account(context.Background()); !IsInsufficientCredits(err) {
		t.Fatal(err)
	}
}

func TestRateLimitRetry(t *testing.T) {
	var n int32
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(429)
			fmt.Fprint(w, `{"error":{"code":"rate_limited","message":"slow"}}`)
			return
		}
		fmt.Fprint(w, `{"state":"deliverable"}`)
	})
	r, err := c.Verify(context.Background(), "a@b.co")
	if err != nil || r.State != "deliverable" || n != 2 {
		t.Fatalf("%v %v %d", r, err, n)
	}
}

func TestBatchLimitAndVerifyMany(t *testing.T) {
	c := New("k")
	if _, err := c.CreateBatch(context.Background(), make([]string, 501), nil); err == nil {
		t.Fatal("expected limit error")
	}
	batches := map[int64][]string{}
	var next int64
	c = server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var body struct{ Emails []string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			next++
			batches[next] = body.Emails
			fmt.Fprintf(w, `{"id":%d,"status":"queued"}`, next)
			return
		}
		var id int64
		fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/api/v1/batch/"), "%d", &id)
		res := []Result{}
		for _, e := range batches[id] {
			res = append(res, Result{Email: e, State: "deliverable"})
		}
		json.NewEncoder(w).Encode(map[string]any{"id": id, "status": "completed", "catch_all_final": true, "emails": res})
	})
	in := []string{}
	for i := 0; i < 600; i++ {
		in = append(in, fmt.Sprintf("u%d@x.co", i))
	}
	in = append(in, "U0@x.co")
	out, err := c.VerifyMany(context.Background(), in)
	if err != nil || len(out) != 601 || out[599].Email != "u599@x.co" || out[600].Email != "u0@x.co" || len(batches) != 2 {
		t.Fatalf("%v len=%d batches=%d", err, len(out), len(batches))
	}
}

func TestWebhook(t *testing.T) {
	body := []byte(`{"id": 1}`)
	ts := int64(1_800_000_000)
	mac := hmac.New(sha256.New, []byte("secret"))
	mac.Write([]byte(fmt.Sprintf("%d.", ts)))
	mac.Write(body)
	h := fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))
	now := time.Unix(ts+10, 0)
	if !verifyWebhookAt("secret", body, h, 0, now) {
		t.Fatal("valid signature rejected")
	}
	if verifyWebhookAt("secret", append(body, ' '), h, 0, now) || verifyWebhookAt("other", body, h, 0, now) ||
		verifyWebhookAt("secret", body, h, 0, time.Unix(ts+1000, 0)) || verifyWebhookAt("secret", body, "garbage", 0, now) {
		t.Fatal("invalid signature accepted")
	}
}

func TestLive(t *testing.T) {
	key := os.Getenv("MAILVETTED_TEST_KEY")
	if key == "" {
		t.Skip("set MAILVETTED_TEST_KEY to run against the API")
	}
	c := New(key)
	ctx := context.Background()
	r, err := c.Verify(ctx, "undeliverable@example.com")
	if err != nil || r.State != "undeliverable" {
		t.Fatal(r, err)
	}
	if _, err := c.Verify(ctx, "not-an-email"); !IsInvalidRequest(err) {
		t.Fatal(err)
	}
	a, err := c.Account(ctx)
	if err != nil || !a.TestKey {
		t.Fatal(a, err)
	}
	b, err := c.CreateBatch(ctx, []string{"deliverable@example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	done, err := c.WaitForBatch(ctx, b.ID, time.Second)
	if err != nil || done.Status != "completed" {
		t.Fatal(done, err)
	}
	f, err := c.Find(ctx, FindRequest{FullName: "Jane Doe", Domain: "example.com"})
	if err != nil || f.Email == nil || *f.Email != "jane.doe@example.com" {
		t.Fatal(f, err)
	}
}
