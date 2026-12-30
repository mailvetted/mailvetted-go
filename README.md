# Mailvetted for Go

[![Go Reference](https://pkg.go.dev/badge/github.com/mailvetted/mailvetted-go.svg)](https://pkg.go.dev/github.com/mailvetted/mailvetted-go)
[![Tests](https://github.com/mailvetted/mailvetted-go/actions/workflows/test.yml/badge.svg)](https://github.com/mailvetted/mailvetted-go/actions/workflows/test.yml)

Official Go client for the [Mailvetted](https://mailvetted.com) email verification API: SMTP mailbox check,
catch-all, disposable and role detection, typo suggestions, bulk lists and an email finder.
Standard library only, Go 1.21+.

```bash
go get github.com/mailvetted/mailvetted-go
```

## Quick start

Create an API key in your [account](https://mailvetted.com/account#api). A test key (`ev_test_...`) is free and
returns sample results.

```go
package main

import (
	"context"
	"fmt"

	"github.com/mailvetted/mailvetted-go"
)

func main() {
	client := mailvetted.New("ev_live_...") // or "" to read MAILVETTED_API_KEY
	r, err := client.Verify(context.Background(), "jane@example.com")
	if err != nil {
		panic(err)
	}
	fmt.Println(r.State, r.Reason, r.Score) // deliverable mailbox_ok 96
}
```

`State` is `deliverable`, `undeliverable`, `risky` or `unknown`; `unknown` results don't use credits. See
[all fields](https://mailvetted.com/docs/api#fields).

## Bulk lists

```go
results, err := client.VerifyMany(ctx, addresses) // any size: batches of 500, waits until done
```

Or `CreateBatch` + `WaitForBatch` (cancel the context to stop waiting). `WaitForBatch` also waits for the second
check of catch-all addresses.

## Webhooks

```go
body, _ := io.ReadAll(r.Body)
if !mailvetted.VerifyWebhook(secret, body, r.Header.Get("X-Signature"), 0) {
	http.Error(w, "bad signature", 400)
	return
}
```

## Find an email

```go
hit, err := client.Find(ctx, mailvetted.FindRequest{FullName: "Jane Doe", Domain: "example.com"})
```

## Errors

API errors are `*mailvetted.Error` (`Status`, `Code`, `Message`, `RetryAfter`). Helpers: `IsRateLimited`,
`IsInsufficientCredits`, `IsInvalidRequest`, `IsAuthentication`. Rate limits are retried automatically
(`client.MaxRetries`, default 2).

## Links

[API docs](https://mailvetted.com/docs/api) · [Pricing](https://mailvetted.com/pricing) ·
[Open data](https://mailvetted.com/open-data)

## License

MIT
