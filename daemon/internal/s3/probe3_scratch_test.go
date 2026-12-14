package s3

import (
	"context"
	"os"
	"testing"
)

func TestProbeUsage(t *testing.T) {
	ep := os.Getenv("PROBE_RUSTFS")
	if ep == "" {
		t.Skip()
	}
	ctx := context.Background()
	root := &Client{Endpoint: ep, Creds: Creds{"rootadmin", "rootsecret123456789"}}
	b, _, err := root.call(ctx, "GET", adminBase+"datausageinfo", nil, nil, nil)
	t.Log(string(b), err)
}
