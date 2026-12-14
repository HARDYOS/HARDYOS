package s3

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"
)

func TestProbeQuota(t *testing.T) {
	ep := os.Getenv("PROBE_RUSTFS")
	if ep == "" {
		t.Skip()
	}
	ctx := context.Background()
	root := &Client{Endpoint: ep, Creds: Creds{"rootadmin", "rootsecret123456789"}}
	b := "quotb" + time.Now().Format("150405")
	t.Log(root.CreateBucket(ctx, b))
	t.Log("set quota", root.SetBucketQuota(ctx, b, 500000))
	start := time.Now()
	for i := 0; i < 40; i++ {
		err := root.Put(ctx, b, "k", bytes.NewReader(make([]byte, 1000)), 1000, "")
		t.Log(time.Since(start).Milliseconds(), err)
		time.Sleep(50 * time.Millisecond)
	}
	t.Log("multipart under quota:")
	up, err := root.CreateMultipart(ctx, b, "mp", "")
	t.Log(err)
	e1, err := root.UploadPart(ctx, b, "mp", up, 1, bytes.NewReader(make([]byte, 5<<20)), 5<<20)
	t.Log("part1 (over quota)", err)
	_ = e1
}
