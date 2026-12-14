package s3

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"
)

func TestProbeScratch(t *testing.T) {
	ep := os.Getenv("PROBE_RUSTFS")
	if ep == "" {
		t.Skip()
	}
	ctx := context.Background()
	root := &Client{Endpoint: ep, Creds: Creds{"rootadmin", "rootsecret123456789"}}
	must := func(what string, err error) {
		if err != nil {
			t.Logf("%s: %v", what, err)
		} else {
			t.Logf("%s: ok", what)
		}
	}
	must("create a", root.CreateBucket(ctx, "proba"))
	must("create b", root.CreateBucket(ctx, "probb"))
	must("add user", root.AddUser(ctx, Creds{"hlu1", "secretsecret1234"}, true))
	pol := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:ListAllMyBuckets"],"Resource":["arn:aws:s3:::*"]},{"Effect":"Allow","Action":["s3:ListBucket","s3:GetObject","s3:PutObject","s3:DeleteObject"],"Resource":["arn:aws:s3:::proba","arn:aws:s3:::proba/*"]}]}`)
	must("policy", root.AddPolicy(ctx, "hl-u1", pol))
	must("attach", root.SetUserPolicy(ctx, "hlu1", "hl-u1"))
	us, err := root.ListUsers(ctx)
	t.Logf("users %+v %v", us, err)
	u := root.WithCreds(Creds{"hlu1", "secretsecret1234"})
	bl, err := u.ListBuckets(ctx)
	t.Logf("user list buckets %v %v", bl, err)
	must("user put pa", u.Put(ctx, "proba", "x.txt", bytes.NewReader([]byte("hi")), 2, ""))
	must("user put pb (expect deny)", u.Put(ctx, "probb", "x.txt", bytes.NewReader([]byte("hi")), 2, ""))
	_, err = u.List(ctx, "probb", "", "", "", 10)
	must("user list pb (expect deny)", err)
	must("sa add", root.AddServiceAccount(ctx, "hlu1", Creds{"HLKEY0000000001", "sasecretsasecret1234"}, "laptop", time.Time{}))
	sas, err := root.ListServiceAccounts(ctx, "hlu1")
	t.Logf("sas %+v %v", sas, err)
	sa := root.WithCreds(Creds{"HLKEY0000000001", "sasecretsasecret1234"})
	must("sa put pa", sa.Put(ctx, "proba", "y.txt", bytes.NewReader([]byte("hi")), 2, ""))
	must("sa put pb (deny)", sa.Put(ctx, "probb", "y.txt", bytes.NewReader([]byte("hi")), 2, ""))
	must("disable user", root.SetUserStatus(ctx, "hlu1", false))
	must("sa put pa after disable (expect deny)", sa.Put(ctx, "proba", "z.txt", bytes.NewReader([]byte("hi")), 2, ""))
	must("user put pa after disable (expect deny)", u.Put(ctx, "proba", "z.txt", bytes.NewReader([]byte("hi")), 2, ""))
	must("enable user", root.SetUserStatus(ctx, "hlu1", true))
	must("sa put after enable", sa.Put(ctx, "proba", "z.txt", bytes.NewReader([]byte("hi")), 2, ""))
	must("sa delete", root.DeleteServiceAccount(ctx, "HLKEY0000000001"))
	must("sa put after delete (expect deny)", sa.Put(ctx, "proba", "w.txt", bytes.NewReader([]byte("hi")), 2, ""))
	// expiry
	must("sa2 add expiring", root.AddServiceAccount(ctx, "hlu1", Creds{"HLKEY0000000002", "sasecretsasecret1234"}, "", time.Now().Add(20*time.Second)))
	// quota
	must("quota", root.SetBucketQuota(ctx, "proba", 100))
	q, err := root.BucketQuota(ctx, "proba")
	t.Logf("quota %d %v", q, err)
	must("put 50", u.Put(ctx, "proba", "q1", bytes.NewReader(make([]byte, 50)), 50, ""))
	must("put 80 (expect quota)", u.Put(ctx, "proba", "q2", bytes.NewReader(make([]byte, 80)), 80, ""))
	must("clear quota", root.SetBucketQuota(ctx, "proba", 0))
	must("put 80 after clear", u.Put(ctx, "proba", "q2", bytes.NewReader(make([]byte, 80)), 80, ""))
	// presign
	pu, _ := url.Parse(ep + "/proba/x.txt")
	s, err := Presign("GET", pu, Creds{"hlu1", "secretsecret1234"}, time.Now(), 5*time.Second)
	t.Logf("presign %v", err)
	res, err := http.Get(s)
	if err == nil {
		t.Logf("presigned get %d", res.StatusCode)
		res.Body.Close()
	}
	// anonymous
	res, err = http.Get(ep + "/proba/x.txt")
	if err == nil {
		t.Logf("anonymous get %d", res.StatusCode)
		res.Body.Close()
	}
	// versioning
	must("versioning on", root.SetVersioning(ctx, "proba", true))
	v, err := root.Versioning(ctx, "proba")
	t.Logf("versioning %q %v", v, err)
	must("delete non-empty bucket (expect fail)", root.DeleteBucket(ctx, "probb", false))
	must("put pb root", root.Put(ctx, "probb", "k", bytes.NewReader([]byte("x")), 1, ""))
	must("force delete pb", root.DeleteBucket(ctx, "probb", true))
	b2, _ := root.ListBuckets(ctx)
	t.Logf("root buckets %v", b2)
	// user tries policy change
	_, _, err = u.call(ctx, http.MethodPut, "/proba", url.Values{"policy": {""}}, []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::proba/*"}]}`), nil)
	must("user put bucket policy (deny)", err)
	must("user create bucket (deny)", u.CreateBucket(ctx, "probc"))
	time.Sleep(6 * time.Second)
	res, err = http.Get(s)
	if err == nil {
		t.Logf("presigned get after expiry %d", res.StatusCode)
		res.Body.Close()
	}
	time.Sleep(16 * time.Second)
	sa2 := root.WithCreds(Creds{"HLKEY0000000002", "sasecretsasecret1234"})
	must("sa2 after expiry (expect deny)", sa2.Put(ctx, "proba", "e.txt", bytes.NewReader([]byte("hi")), 2, ""))
	must("remove user", root.RemoveUser(ctx, "hlu1"))
	us, err = root.ListUsers(ctx)
	t.Logf("users after %+v %v", us, err)
}
