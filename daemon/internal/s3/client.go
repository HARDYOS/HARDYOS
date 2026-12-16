package s3

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client talks to RustFS over HTTP with one access key pair: the root
// account (administration, hardyd only) or a person's own IAM user (the
// File Manager and the S3 Buckets app, so RustFS itself enforces what they
// may do). It never follows redirects and bounds what it reads.
type Client struct {
	// Endpoint is RustFS's base URL (http://127.0.0.1:44701).
	Endpoint string
	Creds    Creds
	HTTP     *http.Client
	// Now is the clock for signatures (time.Now by default).
	Now func() time.Time
}

// APIError is an error answer from RustFS.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("RustFS answered %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("RustFS answered %d %s: %s", e.Status, e.Code, e.Message)
}

// IsCode reports whether err is an APIError with one of codes.
func IsCode(err error, codes ...string) bool {
	var ae *APIError
	if !errors.As(err, &ae) {
		return false
	}
	for _, c := range codes {
		if ae.Code == c {
			return true
		}
	}
	return false
}

// IsStatus reports whether err is an APIError with that HTTP status.
func IsStatus(err error, status int) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == status
}

// maxAnswer bounds an answer read into memory (listings, admin JSON).
const maxAnswer = 32 << 20

// DefaultHTTP is the client for RustFS on loopback: no proxy, no
// redirects.
func DefaultHTTP() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// WithCreds is a copy of c using other credentials.
func (c *Client) WithCreds(cr Creds) *Client {
	n := *c
	n.Creds = cr
	return &n
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return defaultHTTP
}

var defaultHTTP = DefaultHTTP()

// objectPath is /bucket/key, path-style.
func objectPath(bucket, key string) string {
	p := "/" + bucket
	if key != "" {
		p += "/" + key
	}
	return p
}

// request builds and signs a request. body may be nil; when it's a
// *bytes.Reader its hash is signed, else the payload is unsigned.
func (c *Client) request(ctx context.Context, method, path string, q url.Values, body io.Reader, size int64, hdr http.Header) (*http.Request, error) {
	base, err := url.Parse(c.Endpoint)
	if err != nil {
		return nil, err
	}
	u := *base
	u.Path = path
	u.RawQuery = ""
	if q != nil {
		u.RawQuery = canonicalQuery(q)
	}
	hash := EmptyPayloadHash
	switch b := body.(type) {
	case nil:
	case *bytes.Reader:
		data := make([]byte, b.Len())
		_, _ = b.Read(data)
		hash = sha256Hex(data)
		body = bytes.NewReader(data)
		size = int64(len(data))
	default:
		hash = UnsignedPayload
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.ContentLength = size
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	Sign(req, c.Creds, hash, c.now())
	return req, nil
}

type s3Error struct {
	Code    string `xml:"Code"`
	Message string `xml:"Message"`
}

// apiError reads an error answer.
func apiError(res *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	e := &APIError{Status: res.StatusCode}
	var x s3Error
	if xml.Unmarshal(b, &x) == nil && x.Code != "" {
		e.Code, e.Message = x.Code, x.Message
	} else {
		var j struct {
			Code    string `json:"Code"`
			Message string `json:"Message"`
		}
		if json.Unmarshal(b, &j) == nil && (j.Code != "" || j.Message != "") {
			e.Code, e.Message = j.Code, j.Message
		} else {
			e.Message = strings.TrimSpace(string(b))
			if len(e.Message) > 300 {
				e.Message = e.Message[:300]
			}
		}
	}
	if e.Message == "" {
		e.Message = http.StatusText(res.StatusCode)
	}
	return e
}

// do sends a request and returns the body of a 2xx answer (closed by the
// caller).
func (c *Client) do(req *http.Request) (*http.Response, error) {
	res, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		defer res.Body.Close()
		return nil, apiError(res)
	}
	return res, nil
}

// call sends a request and reads its whole (bounded) answer.
func (c *Client) call(ctx context.Context, method, path string, q url.Values, body []byte, hdr http.Header) ([]byte, http.Header, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := c.request(ctx, method, path, q, rd, int64(len(body)), hdr)
	if err != nil {
		return nil, nil, err
	}
	res, err := c.do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > maxAnswer {
		return nil, nil, errors.New("RustFS's answer is too large")
	}
	return b, res.Header, nil
}

// ---- administration (root account) -------------------------------------

const adminBase = "/rustfs/admin/v3/"

func (c *Client) admin(ctx context.Context, method, op string, q url.Values, body any, out any) error {
	var b []byte
	if body != nil {
		switch v := body.(type) {
		case []byte:
			b = v
		default:
			var err error
			if b, err = json.Marshal(v); err != nil {
				return err
			}
		}
	}
	hdr := http.Header{}
	if b != nil {
		hdr.Set("Content-Type", "application/json")
	}
	data, _, err := c.call(ctx, method, adminBase+op, q, b, hdr)
	if err != nil {
		return err
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("reading RustFS's answer to %s: %w", op, err)
		}
	}
	return nil
}

// UserInfo is one IAM user as RustFS lists it.
type UserInfo struct {
	PolicyName string `json:"policyName"`
	Status     string `json:"status"`
}

// ListUsers lists IAM users (not service accounts) by access key.
func (c *Client) ListUsers(ctx context.Context) (map[string]UserInfo, error) {
	out := map[string]UserInfo{}
	if err := c.admin(ctx, http.MethodGet, "list-users", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// AddUser makes (or changes the secret of) an IAM user.
func (c *Client) AddUser(ctx context.Context, cr Creds, enabled bool) error {
	st := "disabled"
	if enabled {
		st = "enabled"
	}
	return c.admin(ctx, http.MethodPut, "add-user", url.Values{"accessKey": {cr.AccessKey}},
		map[string]string{"secretKey": cr.SecretKey, "status": st}, nil)
}

// RemoveUser deletes an IAM user and the service accounts under it.
func (c *Client) RemoveUser(ctx context.Context, access string) error {
	return c.admin(ctx, http.MethodDelete, "remove-user", url.Values{"accessKey": {access}}, nil, nil)
}

// SetUserStatus turns an IAM user on or off.
func (c *Client) SetUserStatus(ctx context.Context, access string, enabled bool) error {
	st := "disabled"
	if enabled {
		st = "enabled"
	}
	return c.admin(ctx, http.MethodPut, "set-user-status", url.Values{"accessKey": {access}, "status": {st}}, nil, nil)
}

// AddPolicy saves a policy document under name (replacing it).
func (c *Client) AddPolicy(ctx context.Context, name string, doc []byte) error {
	return c.admin(ctx, http.MethodPut, "add-canned-policy", url.Values{"name": {name}}, doc, nil)
}

// RemovePolicy deletes a policy.
func (c *Client) RemovePolicy(ctx context.Context, name string) error {
	return c.admin(ctx, http.MethodDelete, "remove-canned-policy", url.Values{"name": {name}}, nil, nil)
}

// ListPolicies lists policy names.
func (c *Client) ListPolicies(ctx context.Context) ([]string, error) {
	out := map[string]json.RawMessage{}
	if err := c.admin(ctx, http.MethodGet, "list-canned-policies", nil, nil, &out); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(out))
	for k := range out {
		names = append(names, k)
	}
	return names, nil
}

// SetUserPolicy attaches exactly policy to an IAM user.
func (c *Client) SetUserPolicy(ctx context.Context, user, policy string) error {
	return c.admin(ctx, http.MethodPut, "set-user-or-group-policy",
		url.Values{"policyName": {policy}, "userOrGroup": {user}, "isGroup": {"false"}}, nil, nil)
}

// ServiceAccount is an access key under an IAM user.
type ServiceAccount struct {
	ParentUser    string     `json:"parentUser"`
	AccountStatus string     `json:"accountStatus"`
	AccessKey     string     `json:"accessKey"`
	Name          string     `json:"name,omitempty"`
	Expiration    *time.Time `json:"expiration,omitempty"`
}

// AddServiceAccount makes an access key under parent, inheriting its
// policy. expires zero: never.
func (c *Client) AddServiceAccount(ctx context.Context, parent string, cr Creds, name string, expires time.Time) error {
	body := map[string]any{"targetUser": parent, "accessKey": cr.AccessKey, "secretKey": cr.SecretKey}
	if name != "" {
		body["name"] = name
	}
	if !expires.IsZero() {
		body["expiration"] = expires.UTC().Format(time.RFC3339)
	}
	return c.admin(ctx, http.MethodPut, "add-service-accounts", nil, body, nil)
}

// DeleteServiceAccount removes an access key.
func (c *Client) DeleteServiceAccount(ctx context.Context, access string) error {
	return c.admin(ctx, http.MethodDelete, "delete-service-accounts", url.Values{"accessKey": {access}}, nil, nil)
}

// SetServiceAccountStatus turns an access key on or off (reversible;
// checked against RustFS 1.0.7: "on"/"off").
func (c *Client) SetServiceAccountStatus(ctx context.Context, access string, enabled bool) error {
	st := "off"
	if enabled {
		st = "on"
	}
	return c.admin(ctx, http.MethodPost, "update-service-account", url.Values{"accessKey": {access}}, map[string]any{"newStatus": st}, nil)
}

// ListServiceAccounts lists the access keys under parent.
func (c *Client) ListServiceAccounts(ctx context.Context, parent string) ([]ServiceAccount, error) {
	var out struct {
		Accounts []ServiceAccount `json:"accounts"`
	}
	if err := c.admin(ctx, http.MethodGet, "list-service-accounts", url.Values{"user": {parent}}, nil, &out); err != nil {
		return nil, err
	}
	return out.Accounts, nil
}

// SetBucketQuota sets a hard quota in bytes (0 clears it).
func (c *Client) SetBucketQuota(ctx context.Context, bucket string, bytes int64) error {
	if bytes <= 0 {
		err := c.admin(ctx, http.MethodDelete, "quota/"+bucket, nil, nil, nil)
		if IsStatus(err, http.StatusNotFound) {
			return nil
		}
		return err
	}
	return c.admin(ctx, http.MethodPut, "quota/"+bucket, nil, map[string]any{"quota": bytes, "quota_type": "HARD"}, nil)
}

// BucketQuota is a bucket's quota (0: none).
func (c *Client) BucketQuota(ctx context.Context, bucket string) (int64, error) {
	var out struct {
		Quota *int64 `json:"quota"`
	}
	if err := c.admin(ctx, http.MethodGet, "quota/"+bucket, nil, nil, &out); err != nil {
		if IsStatus(err, http.StatusNotFound) {
			return 0, nil
		}
		return 0, err
	}
	if out.Quota == nil {
		return 0, nil
	}
	return *out.Quota, nil
}

// ---- S3 ------------------------------------------------------------------

// ListBuckets lists the buckets these credentials may see.
func (c *Client) ListBuckets(ctx context.Context) ([]string, error) {
	b, _, err := c.call(ctx, http.MethodGet, "/", nil, nil, nil)
	if err != nil {
		return nil, err
	}
	var x struct {
		Buckets []struct {
			Name string `xml:"Name"`
		} `xml:"Buckets>Bucket"`
	}
	if err := xml.Unmarshal(b, &x); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(x.Buckets))
	for _, bk := range x.Buckets {
		out = append(out, bk.Name)
	}
	return out, nil
}

// CreateBucket makes a bucket.
func (c *Client) CreateBucket(ctx context.Context, bucket string) error {
	_, _, err := c.call(ctx, http.MethodPut, objectPath(bucket, ""), nil, nil, nil)
	return err
}

// DeleteBucket removes an empty bucket; force removes what's in it too
// (RustFS's force-delete header, root only).
func (c *Client) DeleteBucket(ctx context.Context, bucket string, force bool) error {
	hdr := http.Header{}
	if force {
		hdr.Set("X-Rustfs-Force-Delete", "true")
		hdr.Set("X-Minio-Force-Delete", "true")
	}
	_, _, err := c.call(ctx, http.MethodDelete, objectPath(bucket, ""), nil, nil, hdr)
	return err
}

// Object is one object in a listing.
type Object struct {
	Key          string    `json:"key"`
	Size         int64     `json:"size"`
	LastModified time.Time `json:"lastModified"`
	ETag         string    `json:"etag"`
}

// Listing is one page of ListObjectsV2.
type Listing struct {
	Objects  []Object `json:"objects"`
	Prefixes []string `json:"prefixes"`
	Next     string   `json:"next"`
}

// List lists one page of a bucket's objects under prefix; delimiter "/"
// groups folders.
func (c *Client) List(ctx context.Context, bucket, prefix, delimiter, token string, max int) (*Listing, error) {
	q := url.Values{"list-type": {"2"}}
	if prefix != "" {
		q.Set("prefix", prefix)
	}
	if delimiter != "" {
		q.Set("delimiter", delimiter)
	}
	if token != "" {
		q.Set("continuation-token", token)
	}
	if max > 0 {
		q.Set("max-keys", strconv.Itoa(max))
	}
	b, _, err := c.call(ctx, http.MethodGet, objectPath(bucket, ""), q, nil, nil)
	if err != nil {
		return nil, err
	}
	var x struct {
		Contents []struct {
			Key          string `xml:"Key"`
			Size         int64  `xml:"Size"`
			LastModified string `xml:"LastModified"`
			ETag         string `xml:"ETag"`
		} `xml:"Contents"`
		Prefixes []struct {
			Prefix string `xml:"Prefix"`
		} `xml:"CommonPrefixes"`
		Truncated bool   `xml:"IsTruncated"`
		Next      string `xml:"NextContinuationToken"`
	}
	if err := xml.Unmarshal(b, &x); err != nil {
		return nil, err
	}
	out := &Listing{Objects: []Object{}, Prefixes: []string{}}
	for _, o := range x.Contents {
		t, _ := time.Parse(time.RFC3339Nano, o.LastModified)
		out.Objects = append(out.Objects, Object{Key: o.Key, Size: o.Size, LastModified: t, ETag: strings.Trim(o.ETag, `"`)})
	}
	for _, p := range x.Prefixes {
		out.Prefixes = append(out.Prefixes, p.Prefix)
	}
	if x.Truncated {
		out.Next = x.Next
	}
	return out, nil
}

// Usage adds up the sizes of a bucket's objects (current versions), at
// most limit objects (0: no limit); exact reports whether it got them all.
func (c *Client) Usage(ctx context.Context, bucket string, limit int) (bytes int64, objects int, exact bool, err error) {
	token := ""
	for {
		l, err := c.List(ctx, bucket, "", "", token, 1000)
		if err != nil {
			return 0, 0, false, err
		}
		for _, o := range l.Objects {
			bytes += o.Size
			objects++
		}
		if l.Next == "" {
			return bytes, objects, true, nil
		}
		if limit > 0 && objects >= limit {
			return bytes, objects, false, nil
		}
		token = l.Next
	}
}

// Head returns an object's size, type and modification time.
func (c *Client) Head(ctx context.Context, bucket, key string) (size int64, ctype string, mod time.Time, err error) {
	req, err := c.request(ctx, http.MethodHead, objectPath(bucket, key), nil, nil, 0, nil)
	if err != nil {
		return 0, "", time.Time{}, err
	}
	res, err := c.http().Do(req)
	if err != nil {
		return 0, "", time.Time{}, err
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return 0, "", time.Time{}, &APIError{Status: res.StatusCode, Code: map[int]string{404: "NoSuchKey", 403: "AccessDenied"}[res.StatusCode], Message: http.StatusText(res.StatusCode)}
	}
	mod, _ = http.ParseTime(res.Header.Get("Last-Modified"))
	return res.ContentLength, res.Header.Get("Content-Type"), mod, nil
}

// Get opens an object for reading (the caller closes the body). rangeHdr
// is passed on when set.
func (c *Client) Get(ctx context.Context, bucket, key, rangeHdr string) (*http.Response, error) {
	hdr := http.Header{}
	if rangeHdr != "" {
		hdr.Set("Range", rangeHdr)
	}
	req, err := c.request(ctx, http.MethodGet, objectPath(bucket, key), nil, nil, 0, hdr)
	if err != nil {
		return nil, err
	}
	return c.do(req)
}

// Put stores body (size bytes) as an object.
func (c *Client) Put(ctx context.Context, bucket, key string, body io.Reader, size int64, ctype string) error {
	hdr := http.Header{}
	if ctype != "" {
		hdr.Set("Content-Type", ctype)
	}
	if body == nil {
		body = bytes.NewReader(nil)
	}
	req, err := c.request(ctx, http.MethodPut, objectPath(bucket, key), nil, body, size, hdr)
	if err != nil {
		return err
	}
	res, err := c.do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	return nil
}

// Delete removes an object (its current version).
func (c *Client) Delete(ctx context.Context, bucket, key string) error {
	_, _, err := c.call(ctx, http.MethodDelete, objectPath(bucket, key), nil, nil, nil)
	return err
}

// CreateMultipart starts a multipart upload and returns its id.
func (c *Client) CreateMultipart(ctx context.Context, bucket, key, ctype string) (string, error) {
	hdr := http.Header{}
	if ctype != "" {
		hdr.Set("Content-Type", ctype)
	}
	b, _, err := c.call(ctx, http.MethodPost, objectPath(bucket, key), url.Values{"uploads": {""}}, nil, hdr)
	if err != nil {
		return "", err
	}
	var x struct {
		UploadID string `xml:"UploadId"`
	}
	if err := xml.Unmarshal(b, &x); err != nil || x.UploadID == "" {
		return "", errors.New("RustFS didn't start the upload")
	}
	return x.UploadID, nil
}

// UploadPart sends one part and returns its ETag.
func (c *Client) UploadPart(ctx context.Context, bucket, key, upload string, n int, body io.Reader, size int64) (string, error) {
	q := url.Values{"partNumber": {strconv.Itoa(n)}, "uploadId": {upload}}
	req, err := c.request(ctx, http.MethodPut, objectPath(bucket, key), q, body, size, nil)
	if err != nil {
		return "", err
	}
	res, err := c.do(req)
	if err != nil {
		return "", err
	}
	res.Body.Close()
	return strings.Trim(res.Header.Get("ETag"), `"`), nil
}

// Part is a finished part.
type Part struct {
	Number int    `json:"number"`
	ETag   string `json:"etag"`
}

// CompleteMultipart joins the parts.
func (c *Client) CompleteMultipart(ctx context.Context, bucket, key, upload string, parts []Part) error {
	var b bytes.Buffer
	b.WriteString("<CompleteMultipartUpload>")
	for _, p := range parts {
		fmt.Fprintf(&b, "<Part><PartNumber>%d</PartNumber><ETag>\"%s\"</ETag></Part>", p.Number, xmlEscape(p.ETag))
	}
	b.WriteString("</CompleteMultipartUpload>")
	hdr := http.Header{}
	hdr.Set("Content-Type", "application/xml")
	_, _, err := c.call(ctx, http.MethodPost, objectPath(bucket, key), url.Values{"uploadId": {upload}}, b.Bytes(), hdr)
	return err
}

// AbortMultipart drops an unfinished upload.
func (c *Client) AbortMultipart(ctx context.Context, bucket, key, upload string) error {
	_, _, err := c.call(ctx, http.MethodDelete, objectPath(bucket, key), url.Values{"uploadId": {upload}}, nil, nil)
	return err
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// Versioning reports a bucket's versioning state: "", "Enabled" or
// "Suspended".
func (c *Client) Versioning(ctx context.Context, bucket string) (string, error) {
	b, _, err := c.call(ctx, http.MethodGet, objectPath(bucket, ""), url.Values{"versioning": {""}}, nil, nil)
	if err != nil {
		return "", err
	}
	var x struct {
		Status string `xml:"Status"`
	}
	_ = xml.Unmarshal(b, &x)
	return x.Status, nil
}

// SetVersioning turns versioning on (Enabled) or suspends it.
func (c *Client) SetVersioning(ctx context.Context, bucket string, on bool) error {
	st := "Suspended"
	if on {
		st = "Enabled"
	}
	body := []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>` + st + `</Status></VersioningConfiguration>`)
	hdr := http.Header{}
	hdr.Set("Content-Type", "application/xml")
	_, _, err := c.call(ctx, http.MethodPut, objectPath(bucket, ""), url.Values{"versioning": {""}}, body, hdr)
	return err
}

// Ready reports whether RustFS answers (its health endpoint).
func (c *Client) Ready(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.Endpoint, "/")+"/health/ready", nil)
	if err != nil {
		return err
	}
	res, err := c.http().Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("RustFS's health check answered %d", res.StatusCode)
	}
	return nil
}

// DataUsage is RustFS's scanner's size of each bucket in bytes (it lags
// writes by up to a scanner cycle).
func (c *Client) DataUsage(ctx context.Context) (map[string]int64, error) {
	var info struct {
		Buckets map[string]struct {
			Size int64 `json:"size"`
		} `json:"buckets_usage"`
	}
	if err := c.admin(ctx, http.MethodGet, "datausageinfo", nil, nil, &info); err != nil {
		return nil, err
	}
	u := make(map[string]int64, len(info.Buckets))
	for b, v := range info.Buckets {
		u[b] = v.Size
	}
	return u, nil
}

// XMLEscape escapes text for an XML answer.
func XMLEscape(s string) string { return xmlEscape(s) }

// Policy reads a policy document (nil when there's none).
func (c *Client) Policy(ctx context.Context, name string) (json.RawMessage, error) {
	var out struct {
		Policy json.RawMessage `json:"policy"`
	}
	err := c.admin(ctx, http.MethodGet, "info-canned-policy", url.Values{"name": {name}}, nil, &out)
	if IsStatus(err, http.StatusNotFound) {
		return nil, nil
	}
	return out.Policy, err
}

// SamePolicy reports whether two policy documents say the same (key
// order aside).
func SamePolicy(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return bytes.Equal(xa, ya)
}
