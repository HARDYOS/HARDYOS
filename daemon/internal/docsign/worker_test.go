package docsign

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/docsign/docsigntest"
)

// init does what hardyd's package main does: the worker's main goroutine
// stays on the main thread from the start.
func init() {
	if IsWorker(os.Args) {
		runtime.LockOSThread()
	}
}

func TestMain(m *testing.M) {
	RunWorkerIfAsked()
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "__fake-worker-") {
		os.Exit(fakeWorker(os.Args[1]))
	}
	os.Exit(m.Run())
}

// fakeWorker misbehaves on purpose: two digests, a rewritten PDF, or
// junk on stdout before a good answer.
func fakeWorker(mode string) int {
	out := os.NewFile(resultFD, "results")
	r := bufio.NewReader(os.Stdin)
	_, _ = readFrame(r, 4<<20)
	pdf, _ := readFrame(r, MaxPDFBytes)
	switch mode {
	case "__fake-worker-digests":
		for range 2 {
			_ = writeJSONFrame(out, workerMessage{Type: "digest", Digest: make([]byte, 32)})
			_, _ = readFrame(r, 64<<10)
		}
	case "__fake-worker-rewrite":
		_ = writeJSONFrame(out, workerMessage{Type: "result", HasPDF: true})
		_ = writeFrame(out, append([]byte("%PDF-9.9 rewritten\n"), pdf...))
	case "__fake-worker-warnings":
		for range 2 {
			_ = writeJSONFrame(out, workerMessage{Type: "warning", Error: "oom_score_adj"})
		}
		_ = writeJSONFrame(out, workerMessage{Type: "result", Verification: &Verification{Signatures: []Signature{}}})
	case "__fake-worker-noisy":
		fmt.Printf("\x00\x00\x00\x10{\"type\":\"result\"}")
		_ = writeJSONFrame(out, workerMessage{Type: "result", Verification: &Verification{Signatures: []Signature{}}})
	}
	return 0
}

func fakeExe(t *testing.T, mode string) string {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "fake")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec '"+self+"' "+mode+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return script
}

// The parent believes only a well-behaved worker: one 32-byte digest, a
// signed file that starts with the original, answers on fd 3 only.
func TestWorkerParentChecks(t *testing.T) {
	signer := &RemoteSigner{Fn: func(context.Context, []byte) ([]byte, error) { return []byte("sig"), nil }}
	a := testAuthority(t)
	r, _ := a.Cert(cade, true)
	cert, _ := ParseCertPEM(r.Cert.CertPEM)
	ca, _ := ParseCertPEM(r.CAPEM)
	req := Request{PDF: docsigntest.PDF(1), Cert: cert, CA: ca, Time: time.Now(), Signer: signer}
	n := 0
	signer.Fn = func(context.Context, []byte) ([]byte, error) { n++; return []byte("sig"), nil }
	if _, err := (&Worker{Exe: fakeExe(t, "__fake-worker-digests")}).Sign(context.Background(), 1, req); !errors.Is(err, ErrWorker) || n != 1 {
		t.Fatalf("two digests = %v (signed %d)", err, n)
	}
	if _, err := (&Worker{Exe: fakeExe(t, "__fake-worker-rewrite")}).Sign(context.Background(), 1, req); !errors.Is(err, ErrWorker) {
		t.Fatalf("rewritten PDF = %v", err)
	}
	if _, err := (&Worker{Exe: fakeExe(t, "__fake-worker-warnings")}).Verify(context.Background(), 1, req.PDF, nil, nil); !errors.Is(err, ErrWorker) {
		t.Fatalf("two warnings = %v", err)
	}
	v, err := (&Worker{Exe: fakeExe(t, "__fake-worker-noisy")}).Verify(context.Background(), 1, req.PDF, nil, nil)
	if err != nil || v == nil {
		t.Fatalf("noise on stdout = %v", err)
	}
}

func TestWorkerSignsAndVerifies(t *testing.T) {
	a := testAuthority(t)
	r, _ := a.Cert(cade, true)
	cert, _ := ParseCertPEM(r.Cert.CertPEM)
	ca, _ := ParseCertPEM(r.CAPEM)
	clean, _ := CleanSignatureImage(signaturePNG(t))
	stamp, _ := Stamp{Image: clean, Name: "Cade", User: "cade", Server: "nas", Time: time.Now(), Aspect: 2.5}.PNG()
	w := &Worker{}
	out, err := w.Sign(context.Background(), cade.UserID, Request{PDF: docsigntest.PDF(2), Cert: cert, CA: ca, Name: "Cade", Time: time.Now(),
		Placement: &Placement{Page: 2, X: 100, Y: 100, Width: 200, Height: 80}, StampPNG: stamp,
		Signer: &RemoteSigner{Ctx: context.Background(), Pub: cert.PublicKey, Fn: func(_ context.Context, d []byte) ([]byte, error) {
			return a.SignDigest(cade.UserID, r.Cert.Serial, d)
		}}})
	if err != nil {
		t.Fatal(err)
	}
	st, _ := a.List()
	v, err := w.Verify(context.Background(), cade.UserID, out, st.Roots(), st.Revoked())
	if err != nil || !v.Trusted || v.Signatures[0].Username != "cade" {
		t.Fatalf("verify = %+v %v", v, err)
	}
	// A refusal from the key holder ends the signing with that error.
	_, err = w.Sign(context.Background(), cade.UserID, Request{PDF: docsigntest.PDF(1), Cert: cert, CA: ca, Time: time.Now(),
		Signer: &RemoteSigner{Pub: cert.PublicKey, Fn: func(context.Context, []byte) ([]byte, error) { return nil, ErrRevoked }}})
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("refused signing = %v", err)
	}
}

// Inputs that crash the PDF parser (a fatal stack overflow, which recover
// can't catch) only end the worker.
func TestWorkerSurvivesCrashingPDFs(t *testing.T) {
	w := &Worker{}
	deep := []byte("%PDF-1.4\nxref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 1 /Root " + strings.Repeat("[", 3_000_000) + " >>\nstartxref\n9\n%%EOF\n")
	start := time.Now()
	_, err := w.Verify(context.Background(), 1, deep, nil, nil)
	if !errors.Is(err, ErrNotPDF) {
		t.Fatalf("deep nesting = %v", err)
	}
	t.Logf("deep nesting: %v in %s", err, time.Since(start))

	// A page tree whose /Kids holds itself.
	var b bytes.Buffer
	offs := []int{}
	obj := func(s string) {
		offs = append(offs, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", len(offs), s)
	}
	b.WriteString("%PDF-1.7\n")
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj("<< /Type /Pages /Kids [2 0 R] /Count 3 >>")
	x := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(offs)+1)
	for _, o := range offs {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offs)+1, x)
	a := testAuthority(t)
	r, _ := a.Cert(cade, true)
	cert, _ := ParseCertPEM(r.Cert.CertPEM)
	ca, _ := ParseCertPEM(r.CAPEM)
	clean, _ := CleanSignatureImage(signaturePNG(t))
	_, err = w.Sign(context.Background(), cade.UserID, Request{PDF: b.Bytes(), Cert: cert, CA: ca, Time: time.Now(),
		Placement: &Placement{Page: 2, X: 10, Y: 10, Width: 100, Height: 40}, StampPNG: clean,
		Signer: &RemoteSigner{Pub: cert.PublicKey, Fn: func(_ context.Context, d []byte) ([]byte, error) { return a.SignDigest(cade.UserID, r.Cert.Serial, d) }}})
	if !errors.Is(err, ErrNotPDF) {
		t.Fatalf("page tree loop = %v", err)
	}
	// And this process is still here to say so.
}

func TestWorkerTimeout(t *testing.T) {
	script := filepath.Join(t.TempDir(), "slow")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec sleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	w := &Worker{Exe: script, Timeout: 300 * time.Millisecond}
	start := time.Now()
	_, err := w.Verify(context.Background(), 1, docsigntest.PDF(1), nil, nil)
	if !errors.Is(err, ErrWorker) || !strings.Contains(err.Error(), "stopped after") || time.Since(start) > 5*time.Second {
		t.Fatalf("timeout = %v after %s", err, time.Since(start))
	}
}

func TestWorkerLimits(t *testing.T) {
	w := &Worker{}
	var releases []func()
	for i := 0; i < WorkerPerUser; i++ {
		rel, err := w.acquire(1)
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, rel)
	}
	if _, err := w.acquire(1); !errors.Is(err, ErrBusy) {
		t.Fatal("one person got more than their share")
	}
	rel, err := w.acquire(2)
	if err != nil {
		t.Fatal(err)
	}
	releases = append(releases, rel)
	if _, err := w.acquire(3); !errors.Is(err, ErrBusy) {
		t.Fatal("more workers than the global limit")
	}
	for _, r := range releases {
		r()
	}
	if rel, err := w.acquire(1); err != nil {
		t.Fatal("slots weren't given back")
	} else {
		rel()
	}
	if _, err := w.Verify(context.Background(), 1, make([]byte, MaxPDFBytes+1), nil, nil); !errors.Is(err, ErrNotPDF) {
		t.Fatalf("oversized = %v", err)
	}
}

// The worker runs with no capabilities at all (hardyd has
// CAP_NET_BIND_SERVICE), no_new_privs and the highest OOM score, on every
// thread. CI runs this in the Go job's PDF step too, built like hardyd
// (CGO_ENABLED=0, no race detector) and started with CAP_NET_BIND_SERVICE
// in its ambient set (HARDYOS_PDF_CAPS=1): the production path, where
// there is a capability to drop and hardening reaches every thread at once.
func TestWorkerProbe(t *testing.T) {
	if os.Getenv("HARDYOS_PDF_CAPS") == "1" {
		st, err := os.ReadFile("/proc/self/status")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(st), "CapEff:\t") || strings.Contains(string(st), "CapEff:\t0000000000000000") {
			t.Fatalf("HARDYOS_PDF_CAPS=1 but this test runs without capabilities:\n%s", st)
		}
	}
	p, err := (&Worker{}).Probe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("worker: %v (race detector: %v, cgo: %v)", p, raceEnabled, cgoEnabled)
	if n, _ := strconv.Atoi(p["Threads"]); n < 1 {
		t.Errorf("no thread read: %q", p["Threads"])
	}
	if !cgoEnabled && p["AllThreads"] != "1" {
		t.Errorf("a build without cgo took the single-thread fallback (AllThreads %q)", p["AllThreads"])
	}
	if os.Getenv("HARDYOS_PDF_CAPS") == "1" && p["AllThreads"] != "1" {
		t.Errorf("the production path wasn't taken (AllThreads %q)", p["AllThreads"])
	}
	prefix := ""
	if p["AllThreads"] != "1" {
		// The single-thread fallback (a cgo build, such as the race
		// detector's): only the parsing thread is hardened.
		prefix = "main."
		t.Logf("single-thread fallback: checking the main thread only")
	}
	for _, k := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
		if p[prefix+k] != "0000000000000000" {
			t.Errorf("%s = %q", prefix+k, p[prefix+k])
		}
	}
	if p[prefix+"NoNewPrivs"] != "1" {
		t.Errorf("NoNewPrivs = %q", p[prefix+"NoNewPrivs"])
	}
	if p["oom_score_adj"] != "1000" {
		t.Errorf("oom_score_adj = %q", p["oom_score_adj"])
	}
}
