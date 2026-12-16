package docsign

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime/debug"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Every PDF the server parses (signing, checking) is parsed in a
// short-lived child process (decision 599 as amended): a crafted file can
// overflow the parser's stack (fatal in Go, which recover() can't catch),
// loop or eat memory, and only the child dies. The child is hardyd's own
// binary started with WorkerArg; it limits its own address space, CPU
// time and stack before reading anything, and the parent kills it after
// Timeout. The parent also bounds how many run at once, in all and per
// person.

// WorkerArg is the first argument that makes a binary the PDF worker.
const WorkerArg = "__hardlineos-pdf-worker"

// Worker limits.
const (
	WorkerTimeout  = 30 * time.Second
	WorkerCPU      = 20       // seconds
	WorkerMemory   = 2 << 30  // address space, bytes
	WorkerStack    = 64 << 20 // max goroutine stack, bytes
	WorkerParallel = 3        // children at once
	WorkerPerUser  = 2        // children at once for one person
	maxFrame       = MaxPDFBytes + 1<<20
)

// ErrBusy: too many PDFs are being checked or signed right now.
var ErrBusy = errors.New("the server is busy checking or signing other PDFs; try again in a moment")

// ErrWorker: the worker crashed, ran out of time or memory: the PDF is
// treated as one that can't be read.
var ErrWorker = fmt.Errorf("%w: reading it took too long or too much memory", ErrNotPDF)

// RunWorkerIfAsked makes this process the PDF worker when it was started
// with WorkerArg (hardyd's main and test binaries call it first).
func RunWorkerIfAsked() {
	if len(os.Args) > 1 && os.Args[1] == WorkerArg {
		// Requests come on stdin; answers go out on fd 3, a pipe only the
		// parent reads. stdout and stderr are /dev/null, so nothing the
		// PDF libraries print can be taken for an answer.
		out := os.NewFile(resultFD, "results")
		if out == nil {
			os.Exit(2)
		}
		os.Exit(workerMain(os.Stdin, out))
	}
}

// resultFD is the worker's answer channel (cmd.ExtraFiles[0]).
const resultFD = 3

// MaxSignatureGrowth bounds what signing may add to a PDF (the stamp and
// the signature).
const MaxSignatureGrowth = 8 << 20

// Worker starts PDF workers.
type Worker struct {
	// Exe is the binary to start (/proc/self/exe when empty: the running
	// binary, even if an update replaced the file meanwhile).
	Exe     string
	Timeout time.Duration

	once    sync.Once
	sem     chan struct{}
	mu      sync.Mutex
	perUser map[int64]int
}

func (w *Worker) init() {
	w.once.Do(func() {
		w.sem = make(chan struct{}, WorkerParallel)
		w.perUser = map[int64]int{}
	})
}

// acquire takes a slot for uid, or answers ErrBusy at once.
func (w *Worker) acquire(uid int64) (func(), error) {
	w.init()
	w.mu.Lock()
	if w.perUser[uid] >= WorkerPerUser {
		w.mu.Unlock()
		return nil, ErrBusy
	}
	select {
	case w.sem <- struct{}{}:
	default:
		w.mu.Unlock()
		return nil, ErrBusy
	}
	w.perUser[uid]++
	w.mu.Unlock()
	return func() {
		w.mu.Lock()
		w.perUser[uid]--
		if w.perUser[uid] <= 0 {
			delete(w.perUser, uid)
		}
		w.mu.Unlock()
		<-w.sem
	}, nil
}

type heldKey struct{}

// Hold takes uid's slot before the PDF is even read (so a burst of
// requests can't hold many 64 MB files in memory); Verify and Sign with
// the returned context use it. ErrBusy when there's none free.
func (w *Worker) Hold(ctx context.Context, uid int64) (context.Context, func(), error) {
	release, err := w.acquire(uid)
	if err != nil {
		return ctx, nil, err
	}
	return context.WithValue(ctx, heldKey{}, w), release, nil
}

// workerRequest is the first frame to the child; the PDF follows raw.
type workerRequest struct {
	Op      string               `json:"op"` // verify, sign
	Roots   [][]byte             `json:"roots,omitempty"`
	Revoked map[string]time.Time `json:"revoked,omitempty"`
	Sign    *signParams          `json:"sign,omitempty"`
}

type signParams struct {
	Cert      []byte     `json:"cert"`
	CA        []byte     `json:"ca"`
	Name      string     `json:"name"`
	Reason    string     `json:"reason"`
	Location  string     `json:"location"`
	Contact   string     `json:"contact"`
	Time      time.Time  `json:"time"`
	Placement *Placement `json:"placement,omitempty"`
	Stamp     []byte     `json:"stamp,omitempty"`
}

// workerMessage is a frame from the child: a digest to sign, or the end.
type workerMessage struct {
	Type         string        `json:"type"` // digest, result
	Digest       []byte        `json:"digest,omitempty"`
	Error        string        `json:"error,omitempty"`
	Kind         string        `json:"kind,omitempty"` // notpdf, badargs
	Verification *Verification `json:"verification,omitempty"`
	HasPDF       bool          `json:"hasPdf,omitempty"`
}

// signReply answers a digest frame.
type signReply struct {
	Signature []byte `json:"signature,omitempty"`
	Error     string `json:"error,omitempty"`
}

func writeFrame(w io.Writer, b []byte) error {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	if _, err := w.Write(n[:]); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

func writeJSONFrame(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFrame(w, b)
}

func readFrame(r io.Reader, max int) ([]byte, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	l := int(binary.BigEndian.Uint32(n[:]))
	if l > max {
		return nil, fmt.Errorf("a %d-byte message is too big", l)
	}
	b := make([]byte, l)
	_, err := io.ReadFull(r, b)
	return b, err
}

// limitSelf applies the worker's limits to this process.
func limitSelf() {
	debug.SetMaxStack(WorkerStack)
	debug.SetMemoryLimit(WorkerMemory / 2)
	// Go ignores SIGXCPU, so the soft limit is the hard one: SIGKILL.
	_ = unix.Setrlimit(unix.RLIMIT_CPU, &unix.Rlimit{Cur: WorkerCPU, Max: WorkerCPU})
	if !raceEnabled { // the race detector reserves terabytes of address space
		_ = unix.Setrlimit(unix.RLIMIT_AS, &unix.Rlimit{Cur: WorkerMemory, Max: WorkerMemory})
	}
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
	_ = unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 16, Max: 16})
	hardenSelf()
}

func workerMain(in io.Reader, out io.Writer) int {
	limitSelf()
	r := bufio.NewReader(in)
	fail := func(kind string, err error) int {
		_ = writeJSONFrame(out, workerMessage{Type: "result", Kind: kind, Error: err.Error()})
		return 0
	}
	hdr, err := readFrame(r, 4<<20)
	if err != nil {
		return 2
	}
	var req workerRequest
	if err := json.Unmarshal(hdr, &req); err != nil {
		return 2
	}
	pdf, err := readFrame(r, MaxPDFBytes)
	if err != nil {
		return 2
	}
	switch req.Op {
	case "verify":
		var roots []*x509.Certificate
		for _, d := range req.Roots {
			if c, err := x509.ParseCertificate(d); err == nil {
				roots = append(roots, c)
			}
		}
		v, err := Verify(pdf, roots, req.Revoked)
		if err != nil {
			return fail("notpdf", err)
		}
		return boolExit(writeJSONFrame(out, workerMessage{Type: "result", Verification: v}))
	case "sign":
		p := req.Sign
		if p == nil {
			return fail("badargs", ErrBadArgs)
		}
		cert, err1 := x509.ParseCertificate(p.Cert)
		ca, err2 := x509.ParseCertificate(p.CA)
		if err1 != nil || err2 != nil {
			return fail("badargs", ErrBadArgs)
		}
		signer := &RemoteSigner{Ctx: context.Background(), Pub: cert.PublicKey, Fn: func(_ context.Context, digest []byte) ([]byte, error) {
			if err := writeJSONFrame(out, workerMessage{Type: "digest", Digest: digest}); err != nil {
				return nil, err
			}
			b, err := readFrame(r, 64<<10)
			if err != nil {
				return nil, err
			}
			var rep signReply
			if err := json.Unmarshal(b, &rep); err != nil {
				return nil, err
			}
			if rep.Error != "" {
				return nil, errors.New(rep.Error)
			}
			return rep.Signature, nil
		}}
		signed, err := SignPDF(Request{PDF: pdf, Cert: cert, CA: ca, Signer: signer, Name: p.Name, Reason: p.Reason, Location: p.Location,
			Contact: p.Contact, Time: p.Time, Placement: p.Placement, StampPNG: p.Stamp})
		if err != nil {
			kind := "failed"
			switch {
			case errors.Is(err, ErrNotPDF):
				kind = "notpdf"
			case errors.Is(err, ErrBadArgs):
				kind = "badargs"
			}
			return fail(kind, err)
		}
		// Our own check before anything is written.
		if v, err := Verify(signed, []*x509.Certificate{ca}, nil); err != nil || !v.Unchanged || v.Signatures[len(v.Signatures)-1].Trust != TrustThisServer {
			return fail("notpdf", errors.New("the signed file didn't verify; this PDF may use features signing doesn't support"))
		}
		if err := writeJSONFrame(out, workerMessage{Type: "result", HasPDF: true}); err != nil {
			return 2
		}
		return boolExit(writeFrame(out, signed))
	}
	return fail("badargs", ErrBadArgs)
}

func boolExit(err error) int {
	if err != nil {
		return 2
	}
	return 0
}

// run starts one child for uid and talks to it.
func (w *Worker) run(ctx context.Context, uid int64, req workerRequest, pdf []byte, sign func(context.Context, []byte) ([]byte, error)) (*workerMessage, []byte, error) {
	if len(pdf) == 0 || len(pdf) > MaxPDFBytes {
		return nil, nil, fmt.Errorf("%w (empty or over %d MB)", ErrNotPDF, MaxPDFBytes>>20)
	}
	if held, _ := ctx.Value(heldKey{}).(*Worker); held != w {
		release, err := w.acquire(uid)
		if err != nil {
			return nil, nil, err
		}
		defer release()
	}
	exe := w.Exe
	if exe == "" {
		exe = "/proc/self/exe"
	}
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = WorkerTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, exe, WorkerArg)
	cmd.Env = []string{"GOMAXPROCS=2", "GOTRACEBACK=none"}
	cmd.Dir = "/"
	cmd.WaitDelay = 2 * time.Second
	// stdout and stderr stay nil: /dev/null. Answers come on fd 3.
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, err
	}
	results, resultsW, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	defer results.Close()
	cmd.ExtraFiles = []*os.File{resultsW}
	err = cmd.Start()
	resultsW.Close() // the child holds its own copy
	if err != nil {
		return nil, nil, err
	}
	hdr, _ := json.Marshal(req)
	go func() {
		if writeFrame(stdin, hdr) != nil || writeFrame(stdin, pdf) != nil {
			_ = stdin.Close()
		}
	}()
	in := bufio.NewReader(results)
	digests := 0
	crashed := func() error {
		_ = stdin.Close()
		_ = cmd.Wait()
		if cctx.Err() != nil && ctx.Err() == nil {
			return fmt.Errorf("%w (stopped after %s)", ErrWorker, timeout)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrWorker
	}
	for {
		b, err := readFrame(in, 1<<20)
		if err != nil {
			return nil, nil, crashed()
		}
		var m workerMessage
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, nil, crashed()
		}
		switch m.Type {
		case "digest":
			// Signing asks for exactly one SHA-256 digest; anything else
			// is a worker gone wrong.
			digests++
			if sign == nil || digests > 1 || len(m.Digest) != 32 {
				_ = cmd.Process.Kill()
				return nil, nil, crashed()
			}
			s, err := sign(ctx, m.Digest)
			rep := signReply{Signature: s}
			if err != nil {
				rep.Error = err.Error()
			}
			if err := writeJSONFrame(stdin, rep); err != nil {
				return nil, nil, crashed()
			}
			if err != nil {
				// The child gives up too; keep the real error.
				_ = stdin.Close()
				_ = cmd.Wait()
				return nil, nil, err
			}
		case "result":
			var out []byte
			if m.HasPDF {
				if out, err = readFrame(in, maxFrame); err != nil {
					return nil, nil, crashed()
				}
			}
			_ = stdin.Close()
			_ = cmd.Wait()
			if m.Error != "" {
				switch m.Kind {
				case "notpdf":
					return nil, nil, fmt.Errorf("%w: %s", ErrNotPDF, m.Error)
				case "badargs":
					return nil, nil, fmt.Errorf("%w: %s", ErrBadArgs, m.Error)
				}
				return nil, nil, errors.New(m.Error)
			}
			return &m, out, nil
		default:
			return nil, nil, crashed()
		}
	}
}

// Verify checks a PDF's signatures in a worker, for person uid.
func (w *Worker) Verify(ctx context.Context, uid int64, pdf []byte, roots []*x509.Certificate, revoked map[string]time.Time) (*Verification, error) {
	req := workerRequest{Op: "verify", Revoked: revoked}
	for _, c := range roots {
		req.Roots = append(req.Roots, c.Raw)
	}
	m, _, err := w.run(ctx, uid, req, pdf, nil)
	if err != nil {
		return nil, err
	}
	if m.Verification == nil {
		return nil, ErrWorker
	}
	return m.Verification, nil
}

// Sign signs in a worker; req.Signer's Sign is called (in this process)
// for the digest the worker sends.
func (w *Worker) Sign(ctx context.Context, uid int64, req Request) ([]byte, error) {
	if req.Cert == nil || req.CA == nil || req.Signer == nil {
		return nil, ErrBadArgs
	}
	p := &signParams{Cert: req.Cert.Raw, CA: req.CA.Raw, Name: req.Name, Reason: req.Reason, Location: req.Location,
		Contact: req.Contact, Time: req.Time, Placement: req.Placement, Stamp: req.StampPNG}
	_, out, err := w.run(ctx, uid, workerRequest{Op: "sign", Sign: p}, req.PDF, func(ctx context.Context, d []byte) ([]byte, error) {
		return req.Signer.Sign(nil, d, crypto.SHA256)
	})
	if err != nil {
		return nil, err
	}
	// An incremental update: the original bytes, unchanged, then what
	// signing added (bounded).
	if !bytes.HasPrefix(out, req.PDF) || len(out)-len(req.PDF) > MaxSignatureGrowth {
		return nil, ErrWorker
	}
	return out, nil
}
