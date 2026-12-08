package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

var errDeadline = context.DeadlineExceeded

type record struct {
	Schema       int               `json:"schema_version"`
	RunID        string            `json:"run_id"`
	TrialID      int               `json:"trial_id"`
	Language     string            `json:"language"`
	Versions     map[string]string `json:"versions"`
	Algorithm    string            `json:"algorithm"`
	Operation    string            `json:"operation"`
	Role         string            `json:"role"`
	PayloadBytes int               `json:"payload_bytes"`
	WireBytes    int               `json:"wire_bytes"`
	Timings      map[string]int64  `json:"timings_ns"`
	Elapsed      int64             `json:"elapsed_ns"`
	Outcome      string            `json:"outcome"`
	Reason       string            `json:"reason"`
}

type options struct {
	command, suite, host, payload, key, signature, output string
	port, count, attempts                                 int
	timeout                                               float64
}

func arguments() (options, error) {
	o := options{}
	if len(os.Args) < 2 {
		return o, errors.New("choose serve, kem, exchange, sign or verify; research only, network peers are NOT authenticated")
	}
	o.command = os.Args[1]
	f := flag.NewFlagSet("quantum-net", flag.ContinueOnError)
	f.StringVar(&o.suite, "suite", "mlkem", "mlkem or x25519")
	f.StringVar(&o.host, "host", "127.0.0.1", "numeric IPv4 address")
	f.IntVar(&o.port, "port", 65432, "TCP port")
	f.IntVar(&o.count, "count", 1, "finite trial count")
	f.IntVar(&o.attempts, "attempts", 5, "connection attempts per trial")
	f.Float64Var(&o.timeout, "timeout", 10, "whole-exchange deadline in seconds")
	f.StringVar(&o.payload, "payload", "", "public input file, at most 1 MiB")
	f.StringVar(&o.key, "key", "", "trusted public key for verify; new key path for sign")
	f.StringVar(&o.signature, "signature", "", "detached signature frame path")
	f.StringVar(&o.output, "output", "", "new JSONL output file, otherwise stdout")
	if err := f.Parse(os.Args[2:]); err != nil {
		return o, err
	}
	if f.NArg() != 0 {
		return o, errors.New("unexpected positional arguments")
	}
	switch o.command {
	case "serve", "kem", "exchange", "sign", "verify":
	default:
		return o, errors.New("unknown command")
	}
	if o.suite != "mlkem" && o.suite != "x25519" {
		return o, errors.New("unknown suite")
	}
	ip := net.ParseIP(o.host)
	if ip == nil || ip.To4() == nil || o.port < 1 || o.port > 65535 {
		return o, errors.New("invalid IPv4 endpoint")
	}
	if !(o.timeout > 0 && o.timeout <= 300) || o.count < 1 || o.count > 1000 || o.attempts < 1 || o.attempts > 100 {
		return o, errors.New("invalid count, attempts or timeout")
	}
	if (o.command == "sign" || o.command == "verify") && (o.key == "" || o.signature == "" || o.count != 1) {
		return o, errors.New("sign/verify require key, signature and count 1")
	}
	if o.command == "kem" && o.payload != "" {
		return o, errors.New("kem uses an empty payload; use exchange for data")
	}
	return o, nil
}

func readFile(path string, limit int) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > limit {
		return nil, errors.New("file exceeds profile limit")
	}
	return body, nil
}

func writeNew(path string, body []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(body)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func attempt(ctx context.Context, o options, listener *net.TCPListener, r *record) error {
	if o.command == "sign" || o.command == "verify" {
		message, err := readFile(o.payload, maxPayload)
		if err != nil {
			return err
		}
		r.PayloadBytes = len(message)
		if o.command == "sign" {
			key, sig, err := signMessage(message, r)
			if err != nil {
				return err
			}
			if err = writeNew(o.key, key); err != nil {
				return err
			}
			return writeNew(o.signature, sig)
		}
		sig, err := readFile(o.signature, 12+3309)
		if err != nil {
			return err
		}
		key, err := readFile(o.key, 1952)
		if err != nil {
			return err
		}
		return verifyMessage(message, sig, key, r)
	}
	var conn net.Conn
	var err error
	var payload []byte
	if listener == nil {
		payload, err = readFile(o.payload, maxPayload)
		if err != nil {
			return err
		}
		r.PayloadBytes = len(payload)
	}
	deadline, _ := ctx.Deadline()
	started := time.Now()
	if listener != nil {
		if err = listener.SetDeadline(deadline); err != nil {
			return err
		}
		interrupted := make(chan struct{})
		stop := context.AfterFunc(ctx, func() { listener.SetDeadline(time.Now()); close(interrupted) })
		conn, err = listener.Accept()
		if !stop() {
			<-interrupted
		}
	} else {
		dialer := net.Dialer{}
		for i := 0; i < o.attempts; i++ {
			conn, err = dialer.DialContext(ctx, "tcp4", net.JoinHostPort(o.host, strconv.Itoa(o.port)))
			if err == nil || ctx.Err() != nil {
				break
			}
		}
	}
	r.Timings["transport"] += time.Since(started).Nanoseconds()
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	suite := uint16(1)
	if o.suite == "x25519" {
		suite = 2
	}
	w := &wire{conn: conn, suite: suite, client: listener == nil, step: 1, deadline: deadline, record: r}
	if listener != nil {
		return exchangeServer(w)
	}
	return exchangeClient(w, payload)
}

func run(ctx context.Context, o options, output io.Writer) int {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	runID := hex.EncodeToString(random[:])
	var listener *net.TCPListener
	if o.command == "serve" {
		addr := &net.TCPAddr{IP: net.ParseIP(o.host), Port: o.port}
		var err error
		listener, err = net.ListenTCP("tcp4", addr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer listener.Close()
	}
	exit := 0
	encoder := json.NewEncoder(output)
	for i := 1; i <= o.count; i++ {
		r := record{Schema: 1, RunID: runID, TrialID: i, Language: "go", Versions: map[string]string{"go": runtime.Version()}, Operation: o.command, Role: "client", Algorithm: "ML-KEM-768", Outcome: "failure", Timings: map[string]int64{}}
		for _, name := range []string{"keygen", "encapsulation", "decapsulation", "sign", "verify", "transport"} {
			r.Timings[name] = 0
		}
		if o.suite == "x25519" {
			r.Algorithm = "X25519"
		}
		if listener != nil {
			r.Role = "server"
			r.Operation = "exchange"
		}
		if o.command == "sign" || o.command == "verify" {
			r.Role = "local"
			r.Algorithm = "ML-DSA-65"
		}
		started := time.Now()
		trialCtx, cancel := context.WithTimeout(ctx, time.Duration(o.timeout*float64(time.Second)))
		if listener != nil && i == 1 {
			fmt.Fprintf(os.Stderr, "{\"event\":\"ready\",\"port\":%d}\n", o.port)
		}
		err := attempt(trialCtx, o, listener, &r)
		r.Elapsed = time.Since(started).Nanoseconds()
		var netErr net.Error
		if ctx.Err() != nil {
			r.Outcome = "cancelled"
			r.Reason = "interrupted"
			exit = 130
		} else if errors.Is(trialCtx.Err(), context.DeadlineExceeded) || errors.Is(err, errDeadline) || (errors.As(err, &netErr) && netErr.Timeout()) {
			r.Outcome = "timeout"
			r.Reason = "whole-exchange deadline exceeded"
			exit = 1
		} else if err != nil {
			r.Reason = err.Error()
			exit = 1
		} else {
			r.Outcome = "success"
		}
		cancel()
		if err := encoder.Encode(r); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if exit == 130 {
			break
		}
	}
	return exit
}

func entry() int {
	o, err := arguments()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if o.output == "" {
		return run(ctx, o, os.Stdout)
	}
	file, err := os.OpenFile(o.output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	result := run(ctx, o, file)
	if err = file.Close(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return result
}

func main() { os.Exit(entry()) }
