package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const requestSchema = "quantum-net.tls-adapter-request/v1"
const eventSchema = "quantum-net.tls-event/v1"
const headerLimit = 8192
const payloadLimit = 1048576

var groupNames = map[tls.CurveID]string{tls.X25519MLKEM768: "X25519MLKEM768", tls.X25519: "X25519", tls.CurveP256: "P-256"}
var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$`)

type request struct {
	Schema       string        `json:"schema"`
	RunID        string        `json:"run_id"`
	CaseID       string        `json:"case_id"`
	Trial        int           `json:"trial"`
	Role         string        `json:"role"`
	Host         string        `json:"host"`
	Port         int           `json:"port"`
	Groups       []tls.CurveID `json:"groups"`
	InitialShare string        `json:"initial_share"`
	ServerName   string        `json:"server_name"`
	DeadlineMS   int           `json:"deadline_ms"`
	Connections  int           `json:"connections"`
	MSS          *int          `json:"mss"`
}

type events struct {
	mu       sync.Mutex
	request  request
	started  time.Time
	sequence int
	encoder  *json.Encoder
}

func (e *events) emit(kind string, content map[string]any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sequence++
	value := map[string]any{"schema": eventSchema, "run_id": e.request.RunID, "case_id": e.request.CaseID,
		"trial": e.request.Trial, "role": e.request.Role, "sequence": e.sequence, "kind": kind,
		"elapsed_ms": float64(time.Since(e.started).Microseconds()) / 1000, "content": content}
	if err := e.encoder.Encode(value); err != nil {
		fmt.Fprintln(os.Stderr, "event output failed")
		os.Exit(2)
	}
}

func readRequest(role string) (request, error) {
	var value request
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	if err != nil || len(data) > 16384 {
		return value, errors.New("request exceeds input limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return value, errors.New("invalid adapter request")
	}
	// encoding/json overwrites duplicates and folds field-name case; neither
	// behavior belongs to the versioned control contract.
	fields := map[string]bool{}
	members := json.NewDecoder(bytes.NewReader(data))
	first, firstError := members.Token()
	if firstError != nil || first != json.Delim('{') {
		return value, errors.New("invalid request object")
	}
	for members.More() {
		key, tokenError := members.Token()
		name, stringKey := key.(string)
		if tokenError != nil || !stringKey || fields[name] {
			return value, errors.New("duplicate or invalid request field")
		}
		switch name {
		case "schema", "run_id", "case_id", "trial", "role", "host", "port", "groups", "initial_share", "server_name", "deadline_ms", "connections", "mss":
		default:
			return value, errors.New("unknown request field")
		}
		fields[name] = true
		var field json.RawMessage
		if members.Decode(&field) != nil {
			return value, errors.New("invalid request field")
		}
	}
	if len(fields) != 13 {
		return value, errors.New("adapter request requires every declared field")
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return value, errors.New("trailing request data")
	}
	if value.Schema != requestSchema || value.Role != role || !identifier.MatchString(value.RunID) || !identifier.MatchString(value.CaseID) || value.Trial < 1 || value.Trial > 100 {
		return value, errors.New("invalid request identity")
	}
	ip := net.ParseIP(value.Host)
	if ip == nil || ip.To4() == nil || (!ip.IsPrivate() && !ip.IsLoopback() && !(role == "server" && ip.IsUnspecified())) {
		return value, errors.New("request requires a private numeric IPv4 address")
	}
	if value.Port < 1024 || value.Port > 65535 || value.DeadlineMS < 1 || value.DeadlineMS > 30000 || value.Connections < 1 || value.Connections > 3 {
		return value, errors.New("invalid request bounds")
	}
	if role == "client" && value.Connections != 1 {
		return value, errors.New("client must perform one trial")
	}
	if value.MSS != nil && *value.MSS != 512 {
		return value, errors.New("unsupported MSS control")
	}
	if value.InitialShare != "default" {
		return value, errors.New("independent initial-share control is unsupported by Go")
	}
	if value.ServerName != "server.pilot.invalid" && value.ServerName != "wrong.pilot.invalid" {
		return value, errors.New("invalid disposable DNS name")
	}
	seen := map[tls.CurveID]bool{}
	for _, group := range value.Groups {
		if _, ok := groupNames[group]; !ok || seen[group] {
			return value, errors.New("unsupported or duplicate group")
		}
		seen[group] = true
	}
	if len(seen) == 0 {
		return value, errors.New("empty group offer")
	}
	return value, nil
}

func readBounded(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	value, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(value)) > limit {
		return nil, errors.New("input exceeds limit")
	}
	return value, nil
}

type capabilityError struct{ reason string }

func (e *capabilityError) Error() string { return e.reason }

func setMSS(raw syscall.RawConn, mss *int) error {
	if mss == nil {
		return nil
	}
	var failure error
	err := raw.Control(func(fd uintptr) {
		failure = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, *mss)
	})
	if err != nil || failure != nil {
		return &capabilityError{"TCP MSS control unavailable"}
	}
	return nil
}

func tcpDialer(deadline time.Time, mss *int) *net.Dialer {
	dialer := &net.Dialer{Deadline: deadline, Control: func(_, _ string, raw syscall.RawConn) error { return setMSS(raw, mss) }}
	// MPTCP sockets reject TCP_MAXSEG; the pilot measures one TCP flow.
	dialer.SetMultipathTCP(false)
	return dialer
}

func tcpListener(address string, deadline time.Time, mss *int) (*net.TCPListener, error) {
	config := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error { return setMSS(raw, mss) }}
	config.SetMultipathTCP(false)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	bound, err := config.Listen(ctx, "tcp4", address)
	if err != nil {
		return nil, err
	}
	listener, ok := bound.(*net.TCPListener)
	if !ok {
		bound.Close()
		return nil, errors.New("listener is not TCP")
	}
	if err := listener.SetDeadline(deadline); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

func effectiveMSS(conn net.Conn) (int, error) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return 0, &capabilityError{"TCP observation unavailable"}
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return 0, &capabilityError{"TCP observation unavailable"}
	}
	value := 0
	var failure error
	err = raw.Control(func(fd uintptr) {
		value, failure = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG)
	})
	if err != nil || failure != nil {
		return 0, &capabilityError{"TCP MSS observation unavailable"}
	}
	return value, nil
}

type evidenceError struct{ reason string }

func (e *evidenceError) Error() string { return e.reason }

// Only cleartext ClientHello/ServerHello messages and plaintext alerts leave this
// transport observer. Encrypted records, tickets and traffic secrets never do.
type observedConn struct {
	net.Conn
	deadline   time.Time
	events     *events
	connection int
	wire       [2][]byte
	handshake  [2][]byte
	retained   int
}

// tls.Conn.Close may install a fresh write deadline. It must not extend this
// trial's original whole-connection budget while sending close_notify.
func (c *observedConn) boundedDeadline(value time.Time) time.Time {
	if value.IsZero() || value.After(c.deadline) {
		return c.deadline
	}
	return value
}
func (c *observedConn) SetDeadline(value time.Time) error {
	return c.Conn.SetDeadline(c.boundedDeadline(value))
}
func (c *observedConn) SetReadDeadline(value time.Time) error {
	return c.Conn.SetReadDeadline(c.boundedDeadline(value))
}
func (c *observedConn) SetWriteDeadline(value time.Time) error {
	return c.Conn.SetWriteDeadline(c.boundedDeadline(value))
}

func (c *observedConn) observe(data []byte, direction int) error {
	c.wire[direction] = append(c.wire[direction], data...)
	for len(c.wire[direction]) >= 5 {
		buffer := c.wire[direction]
		size := int(buffer[3])<<8 | int(buffer[4])
		if size > 18432 {
			return &evidenceError{"TLS record exceeds observation bound"}
		}
		if len(buffer) < size+5 {
			break
		}
		body := buffer[5 : size+5]
		label := "received"
		if direction == 1 {
			label = "sent"
		}
		if buffer[0] == 21 && len(body) == 2 {
			c.events.emit("alert", map[string]any{"connection": c.connection, "direction": label, "level": body[0], "description": body[1]})
		}
		if buffer[0] == 22 {
			c.handshake[direction] = append(c.handshake[direction], body...)
			if len(c.handshake[direction]) > 65536 {
				return &evidenceError{"handshake observation exceeds bound"}
			}
			for len(c.handshake[direction]) >= 4 {
				message := c.handshake[direction]
				length := int(message[1])<<16 | int(message[2])<<8 | int(message[3])
				if length > 65532 {
					return &evidenceError{"handshake message exceeds bound"}
				}
				if len(message) < length+4 {
					break
				}
				if message[0] == 1 || message[0] == 2 {
					c.retained += length + 4
					if c.retained > 131072 {
						return &evidenceError{"public transcript exceeds bound"}
					}
					c.events.emit("handshake_message", map[string]any{"connection": c.connection, "direction": label, "type": message[0], "hex": hex.EncodeToString(message[:length+4])})
				}
				c.handshake[direction] = message[length+4:]
			}
		}
		c.wire[direction] = buffer[size+5:]
	}
	return nil
}

func (c *observedConn) Read(data []byte) (int, error) {
	n, err := c.Conn.Read(data)
	if n > 0 {
		if observed := c.observe(data[:n], 0); observed != nil {
			return 0, observed
		}
	}
	return n, err
}
func (c *observedConn) Write(data []byte) (int, error) {
	n, err := c.Conn.Write(data)
	if n > 0 {
		if observed := c.observe(data[:n], 1); observed != nil {
			return n, observed
		}
	}
	return n, err
}

func failure(err error) (string, string) {
	var evidence *evidenceError
	var capability *capabilityError
	var hostname x509.HostnameError
	var authority x509.UnknownAuthorityError
	var certificate x509.CertificateInvalidError
	var timeout net.Error
	switch {
	case errors.As(err, &evidence):
		return "unknown", "evidence_limit"
	case errors.As(err, &capability):
		return "unknown", "required_capability_unavailable"
	case errors.As(err, &hostname):
		return "rejected", "hostname_mismatch"
	case errors.As(err, &authority):
		return "rejected", "unknown_ca"
	case errors.As(err, &certificate):
		return "rejected", "certificate_invalid"
	case errors.As(err, &timeout) && timeout.Timeout():
		return "timeout", "transport_timeout"
	default:
		return "rejected", "tls_rejected"
	}
}

func handshakeContent(connection int, conn *tls.Conn, config *tls.Config, role string, duration time.Duration, err error) map[string]any {
	value := map[string]any{"connection": connection, "outcome": "established", "reason": "ok", "tls": nil,
		"cipher": nil, "group_id": nil, "group_name": nil, "hrr": nil, "resumed": nil,
		"chain": "not_applicable", "name": "not_applicable", "authentication": nil, "certificate_sha256": nil,
		"duration_ms": float64(duration.Microseconds()) / 1000}
	if role == "client" {
		value["chain"], value["name"] = "unknown", "unknown"
	}
	if err != nil {
		outcome, reason := failure(err)
		value["outcome"], value["reason"] = outcome, reason
		if reason == "unknown_ca" || reason == "certificate_invalid" {
			value["chain"] = "rejected"
		}
		if reason == "hostname_mismatch" {
			value["name"] = "rejected"
		}
		return value
	}
	state := conn.ConnectionState()
	value["tls"] = tls.VersionName(state.Version)
	if state.Version == tls.VersionTLS13 {
		value["tls"] = "1.3"
	}
	value["cipher"] = tls.CipherSuiteName(state.CipherSuite)
	value["group_id"], value["group_name"] = state.CurveID, groupNames[state.CurveID]
	value["hrr"], value["resumed"] = state.HelloRetryRequest, state.DidResume
	var leaf *x509.Certificate
	if role == "client" {
		if len(state.VerifiedChains) > 0 && len(state.PeerCertificates) > 0 {
			value["chain"], value["name"] = "verified", "verified"
			leaf = state.PeerCertificates[0]
		}
	} else {
		leaf = config.Certificates[0].Leaf
	}
	if leaf != nil {
		digest := sha256.Sum256(leaf.Raw)
		value["certificate_sha256"] = hex.EncodeToString(digest[:])
		if key, ok := leaf.PublicKey.(*ecdsa.PublicKey); ok && key.Curve.Params().Name == "P-256" {
			value["authentication"] = "classical-ecdsa-p256"
		} else {
			value["authentication"] = "other"
		}
	}
	return value
}

func header(reader *bufio.Reader) ([]byte, error) {
	var result []byte
	for {
		line, err := reader.ReadSlice('\n')
		result = append(result, line...)
		if len(result) > headerLimit {
			return result, errors.New("HTTP header exceeds bound")
		}
		if err != nil {
			return result, err
		}
		if bytes.Equal(line, []byte("\r\n")) {
			return result, nil
		}
	}
}

func exchange(conn *tls.Conn, role string, payload []byte) (int, int, error) {
	reader := bufio.NewReaderSize(conn, headerLimit)
	if role == "server" {
		request, err := header(reader)
		if err != nil {
			return 0, len(request), err
		}
		if !bytes.HasPrefix(request, []byte("GET / HTTP/1.0\r\n")) {
			return 0, len(request), errors.New("HTTP request mismatch")
		}
		response := append([]byte(fmt.Sprintf("HTTP/1.0 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(payload))), payload...)
		n, err := conn.Write(response)
		if err == nil && n != len(response) {
			err = io.ErrShortWrite
		}
		return n, len(request), err
	}
	request := []byte("GET / HTTP/1.0\r\n\r\n")
	sent, err := conn.Write(request)
	if err != nil {
		return sent, 0, err
	}
	if sent != len(request) {
		return sent, 0, io.ErrShortWrite
	}
	response, err := header(reader)
	if err != nil {
		return sent, len(response), err
	}
	lines := strings.Split(string(response), "\r\n")
	if lines[0] != "HTTP/1.0 200 OK" {
		return sent, len(response), errors.New("HTTP status mismatch")
	}
	length := -1
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(name, "Content-Length") {
			if length != -1 {
				return sent, len(response), errors.New("duplicate content length")
			}
			length, err = strconv.Atoi(strings.TrimSpace(value))
			if err != nil || length < 0 || length > payloadLimit {
				return sent, len(response), errors.New("invalid content length")
			}
		}
	}
	if length != len(payload) {
		return sent, len(response), errors.New("payload length mismatch")
	}
	body, err := io.ReadAll(io.LimitReader(reader, int64(length)+1))
	if err != nil {
		return sent, len(response) + len(body), err
	}
	if !bytes.Equal(body, payload) {
		return sent, len(response) + len(body), errors.New("payload mismatch")
	}
	return sent, len(response) + len(body), nil
}

func execute(r request, e *events) int {
	payload, err := readBounded("/run/pilot/payload.txt", payloadLimit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fixture unavailable")
		return 2
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: r.Groups,
		SessionTicketsDisabled: true, ClientSessionCache: nil, ServerName: r.ServerName}
	if r.Role == "server" {
		certificate, err := tls.LoadX509KeyPair("/run/pilot/leaf.pem", "/run/pilot/leaf.key")
		if err != nil {
			fmt.Fprintln(os.Stderr, "server identity unavailable")
			return 2
		}
		certificate.Leaf, err = x509.ParseCertificate(certificate.Certificate[0])
		if err != nil {
			fmt.Fprintln(os.Stderr, "invalid leaf certificate")
			return 2
		}
		config.Certificates = []tls.Certificate{certificate}
	} else {
		ca, err := readBounded("/run/pilot/ca.pem", 65536)
		if err != nil {
			fmt.Fprintln(os.Stderr, "trust root unavailable")
			return 2
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(ca) {
			fmt.Fprintln(os.Stderr, "invalid trust root")
			return 2
		}
	}
	deadline := e.started.Add(time.Duration(r.DeadlineMS) * time.Millisecond)
	address := net.JoinHostPort(r.Host, strconv.Itoa(r.Port))
	var listener *net.TCPListener
	if r.Role == "server" {
		listener, err = tcpListener(address, deadline, r.MSS)
		if err != nil {
			fmt.Fprintln(os.Stderr, "listener failed")
			return 2
		}
		defer listener.Close()
		e.emit("ready", map[string]any{"address": r.Host, "port": r.Port})
	}
	exit := 0
	completed := 0
	for index := 0; index < r.Connections; index++ {
		var raw net.Conn
		transportStarted := time.Now()
		if r.Role == "server" {
			raw, err = listener.Accept()
		} else {
			raw, err = tcpDialer(deadline, r.MSS).Dial("tcp4", address)
		}
		if err != nil {
			outcome, reason := failure(err)
			e.emit("transport", map[string]any{"connection": index, "outcome": outcome, "reason": reason, "mss": nil, "duration_ms": float64(time.Since(transportStarted).Microseconds()) / 1000})
			e.emit("application", map[string]any{"connection": index, "outcome": "not_sent", "reason": "not_attempted", "bytes_sent": 0, "bytes_received": 0, "sha256": nil, "duration_ms": nil})
			exit = 1
			if reason == "required_capability_unavailable" || reason == "evidence_limit" {
				exit = 2
			}
			break
		}
		mss, controlError := effectiveMSS(raw)
		if controlError != nil {
			raw.Close()
			fmt.Fprintln(os.Stderr, controlError)
			return 2
		}
		e.emit("transport", map[string]any{"connection": index, "outcome": "established", "reason": "ok", "mss": mss, "duration_ms": float64(time.Since(transportStarted).Microseconds()) / 1000})
		if err = raw.SetDeadline(deadline); err != nil {
			raw.Close()
			return 2
		}
		observed := &observedConn{Conn: raw, events: e, connection: index, deadline: deadline}
		var conn *tls.Conn
		if r.Role == "server" {
			conn = tls.Server(observed, config)
		} else {
			conn = tls.Client(observed, config)
		}
		started := time.Now()
		err = conn.Handshake()
		e.emit("handshake", handshakeContent(index, conn, config, r.Role, time.Since(started), err))
		completed++
		if err != nil {
			e.emit("application", map[string]any{"connection": index, "outcome": "not_sent", "reason": "not_attempted", "bytes_sent": 0, "bytes_received": 0, "sha256": nil, "duration_ms": nil})
			exit = 1
			var evidence *evidenceError
			if errors.As(err, &evidence) {
				exit = 2
			}
		} else {
			started = time.Now()
			sent, received, applicationError := exchange(conn, r.Role, payload)
			outcome := "verified"
			applicationReason := "ok"
			var digest any
			if applicationError != nil {
				outcome = "mismatch"
				applicationReason = "application_mismatch"
				exit = 1
				var timeout net.Error
				if errors.As(applicationError, &timeout) && timeout.Timeout() {
					outcome = "unknown"
					applicationReason = "transport_timeout"
				}
				var evidence *evidenceError
				if errors.As(applicationError, &evidence) {
					outcome = "unknown"
					applicationReason = "evidence_limit"
					exit = 2
				}
			} else {
				sum := sha256.Sum256(payload)
				digest = hex.EncodeToString(sum[:])
			}
			e.emit("application", map[string]any{"connection": index, "outcome": outcome, "reason": applicationReason, "bytes_sent": sent, "bytes_received": received, "sha256": digest, "duration_ms": float64(time.Since(started).Microseconds()) / 1000})
		}
		conn.Close()
		if exit == 2 {
			break
		}
	}
	e.emit("terminal", map[string]any{"connections": completed, "exit": exit, "reason": "finished"})
	return exit
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "expected describe, serve or connect")
		os.Exit(2)
	}
	if os.Args[1] == "describe" {
		json.NewEncoder(os.Stdout).Encode(map[string]any{"schema": "quantum-net.tls-adapter-description/v1", "adapter": "go", "version": runtime.Version(), "tls": "TLS 1.3", "groups": []int{4588, 29, 23}, "initial_share_control": false, "group_observation": true, "hrr_observation": true, "godebug": os.Getenv("GODEBUG"), "session_tickets": false, "multipath_tcp": false})
		return
	}
	role := ""
	if os.Args[1] == "serve" {
		role = "server"
	}
	if os.Args[1] == "connect" {
		role = "client"
	}
	if role == "" {
		fmt.Fprintln(os.Stderr, "unknown adapter operation")
		os.Exit(2)
	}
	r, err := readRequest(role)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(2)
	}
	e := &events{request: r, started: time.Now(), encoder: json.NewEncoder(os.Stdout)}
	os.Exit(execute(r, e))
}
