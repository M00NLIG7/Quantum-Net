package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

const maxPayload = 1 << 20
const domain = "Quantum-Net/v1/"

func validLength(suite uint16, kind byte, size uint32) bool {
	if suite == 1 || suite == 2 {
		switch kind {
		case 1:
			if suite == 1 {
				return size == 1184
			}
			return size == 32
		case 2:
			if suite == 1 {
				return size == 1088
			}
			return size == 32
		case 3, 4:
			return size == 16
		case 5:
			return size >= 16 && size <= maxPayload+16
		case 6:
			return size == 48
		}
	}
	if suite == 3 {
		if kind == 7 {
			return size == 3309
		}
		if kind == 8 {
			return size <= maxPayload
		}
	}
	return false
}

func header(suite uint16, kind byte, size int) ([]byte, error) {
	if size < 0 || size > maxPayload+16 || !validLength(suite, kind, uint32(size)) {
		return nil, errors.New("invalid frame type, suite or size")
	}
	b := make([]byte, 12)
	copy(b, "QNET")
	b[4], b[5] = 1, kind
	binary.BigEndian.PutUint16(b[6:8], suite)
	binary.BigEndian.PutUint32(b[8:], uint32(size))
	return b, nil
}

func parseHeader(b []byte) (uint16, byte, int, error) {
	if len(b) != 12 || string(b[:4]) != "QNET" || b[4] != 1 {
		return 0, 0, 0, errors.New("unknown wire format or version")
	}
	suite, kind, size := binary.BigEndian.Uint16(b[6:8]), b[5], binary.BigEndian.Uint32(b[8:])
	if !validLength(suite, kind, size) {
		return 0, 0, 0, errors.New("invalid algorithm, message type or length")
	}
	return suite, kind, int(size), nil
}

func frame(suite uint16, kind byte, body []byte) ([]byte, error) {
	h, err := header(suite, kind, len(body))
	if err != nil {
		return nil, err
	}
	return append(h, body...), nil
}

type wire struct {
	conn     net.Conn
	suite    uint16
	client   bool
	step     byte
	failed   bool
	deadline time.Time
	record   *record
}

func (w *wire) check(kind byte, sending bool) error {
	clientSends := kind == 1 || kind == 4 || kind == 5
	if w.failed || w.step != kind || kind < 1 || kind > 6 || sending != (clientSends == w.client) {
		w.failed = true
		return errors.New("illegal exchange transition")
	}
	if !time.Now().Before(w.deadline) {
		w.failed = true
		return errDeadline
	}
	return w.conn.SetDeadline(w.deadline)
}

func (w *wire) send(kind byte, body []byte) (err error) {
	started := time.Now()
	defer func() {
		w.record.Timings["transport"] += time.Since(started).Nanoseconds()
		if err != nil {
			w.failed = true
		}
	}()
	if err = w.check(kind, true); err != nil {
		return
	}
	var data []byte
	data, err = frame(w.suite, kind, body)
	if err != nil {
		return
	}
	for len(data) > 0 {
		var n int
		n, err = w.conn.Write(data)
		w.record.WireBytes += n
		if err != nil {
			return
		}
		if n == 0 {
			return io.ErrNoProgress
		}
		data = data[n:]
	}
	if !time.Now().Before(w.deadline) {
		return errDeadline
	}
	w.step++
	return nil
}

func (w *wire) receive(kind byte) (body []byte, err error) {
	started := time.Now()
	defer func() {
		w.record.Timings["transport"] += time.Since(started).Nanoseconds()
		if err != nil {
			w.failed = true
		}
	}()
	if err = w.check(kind, false); err != nil {
		return
	}
	h := make([]byte, 12)
	var n int
	n, err = io.ReadFull(w.conn, h)
	w.record.WireBytes += n
	if err != nil {
		return
	}
	var suite uint16
	var actual byte
	var size int
	suite, actual, size, err = parseHeader(h)
	if err != nil {
		return
	}
	if suite != w.suite || actual != kind {
		return nil, errors.New("unexpected algorithm or message order")
	}
	body = make([]byte, size)
	n, err = io.ReadFull(w.conn, body)
	w.record.WireBytes += n
	if err != nil {
		return nil, err
	}
	if !time.Now().Before(w.deadline) {
		return nil, errDeadline
	}
	w.step++
	return body, nil
}

type traffic struct {
	suite      uint16
	transcript [32]byte
	keys       [2]cipher.AEAD
	counters   [2]uint64
	failed     bool
}

func newTraffic(suite uint16, hello, response, secret []byte) (*traffic, error) {
	a, err := frame(suite, 1, hello)
	if err != nil {
		return nil, err
	}
	b, err := frame(suite, 2, response)
	if err != nil {
		return nil, err
	}
	state := &traffic{suite: suite, transcript: sha256.Sum256(append(a, b...))}
	for i, label := range []string{"client", "server"} {
		key, err := hkdf.Key(sha256.New, secret, state.transcript[:], domain+label, 32)
		if err != nil {
			return nil, err
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		state.keys[i], err = cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
	}
	return state, nil
}

func (s *traffic) parameters(direction int, kind byte, size int) ([]byte, []byte, error) {
	if s.failed || direction < 1 || direction > 2 {
		return nil, nil, errors.New("failed traffic or invalid direction")
	}
	i := direction - 1
	expected := [2][2]byte{{4, 5}, {3, 6}}
	counter := s.counters[i]
	if counter >= 2 || expected[i][counter] != kind {
		s.failed = true
		return nil, nil, errors.New("nonce reuse or illegal encrypted message order")
	}
	h, err := header(s.suite, kind, size)
	if err != nil {
		s.failed = true
		return nil, nil, err
	}
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint32(nonce, uint32(direction))
	binary.BigEndian.PutUint64(nonce[4:], counter)
	aad := append([]byte(domain), s.transcript[:]...)
	aad = append(aad, h...)
	s.counters[i]++
	return nonce, aad, nil
}

func (s *traffic) seal(direction int, kind byte, plaintext []byte) ([]byte, error) {
	nonce, aad, err := s.parameters(direction, kind, len(plaintext)+16)
	if err != nil {
		return nil, err
	}
	return s.keys[direction-1].Seal(nil, nonce, plaintext, aad), nil
}

func (s *traffic) open(direction int, kind byte, body []byte) ([]byte, error) {
	nonce, aad, err := s.parameters(direction, kind, len(body))
	if err != nil {
		return nil, err
	}
	plaintext, err := s.keys[direction-1].Open(nil, nonce, body, aad)
	if err != nil {
		s.failed = true
		return nil, err
	}
	return plaintext, nil
}
