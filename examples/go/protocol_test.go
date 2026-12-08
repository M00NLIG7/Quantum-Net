package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"
)

// The research profile requires independently sourced expected values, not self-roundtrips alone.
func TestIndependentVectors(t *testing.T) {
	raw, err := os.ReadFile("../../fixtures/independent.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		MLKEM []struct {
			Test struct{ Seed, EK, C, K string }
		}
		MLDSA []struct {
			PublicKey string
			Test      struct{ Msg, Sig, Result string }
		}
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	decode := func(text string) []byte {
		result, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	for _, row := range vectors.MLKEM {
		key, err := mlkem.NewDecapsulationKey768(decode(row.Test.Seed))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(key.EncapsulationKey().Bytes(), decode(row.Test.EK)) {
			t.Fatal("reference public key mismatch")
		}
		secret, err := key.Decapsulate(decode(row.Test.C))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(secret, decode(row.Test.K)) {
			t.Fatal("reference shared secret mismatch")
		}
	}
	for _, row := range vectors.MLDSA {
		key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), decode(row.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		valid := mldsa.Verify(key, decode(row.Test.Msg), decode(row.Test.Sig), nil) == nil
		if valid != (row.Test.Result == "valid") {
			t.Fatal("reference signature verdict mismatch")
		}
	}
}

// The approved bounded envelope rejects all unknown versions and suites before body allocation.
func TestFrameDomain(t *testing.T) {
	h, err := header(1, 1, 1184)
	if err != nil {
		t.Fatal(err)
	}
	for version := 0; version < 256; version++ {
		h[4] = byte(version)
		suite, kind, size, err := parseHeader(h)
		if version == 1 {
			if err != nil || suite != 1 || kind != 1 || size != 1184 {
				t.Fatal("valid header rejected")
			}
		} else if err == nil {
			t.Fatal("unknown version accepted")
		}
	}
	for suite := 0; suite < 65536; suite++ {
		if suite != 1 && suite != 2 && suite != 3 && validLength(uint16(suite), 1, 1184) {
			t.Fatal("unknown suite accepted")
		}
	}
	for _, size := range []int{0, 15, maxPayload + 17} {
		if _, err := header(1, 5, size); err == nil {
			t.Fatal("unbounded body accepted")
		}
	}
	for _, size := range []int{16, maxPayload + 16} {
		if _, err := header(1, 5, size); err != nil {
			t.Fatal("valid application bound rejected")
		}
	}
}

// A failed authenticated confirmation must not expose plaintext or permit reuse of its nonce.
func TestTrafficAuthenticationAndNonceReuse(t *testing.T) {
	key, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	secret, response := key.EncapsulationKey().Encapsulate()
	hello := key.EncapsulationKey().Bytes()
	sender, err := newTraffic(1, hello, response, secret)
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := newTraffic(1, hello, response, secret)
	if err != nil {
		t.Fatal(err)
	}
	body, err := sender.seal(2, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	body[0] ^= 1
	plaintext, err := receiver.open(2, 3, body)
	if err == nil || len(plaintext) != 0 {
		t.Fatal("bad confirmation exposed plaintext")
	}
	if _, err := receiver.open(2, 3, body); err == nil {
		t.Fatal("failed state reused")
	}
	if _, err := sender.seal(2, 3, nil); err == nil {
		t.Fatal("confirmation nonce reused")
	}
}

// docs/protocol.md fixes message ownership; all byte-sized message tags are included.
func TestBoundedExchangeTransitions(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	clientSends := []bool{true, false, false, true, true, false}
	for _, client := range []bool{false, true} {
		for step := 0; step <= 7; step++ {
			for kind := 0; kind <= 255; kind++ {
				for _, sending := range []bool{false, true} {
					for _, failed := range []bool{false, true} {
						allowed := !failed && kind >= 1 && kind <= 6 && step == kind && sending == (clientSends[kind-1] == client)
						w := wire{conn: left, client: client, step: byte(step), failed: failed, deadline: time.Now().Add(time.Minute)}
						err := w.check(byte(kind), sending)
						if (err == nil) != allowed || w.failed != !allowed {
							t.Fatalf("transition %v/%d/%d/%v/%v: %v", client, step, kind, sending, failed, err)
						}
					}
				}
			}
		}
	}
}

// Each direction has two encrypted messages, with no legal third use or repeated message.
func TestBoundedEncryptedMessageSequences(t *testing.T) {
	key, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	secret, response := key.EncapsulationKey().Encapsulate()
	hello := key.EncapsulationKey().Bytes()
	payload, err := os.ReadFile("../../fixtures/payload.txt")
	if err != nil {
		t.Fatal(err)
	}
	receipt := sha256.Sum256(payload)
	body := func(kind byte) []byte {
		if kind == 5 {
			return payload
		}
		if kind == 6 {
			return receipt[:]
		}
		return nil
	}
	for index, sequence := range [][2]byte{{4, 5}, {3, 6}} {
		for prefix := 0; prefix <= 2; prefix++ {
			for candidate := 0; candidate <= 255; candidate++ {
				traffic, err := newTraffic(1, hello, response, secret)
				if err != nil {
					t.Fatal(err)
				}
				direction := index + 1
				for _, kind := range sequence[:prefix] {
					if _, err := traffic.seal(direction, kind, body(kind)); err != nil {
						t.Fatal(err)
					}
				}
				allowed := prefix < 2 && byte(candidate) == sequence[prefix]
				_, err = traffic.seal(direction, byte(candidate), body(byte(candidate)))
				if (err == nil) != allowed {
					t.Fatalf("direction %d prefix %d tag %d: %v", direction, prefix, candidate, err)
				}
			}
		}
	}
}
