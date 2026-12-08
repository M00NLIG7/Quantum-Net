package main

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"time"
)

func finishClient(w *wire, secret, hello, response, payload []byte) error {
	s, err := newTraffic(w.suite, hello, response, secret)
	if err != nil {
		return err
	}
	body, err := w.receive(3)
	if err != nil {
		return err
	}
	if _, err = s.open(2, 3, body); err != nil {
		return err
	}
	body, err = s.seal(1, 4, nil)
	if err != nil {
		return err
	}
	if err = w.send(4, body); err != nil {
		return err
	}
	body, err = s.seal(1, 5, payload)
	if err != nil {
		return err
	}
	if err = w.send(5, body); err != nil {
		return err
	}
	body, err = w.receive(6)
	if err != nil {
		return err
	}
	receipt, err := s.open(2, 6, body)
	if err != nil {
		return err
	}
	expected := sha256.Sum256(payload)
	if !hmac.Equal(receipt, expected[:]) {
		return errors.New("receipt does not match payload")
	}
	if !time.Now().Before(w.deadline) {
		return errDeadline
	}
	if w.failed || w.step != 7 {
		return errors.New("incomplete exchange")
	}
	return nil
}

func exchangeClient(w *wire, payload []byte) error {
	var hello, response, secret []byte
	started := time.Now()
	if w.suite == 1 {
		key, err := mlkem.GenerateKey768()
		if err != nil {
			return err
		}
		hello = key.EncapsulationKey().Bytes()
		w.record.Timings["keygen"] += time.Since(started).Nanoseconds()
		if err = w.send(1, hello); err != nil {
			return err
		}
		response, err = w.receive(2)
		if err != nil {
			return err
		}
		started = time.Now()
		secret, err = key.Decapsulate(response)
		w.record.Timings["decapsulation"] += time.Since(started).Nanoseconds()
		if err != nil {
			return err
		}
	} else {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		hello = key.PublicKey().Bytes()
		w.record.Timings["keygen"] += time.Since(started).Nanoseconds()
		if err = w.send(1, hello); err != nil {
			return err
		}
		response, err = w.receive(2)
		if err != nil {
			return err
		}
		started = time.Now()
		peer, err := ecdh.X25519().NewPublicKey(response)
		if err != nil {
			return err
		}
		secret, err = key.ECDH(peer)
		w.record.Timings["decapsulation"] += time.Since(started).Nanoseconds()
		if err != nil {
			return err
		}
	}
	return finishClient(w, secret, hello, response, payload)
}

func exchangeServer(w *wire) error {
	hello, err := w.receive(1)
	if err != nil {
		return err
	}
	var response, secret []byte
	started := time.Now()
	if w.suite == 1 {
		key, err := mlkem.NewEncapsulationKey768(hello)
		if err != nil {
			return err
		}
		secret, response = key.Encapsulate()
		w.record.Timings["encapsulation"] += time.Since(started).Nanoseconds()
	} else {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		response = key.PublicKey().Bytes()
		w.record.Timings["keygen"] += time.Since(started).Nanoseconds()
		started = time.Now()
		peer, err := ecdh.X25519().NewPublicKey(hello)
		if err != nil {
			return err
		}
		secret, err = key.ECDH(peer)
		w.record.Timings["encapsulation"] += time.Since(started).Nanoseconds()
		if err != nil {
			return err
		}
	}
	if err = w.send(2, response); err != nil {
		return err
	}
	s, err := newTraffic(w.suite, hello, response, secret)
	if err != nil {
		return err
	}
	body, err := s.seal(2, 3, nil)
	if err != nil {
		return err
	}
	if err = w.send(3, body); err != nil {
		return err
	}
	body, err = w.receive(4)
	if err != nil {
		return err
	}
	if _, err = s.open(1, 4, body); err != nil {
		return err
	}
	body, err = w.receive(5)
	if err != nil {
		return err
	}
	payload, err := s.open(1, 5, body)
	if err != nil {
		return err
	}
	w.record.PayloadBytes = len(payload)
	digest := sha256.Sum256(payload)
	body, err = s.seal(2, 6, digest[:])
	if err != nil {
		return err
	}
	if err = w.send(6, body); err != nil {
		return err
	}
	if !time.Now().Before(w.deadline) {
		return errDeadline
	}
	if w.failed || w.step != 7 {
		return errors.New("incomplete exchange")
	}
	return nil
}

func signMessage(message []byte, r *record) ([]byte, []byte, error) {
	encoded, err := frame(3, 8, message)
	if err != nil {
		return nil, nil, err
	}
	started := time.Now()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	r.Timings["keygen"] += time.Since(started).Nanoseconds()
	started = time.Now()
	sig, err := sk.Sign(rand.Reader, encoded, nil)
	r.Timings["sign"] += time.Since(started).Nanoseconds()
	if err != nil {
		return nil, nil, err
	}
	framed, err := frame(3, 7, sig)
	return sk.PublicKey().Bytes(), framed, err
}

func verifyMessage(message, sigFrame, trusted []byte, r *record) error {
	if len(trusted) != mldsa.MLDSA65().PublicKeySize() || len(sigFrame) < 12 {
		return errors.New("invalid trusted key or signature length")
	}
	suite, kind, size, err := parseHeader(sigFrame[:12])
	if err != nil {
		return err
	}
	if suite != 3 || kind != 7 || len(sigFrame) != 12+size {
		return errors.New("invalid detached signature frame")
	}
	encoded, err := frame(3, 8, message)
	if err != nil {
		return err
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), trusted)
	if err != nil {
		return err
	}
	started := time.Now()
	err = mldsa.Verify(key, encoded, sigFrame[12:], nil)
	r.Timings["verify"] += time.Since(started).Nanoseconds()
	if err != nil {
		return errors.New("signature verification failed")
	}
	return nil
}
