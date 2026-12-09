package main

import (
	"net"
	"syscall"
	"testing"
	"time"
)

// The pilot's bounded MSS profile applies to one TCP flow, not MPTCP subflows.
func TestSingleTCPTransportAndMSS(t *testing.T) {
	mss := 512
	for _, requested := range []*int{nil, &mss} {
		deadline := time.Now().Add(2 * time.Second)
		listener, err := tcpListener("127.0.0.1:0", deadline, requested)
		if err != nil {
			t.Fatal(err)
		}
		client, err := tcpDialer(deadline, requested).Dial("tcp4", listener.Addr().String())
		if err != nil {
			listener.Close()
			t.Fatal(err)
		}
		server, err := listener.AcceptTCP()
		listener.Close()
		if err != nil {
			client.Close()
			t.Fatal(err)
		}
		for _, conn := range []net.Conn{client, server} {
			raw, err := conn.(*net.TCPConn).SyscallConn()
			if err != nil {
				client.Close()
				server.Close()
				t.Fatal(err)
			}
			protocol := 0
			var readError error
			err = raw.Control(func(fd uintptr) {
				protocol, readError = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_PROTOCOL)
			})
			if err != nil || readError != nil || protocol != syscall.IPPROTO_TCP {
				t.Errorf("expected TCP: protocol=%d control=%v read=%v", protocol, err, readError)
			}
			if requested != nil {
				actual, err := effectiveMSS(conn)
				if err != nil || actual < 1 || actual > *requested {
					t.Errorf("MSS outside requested bound: actual=%d error=%v", actual, err)
				}
			}
		}
		client.Close()
		server.Close()
	}
}
