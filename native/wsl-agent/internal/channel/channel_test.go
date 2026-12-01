package channel

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// rawHost is the test's host end: it reads the agent's frames and writes raw ones.
type rawHost struct {
	t      *testing.T
	toA    *io.PipeWriter
	frames chan frame
	agent  *Agent
}

func newRawHost(t *testing.T) *rawHost {
	aIn, toA := io.Pipe()
	fromA, aOut := io.Pipe()
	h := &rawHost{t: t, toA: toA, frames: make(chan frame, 1024)}
	go func() {
		r := bufio.NewReader(fromA)
		for {
			f, err := readFrame(r)
			if err != nil {
				close(h.frames)
				return
			}
			h.frames <- f
		}
	}()
	h.agent = New(aIn, aOut, 4) // io.Pipe is unbuffered: the reader must already run
	t.Cleanup(func() { h.agent.Close(); toA.Close(); fromA.Close() })
	return h
}

func (h *rawHost) write(kind byte, id uint32, payload []byte) {
	buf := make([]byte, HeaderBytes+len(payload))
	buf[0] = kind
	binary.BigEndian.PutUint32(buf[1:5], id)
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(payload)))
	copy(buf[HeaderBytes:], payload)
	if _, err := h.toA.Write(buf); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		h.t.Logf("write: %v", err)
	}
}

func (h *rawHost) next(kind byte) frame {
	h.t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case f, ok := <-h.frames:
			if !ok {
				h.t.Fatalf("channel ended waiting for frame %d", kind)
			}
			if f.kind == kind {
				return f
			}
		case <-timeout:
			h.t.Fatalf("no frame %d", kind)
		}
	}
}

func (h *rawHost) ended(reason string) {
	h.t.Helper()
	select {
	case <-h.agent.Done():
	case <-time.After(5 * time.Second):
		h.t.Fatal("agent did not end")
	}
	var pe *ProtocolError
	if reason == "" {
		if err := h.agent.Err(); err != nil {
			h.t.Fatalf("want clean end, got %v", err)
		}
		return
	}
	if !errors.As(h.agent.Err(), &pe) || pe.Reason != reason {
		h.t.Fatalf("want %q, got %v", reason, h.agent.Err())
	}
}

func TestHelloFirst(t *testing.T) {
	h := newRawHost(t)
	if f := h.next(frameHello); string(f.payload) != Version || f.stream != 0 {
		t.Fatalf("bad hello %+v", f)
	}
	h.write(frameHello, 0, []byte("envara-wsl-channel/2"))
	h.ended("hello-invalid")
}

func TestInputEndIsClean(t *testing.T) {
	h := newRawHost(t)
	h.next(frameHello)
	h.write(frameHello, 0, []byte(Version))
	time.Sleep(20 * time.Millisecond)
	h.toA.Close()
	h.ended("")
}

// A host that echoes each stream back and grants credit as it goes.
func TestEchoWithCreditAndFin(t *testing.T) {
	h := newRawHost(t)
	h.next(frameHello)
	h.write(frameHello, 0, []byte(Version))
	local, remote := net.Pipe()
	if !h.agent.Open("echo", remote) {
		t.Fatal("open refused")
	}
	open := h.next(frameOpen)
	if open.stream != 1 || string(open.payload) != "echo" {
		t.Fatalf("bad open %+v", open)
	}
	h.write(frameAccept, 1, nil)
	data := make([]byte, 1<<20)
	rand.Read(data)
	go func() { local.Write(data); local.(interface{ Close() error }).Close() }()
	var got bytes.Buffer
	for got.Len() < len(data) {
		f := h.next(frameData)
		got.Write(f.payload)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(len(f.payload)))
		h.write(frameCredit, 1, b[:]) // more than one window in total: credit is required
	}
	if !bytes.Equal(got.Bytes(), data) {
		t.Fatal("data differs")
	}
}

func TestOutOfContractFramesEndTheChannel(t *testing.T) {
	cases := []struct {
		name   string
		frames func(h *rawHost)
		reason string
	}{
		{"open from host", func(h *rawHost) { h.write(frameOpen, 2, []byte("x")) }, "open-invalid"},
		{"data before accept", func(h *rawHost) { h.write(frameData, 1, []byte("x")) }, "data-invalid"},
		{"data beyond window", func(h *rawHost) {
			h.write(frameAccept, 1, nil)
			for i := 0; i <= InitialWindow/MaxPayload; i++ {
				h.write(frameData, 1, make([]byte, MaxPayload))
				time.Sleep(2 * time.Millisecond)
			}
		}, "credit-exceeded"},
		{"credit overflow", func(h *rawHost) {
			h.write(frameAccept, 1, nil)
			time.Sleep(5 * time.Millisecond)
			h.write(frameCredit, 1, []byte{0xff, 0xff, 0xff, 0xff})
		}, "credit-invalid"},
		{"second hello", func(h *rawHost) { h.write(frameHello, 0, []byte(Version)) }, "frame-unexpected"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newRawHost(t)
			h.next(frameHello)
			h.write(frameHello, 0, []byte(Version))
			_, remote := net.Pipe()
			h.agent.Open("svc", remote)
			h.next(frameOpen)
			c.frames(h)
			h.ended(c.reason)
		})
	}
}

func TestRejectAndResetCloseOnlyThatStream(t *testing.T) {
	h := newRawHost(t)
	h.next(frameHello)
	h.write(frameHello, 0, []byte(Version))
	l1, r1 := net.Pipe()
	l2, r2 := net.Pipe()
	h.agent.Open("a", r1)
	h.agent.Open("b", r2)
	h.next(frameOpen)
	h.next(frameOpen)
	h.write(frameReject, 1, []byte("unknown-service"))
	h.write(frameAccept, 3, nil)
	l1.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := l1.Read(make([]byte, 1)); err == nil {
		t.Fatal("rejected stream still open")
	}
	h.write(frameReset, 3, nil)
	l2.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := l2.Read(make([]byte, 1)); err == nil {
		t.Fatal("reset stream still open")
	}
	select {
	case <-h.agent.Done():
		t.Fatal("channel ended")
	default:
	}
}
