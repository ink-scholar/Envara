// Package channel is the distro-side (agent) end of the Envara WSL channel:
// local Unix-socket connections multiplexed over the agent's stdin/stdout,
// which belong to the wsl.exe process the Envara main process spawned.
//
// The wire format, limits and rules are those of electron/wsl-channel.mjs;
// keep the two in step. The agent only ever names a service; the host decides
// where a service leads. Any frame outside the contract ends the channel.
package channel

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sync"
)

const (
	Version       = "envara-wsl-channel/1"
	HeaderBytes   = 9
	MaxPayload    = 65536
	InitialWindow = 262144
	maxWindow     = 16 * 1024 * 1024
	creditBatch   = 16384
)

const (
	frameHello byte = iota + 1
	frameOpen
	frameAccept
	frameReject
	frameData
	frameCredit
	frameFin
	frameReset
)

var (
	serviceName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	reasonText  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// ProtocolError is a frame outside the contract; the channel is over.
type ProtocolError struct{ Reason string }

func (e *ProtocolError) Error() string { return "wsl channel: " + e.Reason }

func protocol(reason string) error { return &ProtocolError{Reason: reason} }

type frame struct {
	kind    byte
	stream  uint32
	payload []byte
}

func readFrame(r *bufio.Reader) (frame, error) {
	var header [HeaderBytes]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return frame{}, err
	}
	f := frame{kind: header[0], stream: binary.BigEndian.Uint32(header[1:5])}
	length := binary.BigEndian.Uint32(header[5:9])
	if f.kind < frameHello || f.kind > frameReset {
		return frame{}, protocol("frame-type")
	}
	if length > MaxPayload {
		return frame{}, protocol("frame-too-large")
	}
	f.payload = make([]byte, length)
	if _, err := io.ReadFull(r, f.payload); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return frame{}, err
	}
	return f, nil
}

// Agent multiplexes local connections over one byte pipe.
type Agent struct {
	in         *bufio.Reader
	out        io.Writer
	outMu      sync.Mutex
	mu         sync.Mutex
	streams    map[uint32]*stream
	next       uint32
	maxStreams int
	closed     bool
	done       chan struct{}
	err        error
}

type stream struct {
	agent      *Agent
	id         uint32
	conn       net.Conn
	cond       *sync.Cond // guarded by agent.mu
	accepted   bool
	gone       bool
	sendCredit int
	recvAvail  int
	queue      [][]byte
	remoteFin  bool
	localFin   bool
	unacked    int
}

// New starts the agent: it sends HELLO immediately and serves frames from in
// until in ends (Wait returns nil) or a frame breaks the contract.
func New(in io.Reader, out io.Writer, maxStreams int) *Agent {
	a := &Agent{in: bufio.NewReaderSize(in, 2*MaxPayload), out: out, streams: map[uint32]*stream{},
		next: 1, maxStreams: maxStreams, done: make(chan struct{})}
	a.send(frameHello, 0, []byte(Version))
	go a.readLoop()
	return a
}

// Done is closed when the channel has ended; Err tells why (nil: input ended).
func (a *Agent) Done() <-chan struct{} { return a.done }
func (a *Agent) Err() error            { <-a.done; return a.err }

func (a *Agent) send(kind byte, id uint32, payload []byte) {
	buf := make([]byte, HeaderBytes+len(payload))
	buf[0] = kind
	binary.BigEndian.PutUint32(buf[1:5], id)
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(payload)))
	copy(buf[HeaderBytes:], payload)
	a.outMu.Lock()
	_, err := a.out.Write(buf)
	a.outMu.Unlock()
	if err != nil {
		a.fail(fmt.Errorf("wsl channel: output: %w", err))
	}
}

func (a *Agent) fail(err error) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed, a.err = true, err
	streams := a.streams
	a.streams = map[uint32]*stream{}
	for _, s := range streams {
		s.gone = true
		s.cond.Broadcast()
	}
	a.mu.Unlock()
	for _, s := range streams {
		s.conn.Close()
	}
	close(a.done)
}

// Close ends the channel and every stream.
func (a *Agent) Close() { a.fail(nil) }

// Open carries one local connection to service. It returns false (and closes
// conn) when the channel is over or at its stream limit.
func (a *Agent) Open(service string, conn net.Conn) bool {
	if !serviceName.MatchString(service) {
		conn.Close()
		return false
	}
	a.mu.Lock()
	if a.closed || len(a.streams) >= a.maxStreams || a.next > 0xfffffffd {
		a.mu.Unlock()
		conn.Close()
		return false
	}
	s := &stream{agent: a, id: a.next, conn: conn, sendCredit: InitialWindow, recvAvail: InitialWindow}
	s.cond = sync.NewCond(&a.mu)
	a.next += 2
	a.streams[s.id] = s
	a.mu.Unlock()
	a.send(frameOpen, s.id, []byte(service))
	go s.readLocal()
	go s.writeLocal()
	return true
}

// remove drops s; with reset it also tells the host. Caller must not hold mu.
func (s *stream) remove(reset bool) {
	a := s.agent
	a.mu.Lock()
	if a.streams[s.id] != s {
		a.mu.Unlock()
		return
	}
	delete(a.streams, s.id)
	s.gone = true
	s.cond.Broadcast()
	a.mu.Unlock()
	if reset {
		a.send(frameReset, s.id, nil)
	}
	s.conn.Close()
}

func (s *stream) finishIfDone() {
	a := s.agent
	a.mu.Lock()
	done := s.localFin && s.remoteFin && len(s.queue) == 0 && a.streams[s.id] == s
	if done {
		delete(a.streams, s.id)
		s.gone = true
		s.cond.Broadcast()
	}
	a.mu.Unlock()
	if done {
		s.conn.Close()
	}
}

// readLocal: local connection -> DATA, never beyond the host's credit.
func (s *stream) readLocal() {
	a := s.agent
	buf := make([]byte, MaxPayload)
	for {
		a.mu.Lock()
		for !s.gone && (!s.accepted || s.sendCredit == 0) {
			s.cond.Wait()
		}
		if s.gone {
			a.mu.Unlock()
			return
		}
		limit := min(s.sendCredit, MaxPayload)
		a.mu.Unlock()
		n, err := s.conn.Read(buf[:limit])
		if n > 0 {
			a.mu.Lock()
			if s.gone {
				a.mu.Unlock()
				return
			}
			s.sendCredit -= n
			a.mu.Unlock()
			a.send(frameData, s.id, buf[:n])
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				a.mu.Lock()
				alive := !s.gone
				s.localFin = alive
				a.mu.Unlock()
				if alive {
					a.send(frameFin, s.id, nil)
					s.finishIfDone()
				}
				return
			}
			s.remove(true)
			return
		}
	}
}

// writeLocal: queued DATA -> local connection; credit returns once written.
func (s *stream) writeLocal() {
	a := s.agent
	for {
		a.mu.Lock()
		for !s.gone && len(s.queue) == 0 && !s.remoteFin {
			s.cond.Wait()
		}
		if s.gone {
			a.mu.Unlock()
			return
		}
		if len(s.queue) == 0 { // remote FIN and everything delivered
			a.mu.Unlock()
			if cw, ok := s.conn.(interface{ CloseWrite() error }); ok {
				cw.CloseWrite()
			}
			s.finishIfDone()
			return
		}
		chunk := s.queue[0]
		s.queue = s.queue[1:]
		a.mu.Unlock()
		if _, err := s.conn.Write(chunk); err != nil {
			s.remove(true)
			return
		}
		a.mu.Lock()
		if s.gone {
			a.mu.Unlock()
			return
		}
		s.unacked += len(chunk)
		grant := 0
		if s.unacked >= creditBatch || len(s.queue) == 0 {
			grant, s.unacked = s.unacked, 0
			s.recvAvail += grant
		}
		a.mu.Unlock()
		if grant > 0 {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(grant))
			a.send(frameCredit, s.id, b[:])
		}
	}
}

func (a *Agent) readLoop() {
	f, err := readFrame(a.in)
	if err == nil && (f.kind != frameHello || f.stream != 0 || string(f.payload) != Version) {
		err = protocol("hello-invalid")
	}
	for err == nil {
		if f, err = readFrame(a.in); err == nil {
			err = a.dispatch(f)
		}
	}
	if errors.Is(err, io.EOF) {
		err = nil
	}
	a.fail(err)
}

func (a *Agent) dispatch(f frame) error {
	if f.kind == frameHello || f.stream == 0 {
		return protocol("frame-unexpected")
	}
	a.mu.Lock()
	s := a.streams[f.stream]
	if s == nil { // already gone here: its late frames are dropped; OPEN is never valid from the host
		a.mu.Unlock()
		if f.kind == frameOpen {
			return protocol("open-invalid")
		}
		return nil
	}
	defer a.mu.Unlock()
	switch f.kind {
	case frameOpen:
		return protocol("open-invalid")
	case frameAccept:
		if s.accepted || len(f.payload) != 0 {
			return protocol("accept-invalid")
		}
		s.accepted = true
	case frameReject:
		if s.accepted || !reasonText.Match(f.payload) {
			return protocol("reject-invalid")
		}
		delete(a.streams, s.id)
		s.gone = true
		go s.conn.Close()
	case frameData:
		if !s.accepted || s.remoteFin {
			return protocol("data-invalid")
		}
		if len(f.payload) == 0 || len(f.payload) > s.recvAvail {
			return protocol("credit-exceeded")
		}
		s.recvAvail -= len(f.payload)
		s.queue = append(s.queue, f.payload)
	case frameCredit:
		if !s.accepted || len(f.payload) != 4 {
			return protocol("credit-invalid")
		}
		n := int(binary.BigEndian.Uint32(f.payload))
		if n == 0 || s.sendCredit+n > maxWindow {
			return protocol("credit-invalid")
		}
		s.sendCredit += n
	case frameFin:
		if !s.accepted || s.remoteFin || len(f.payload) != 0 {
			return protocol("fin-invalid")
		}
		s.remoteFin = true
	case frameReset:
		if len(f.payload) != 0 {
			return protocol("reset-invalid")
		}
		delete(a.streams, s.id)
		s.gone = true
		go s.conn.Close()
	}
	s.cond.Broadcast()
	return nil
}
