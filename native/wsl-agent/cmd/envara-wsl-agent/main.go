// envara-wsl-agent runs inside the Envara WSL distro.
//
// Serve mode (no subcommand) runs under the wsl.exe process that the Envara
// main process spawned. Its stdin/stdout are the channel; each
// -service NAME=PATH becomes a Unix socket (mode 0600, owned by root unless
// -owner NAME=UID hands it to that uid) whose connections are carried to the
// host as that service. It exits when stdin ends, on a SIGTERM, or on the
// first frame outside the contract, removing its sockets.
//
// Connect mode (`envara-wsl-agent connect SOCKET`) is what a Claude Code
// session starts as its browser MCP server: it sends the session token from
// ENVARA_BROWSER_TOKEN as the first line, then joins its stdin/stdout to the
// socket until either side ends.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"envara.io/wsl-agent/internal/channel"
)

type services map[string]string

func (s services) String() string { return fmt.Sprint(map[string]string(s)) }
func (s services) Set(v string) error {
	name, path, ok := strings.Cut(v, "=")
	if !ok || name == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("want NAME=/absolute/path.sock")
	}
	if _, dup := s[name]; dup {
		return errors.New("service given twice")
	}
	s[name] = path
	return nil
}

type owners map[string]int

func (o owners) String() string { return fmt.Sprint(map[string]int(o)) }
func (o owners) Set(v string) error {
	name, uid, ok := strings.Cut(v, "=")
	n, err := strconv.Atoi(uid)
	if !ok || name == "" || err != nil || n < 1 || n > 65534 {
		return errors.New("want NAME=UID (a non-root uid)")
	}
	o[name] = n
	return nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "connect" {
		os.Exit(connect(os.Args[2:], os.Getenv("ENVARA_BROWSER_TOKEN"), os.Stdin, os.Stdout))
	}
	svc, own := services{}, owners{}
	flag.Var(svc, "service", "NAME=/absolute/socket/path (repeatable)")
	flag.Var(own, "owner", "NAME=UID: that uid owns the service's socket (repeatable)")
	maxStreams := flag.Int("max-streams", 256, "concurrent streams")
	flag.Parse()
	valid := len(svc) > 0 && flag.NArg() == 0 && *maxStreams >= 1 && *maxStreams <= 4096
	for name := range own {
		if _, ok := svc[name]; !ok {
			valid = false
		}
	}
	if !valid {
		fmt.Fprintln(os.Stderr, "usage: envara-wsl-agent -service NAME=/path.sock [-owner NAME=UID] [...] | envara-wsl-agent connect /path.sock")
		os.Exit(64)
	}
	os.Exit(run(svc, own, *maxStreams))
}

var tokenPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

// connect joins stdin/stdout to the socket after sending the token line.
func connect(args []string, token string, in io.Reader, out io.Writer) int {
	if len(args) != 1 || !filepath.IsAbs(args[0]) || !tokenPattern.MatchString(token) {
		fmt.Fprintln(os.Stderr, "envara-wsl-agent connect: needs an absolute socket path and ENVARA_BROWSER_TOKEN")
		return 64
	}
	conn, err := net.Dial("unix", args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "envara-wsl-agent connect: the Envara browser channel is unavailable. Start a new Claude Code session.")
		return 69
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, token+"\n"); err != nil {
		return 69
	}
	done := make(chan struct{})
	go func() {
		io.Copy(conn, in)
		if uc, ok := conn.(*net.UnixConn); ok {
			uc.CloseWrite()
		}
	}()
	go func() { io.Copy(out, conn); close(done) }()
	<-done
	return 0
}

func run(svc services, own owners, maxStreams int) int {
	agent := channel.New(os.Stdin, os.Stdout, maxStreams)
	var listeners []net.Listener
	cleanup := func() {
		for _, l := range listeners {
			l.Close()
		}
		for _, path := range svc {
			os.Remove(path)
		}
	}
	for name, path := range svc {
		os.Remove(path)
		old := syscall.Umask(0o177)
		l, err := net.Listen("unix", path)
		syscall.Umask(old)
		if err == nil {
			if uid, ok := own[name]; ok {
				err = os.Chown(path, uid, uid)
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "envara-wsl-agent: listen:", name, err)
			if l != nil {
				l.Close()
			}
			agent.Close()
			cleanup()
			return 69
		}
		listeners = append(listeners, l)
		go func(name string, l net.Listener) {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				agent.Open(name, conn)
			}
		}(name, l)
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	select {
	case <-agent.Done():
	case <-stop:
		agent.Close()
	}
	cleanup()
	if err := agent.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "envara-wsl-agent:", err)
		return 2
	}
	return 0
}
