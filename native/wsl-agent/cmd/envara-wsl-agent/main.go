// envara-wsl-agent runs inside the Envara WSL distro under the wsl.exe process
// that the Envara main process spawned. Its stdin/stdout are the channel; each
// -service NAME=PATH becomes a Unix socket (mode 0600) whose connections are
// carried to the host as that service. It exits when stdin ends, on a SIGTERM,
// or on the first frame outside the contract, removing its sockets.
package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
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

func main() {
	svc := services{}
	flag.Var(svc, "service", "NAME=/absolute/socket/path (repeatable)")
	maxStreams := flag.Int("max-streams", 256, "concurrent streams")
	flag.Parse()
	if len(svc) == 0 || flag.NArg() != 0 || *maxStreams < 1 || *maxStreams > 4096 {
		fmt.Fprintln(os.Stderr, "usage: envara-wsl-agent -service NAME=/path.sock [...]")
		os.Exit(64)
	}
	os.Exit(run(svc, *maxStreams))
}

func run(svc services, maxStreams int) int {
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
		if err != nil {
			fmt.Fprintln(os.Stderr, "envara-wsl-agent: listen:", name, err)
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
