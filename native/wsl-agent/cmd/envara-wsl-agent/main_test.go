package main

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// connect sends the token line first, then carries stdin and the replies.
func TestConnectSendsTokenThenPipes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "browser.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan []string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		r := bufio.NewReader(c)
		var lines []string
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				break
			}
			lines = append(lines, strings.TrimSuffix(line, "\n"))
			if len(lines) > 1 {
				io.WriteString(c, "reply:"+lines[len(lines)-1]+"\n")
			}
		}
		c.Close()
		got <- lines
	}()
	var out bytes.Buffer
	code := connect([]string{path}, token, strings.NewReader("{\"jsonrpc\":\"2.0\"}\n"), &out)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	lines := <-got
	if len(lines) != 2 || lines[0] != token || lines[1] != `{"jsonrpc":"2.0"}` {
		t.Fatalf("server saw %q", lines)
	}
	if out.String() != "reply:{\"jsonrpc\":\"2.0\"}\n" {
		t.Fatalf("stdout %q", out.String())
	}
}

func TestConnectRefusesBadInput(t *testing.T) {
	for _, c := range []struct {
		args  []string
		token string
		code  int
	}{
		{[]string{"relative.sock"}, token, 64},
		{[]string{"/a.sock", "/b.sock"}, token, 64},
		{[]string{"/a.sock"}, "short", 64},
		{[]string{"/a.sock"}, strings.ToUpper(token), 64},
		{[]string{filepath.Join(t.TempDir(), "missing.sock")}, token, 69},
	} {
		if got := connect(c.args, c.token, strings.NewReader(""), io.Discard); got != c.code {
			t.Errorf("%v %q: exit %d, want %d", c.args, c.token, got, c.code)
		}
	}
}

func TestOwnerFlag(t *testing.T) {
	o := owners{}
	for _, bad := range []string{"browser", "browser=0", "browser=root", "=2001", "browser=70000"} {
		if o.Set(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := o.Set("browser=2001"); err != nil || o["browser"] != 2001 {
		t.Fatalf("browser=2001: %v %v", err, o)
	}
}
