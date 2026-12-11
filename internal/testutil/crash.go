package testutil

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// SpawnAndKillAtReady launches the current test binary running helperTest with
// extraEnv appended to os.Environ(), waits up to timeout for the child to print
// a line equal to "READY" on stdout, and immediately terminates it with SIGKILL.
func SpawnAndKillAtReady(t testing.TB, helperTest string, extraEnv []string, timeout time.Duration) {
	t.Helper()
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	cmd := exec.Command(os.Args[0], "-test.run=^"+helperTest+"$") //nolint:gosec // G204: test-only crash-helper re-exec
	cmd.Env = append(os.Environ(), extraEnv...)

	pr, pw := io.Pipe()
	cmd.Stdout = pw
	stdin, err := cmd.StdinPipe()
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		t.Fatalf("StdinPipe: %v", err)
	}
	defer func() { _ = stdin.Close() }()

	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		t.Fatalf("cmd.Start: %v", err)
	}

	readyCh := make(chan error, 1)
	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		sc := bufio.NewScanner(pr)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == "READY" {
				readyCh <- nil
				return
			}
		}
		if err := sc.Err(); err != nil {
			readyCh <- err
			return
		}
		readyCh <- errors.New("child exited before printing READY")
	}()

	var waitErr error
	var timedOut bool
	select {
	case waitErr = <-readyCh:
	case <-time.After(timeout):
		timedOut = true
	}

	killErr := cmd.Process.Kill()
	_ = pr.Close()
	<-scanDone
	_ = cmd.Wait()
	_ = pw.Close()

	if timedOut {
		t.Fatalf("timed out waiting for crash helper (%s) READY", helperTest)
	}
	if waitErr != nil {
		t.Fatalf("wait for child READY (%s): %v", helperTest, waitErr)
	}
	if killErr != nil {
		t.Fatalf("cmd.Process.Kill(%s): %v", helperTest, killErr)
	}
}
