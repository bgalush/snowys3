package testutil

import (
	"bufio"
	"errors"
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

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	defer func() { _ = stdin.Close() }()

	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}

	readyCh := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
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

	select {
	case err := <-readyCh:
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("wait for child READY (%s): %v", helperTest, err)
		}
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("timed out waiting for crash helper (%s) READY", helperTest)
	}

	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("cmd.Process.Kill(%s): %v", helperTest, err)
	}
	_ = cmd.Wait()
}
