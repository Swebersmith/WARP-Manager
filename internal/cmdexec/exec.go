package cmdexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

const (
	// MaxOutputBytes limits captured stdout/stderr per command to protect 1GB VPS memory.
	MaxOutputBytes = 512 * 1024
)

// Result represents the outcome of a command execution.
type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Duration time.Duration
}

// Runner abstracts external command execution so system calls can be mocked in tests.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (Result, error)
	RunWithInput(ctx context.Context, stdin string, name string, args ...string) (Result, error)
	LookPath(file string) (string, error)
}

// OSRunner executes commands directly without invoking a shell.
type OSRunner struct{}

// NewOSRunner creates a production command runner.
func NewOSRunner() *OSRunner {
	return &OSRunner{}
}

func (r *OSRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

func (r *OSRunner) Run(ctx context.Context, name string, args ...string) (Result, error) {
	return r.RunWithInput(ctx, "", name, args...)
}

func (r *OSRunner) RunWithInput(ctx context.Context, stdin string, name string, args ...string) (Result, error) {
	if strings.TrimSpace(name) == "" {
		return Result{ExitCode: -1}, errors.New("empty command name")
	}
	start := time.Now()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	stdout := &limitedBuffer{limit: MaxOutputBytes}
	stderr := &limitedBuffer{limit: MaxOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	res := Result{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: 0,
		Duration: time.Since(start),
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
		return res, fmt.Errorf("command %s failed (code %d): %w", name, res.ExitCode, err)
	}
	return res, nil
}

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	remain := l.limit - l.buf.Len()
	if remain <= 0 {
		l.truncated = true
		return origLen, nil
	}
	if len(p) > remain {
		l.buf.Write(p[:remain])
		l.truncated = true
		return origLen, nil
	}
	_, _ = l.buf.Write(p)
	return origLen, nil
}

func (l *limitedBuffer) String() string {
	s := l.buf.String()
	if l.truncated {
		return s + "\n...[output truncated]"
	}
	return s
}

var _ io.Writer = (*limitedBuffer)(nil)
