package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"honkd/internal/logging"
)

func runLogs(args []string) error {
	fs := flag.NewFlagSet("logs", flag.ExitOnError)
	source := fs.String("source", "honkd", "log source (honkd|honk-core|all)")
	lines := fs.Int("n", logging.DefaultTailLines, "number of lines to display (1..2000)")
	follow := fs.Bool("f", false, "follow log output")
	logFile := fs.String("log-file", logging.DefaultLogFile, "honkd log file path")
	serviceName := fs.String("service-name", "honk-core", "systemd service unit name for honk-core")
	if err := fs.Parse(args); err != nil {
		return err
	}

	src := strings.ToLower(strings.TrimSpace(*source))
	switch src {
	case "honkd", "honk-core", "all":
	default:
		return fmt.Errorf("invalid --source %q (expected honkd|honk-core|all)", *source)
	}

	n := logging.ClampLines(*lines)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if !*follow {
		return printLogsOnce(ctx, os.Stdout, src, n, strings.TrimSpace(*logFile), strings.TrimSpace(*serviceName))
	}
	return followLogs(ctx, os.Stdout, src, n, strings.TrimSpace(*logFile), strings.TrimSpace(*serviceName))
}

func printLogsOnce(ctx context.Context, w io.Writer, source string, n int, logFile, serviceName string) error {
	switch source {
	case "honkd":
		lines, err := readHonkdLogLines(ctx, logFile, n)
		if err != nil {
			return err
		}
		for _, line := range lines {
			fmt.Fprintln(w, line)
		}
		return nil

	case "honk-core":
		lines, err := logging.ReadJournald(ctx, serviceName, n)
		if err != nil {
			return err
		}
		for _, line := range lines {
			fmt.Fprintln(w, line)
		}
		return nil

	case "all":
		fmt.Fprintln(w, "==> honkd <==")
		if hLines, err := readHonkdLogLines(ctx, logFile, n); err == nil {
			for _, line := range hLines {
				fmt.Fprintln(w, line)
			}
		} else {
			fmt.Fprintf(w, "(unavailable: %v)\n", err)
		}
		fmt.Fprintf(w, "\n==> %s <==\n", serviceName)
		if cLines, err := logging.ReadJournald(ctx, serviceName, n); err == nil {
			for _, line := range cLines {
				fmt.Fprintln(w, line)
			}
		} else {
			fmt.Fprintf(w, "(unavailable: %v)\n", err)
		}
		return nil
	}
	return nil
}

func readHonkdLogLines(ctx context.Context, logFile string, n int) ([]string, error) {
	if logFile != "" {
		if lines, err := logging.ReadTailFile(logFile, n); err == nil {
			return lines, nil
		}
	}
	return logging.ReadJournald(ctx, "honkd", n)
}

func followLogs(ctx context.Context, w io.Writer, source string, n int, logFile, serviceName string) error {
	switch source {
	case "honkd":
		if logFile != "" {
			if _, err := os.Stat(logFile); err == nil {
				return followFile(ctx, w, logFile, n, "")
			}
		}
		return followJournald(ctx, w, "honkd", n, "")

	case "honk-core":
		return followJournald(ctx, w, serviceName, n, "")

	case "all":
		var mu sync.Mutex
		sw := &syncWriter{mu: &mu, w: w}
		var wg sync.WaitGroup
		errCh := make(chan error, 2)

		wg.Add(2)
		go func() {
			defer wg.Done()
			var err error
			if logFile != "" {
				if _, statErr := os.Stat(logFile); statErr == nil {
					err = followFile(ctx, sw, logFile, n, "[honkd] ")
				} else {
					err = followJournald(ctx, sw, "honkd", n, "[honkd] ")
				}
			} else {
				err = followJournald(ctx, sw, "honkd", n, "[honkd] ")
			}
			if err != nil && ctx.Err() == nil {
				errCh <- err
			}
		}()
		go func() {
			defer wg.Done()
			if err := followJournald(ctx, sw, serviceName, n, "["+serviceName+"] "); err != nil && ctx.Err() == nil {
				errCh <- err
			}
		}()

		wg.Wait()
		close(errCh)
		for err := range errCh {
			return err
		}
		return nil
	}
	return nil
}

type syncWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (sw *syncWriter) Write(p []byte) (int, error) {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return sw.w.Write(p)
}

func followFile(ctx context.Context, w io.Writer, path string, n int, prefix string) error {
	if initial, err := logging.ReadTailFile(path, n); err == nil {
		for _, line := range initial {
			fmt.Fprintf(w, "%s%s\n", prefix, line)
		}
	}

	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	offset, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	reader := bufio.NewReader(f)
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()

	for {
		line, rerr := reader.ReadString('\n')
		if len(line) > 0 {
			offset += int64(len(line))
			fmt.Fprintf(w, "%s%s\n", prefix, strings.TrimRight(line, "\r\n"))
			continue
		}
		if rerr != nil && rerr != io.EOF {
			return rerr
		}

		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			// Handle log rotation or truncation transparently.
			info, serr := os.Stat(path)
			if serr == nil && info.Size() < offset {
				_ = f.Close()
				nf, oerr := os.Open(path)
				if oerr == nil {
					f = nf
					offset = 0
					reader = bufio.NewReader(f)
				}
			}
		}
	}
}

func followJournald(ctx context.Context, w io.Writer, unit string, n int, prefix string) error {
	cmd := exec.CommandContext(ctx, "journalctl", "-u", unit, "-n", fmt.Sprintf("%d", n), "-f", "--no-pager")
	if prefix == "" {
		cmd.Stdout = w
		cmd.Stderr = os.Stderr
		err := cmd.Run()
		if ctx.Err() != nil {
			return nil
		}
		return err
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		fmt.Fprintf(w, "%s%s\n", prefix, scanner.Text())
	}
	err = cmd.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return err
}
