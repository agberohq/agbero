package zulu

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/olekukonko/jack"
	"github.com/olekukonko/ll"
	"github.com/olekukonko/ll/l3rd/victoria"
	"github.com/olekukonko/ll/lh"
	"github.com/olekukonko/ll/lx"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
)

func Logging(cfg *alaye.Logging, devMode bool, sm *jack.Shutdown) (*ll.Logger, error) {
	var handlers []lx.Handler

	handlers = append(handlers, lh.NewColorizedHandler(os.Stdout))

	if cfg.File.Enabled.Active() && cfg.File.Path != "" {
		logPath := cfg.File.Path
		logDir := filepath.Dir(logPath)
		if err := os.MkdirAll(logDir, def.DefaultFilePermDir); err != nil {
			return nil, fmt.Errorf("failed to create log dir %s: %w", logDir, err)
		}

		// Use configured rotation size or default
		rotateSize := cfg.File.RotateSize
		if rotateSize <= 0 {
			rotateSize = def.DefaultLogRotateSize
		}

		src := lh.RotateSource{
			Open: func() (io.WriteCloser, error) {
				return os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, def.DefaultFilePermFile)
			},
			Size: func() (int64, error) {
				fi, err := os.Stat(logPath)
				if err != nil {
					if os.IsNotExist(err) {
						return 0, nil
					}
					return 0, err
				}
				return fi.Size(), nil
			},
			Rotate: func() error {
				timestamp := time.Now().Format("20060102-150405.000000")
				backupName := logPath + "." + timestamp

				if runtime.GOOS == def.Windows {
					time.Sleep(def.DefaultLogRenameDelay)
				}

				if err := os.Rename(logPath, backupName); err != nil {
					return fmt.Errorf("rename failed: %w", err)
				}

				go compressLogFile(backupName)
				return nil
			},
		}

		baseHandler := lh.NewJSONHandler(nil)
		rotator, err := lh.NewRotating(baseHandler, rotateSize, src)
		if err != nil {
			return nil, fmt.Errorf("failed to init log rotation: %w", err)
		}

		_ = sm.Register(rotator)
		handlers = append(handlers, rotator)
	}

	if cfg.Victoria.Enabled.Active() {
		vl, err := victoria.New(
			victoria.WithURL(cfg.Victoria.URL),
			victoria.WithDevMode(devMode),
		)
		if err != nil {
			fmt.Fprintf(os.Stderr, "WARN: VictoriaLogs sink disabled: %v\n", err)
		} else if pingErr := vl.Ping(); pingErr != nil {
			fmt.Fprintf(os.Stderr, "WARN: VictoriaLogs sink disabled: %v\n", pingErr)
			_ = vl.Close()
		} else {
			batchSize := cfg.Victoria.BatchSize
			if batchSize <= 0 {
				batchSize = def.DefaultVictoriaBatch
			}

			buffered := lh.NewBuffered(vl,
				lh.WithBatchSize(batchSize),
				lh.WithFlushInterval(def.DefaultFlushInterval),
				lh.WithMaxBuffer(def.DefaultMaxBuffer),
			)

			handlers = append(handlers, buffered)
			_ = sm.Register(buffered)
			_ = sm.Register(vl)
		}
	}

	multi := lh.NewMultiHandler(handlers...)
	var final lx.Handler
	if cfg.Deduplicate.Active() {
		final = lh.NewDedup(multi,
			def.DefaultLogDedupWindow,
			lh.WithDedupIgnore("duration", "interval", "delay"),
		)
	} else {
		final = multi
	}
	_ = sm.Register(final)
	l := ll.New(def.Name, ll.WithHandler(final), ll.WithFatalExits(true))
	threshold := lx.LevelInfo
	switch cfg.Level {
	case def.LogLevelDebug:
		threshold = lx.LevelDebug
	case def.LogLevelWarn:
		threshold = lx.LevelWarn
	case def.LogLevelError:
		threshold = lx.LevelError
	}
	if devMode {
		threshold = lx.LevelDebug
	}
	// Logger.Level compares level numbers, where Warn, Error and Fatal rank above
	// Info, so a threshold of Info would drop them. A namespace level compares by
	// severity and also covers every logger made with Namespace.
	l.Level(lx.LevelDebug).NamespaceLevel("", threshold)

	return l.Enable(), nil
}

func compressLogFile(srcPath string) {
	dstPath := srcPath + ".gz"

	in, err := os.Open(srcPath)
	if err != nil {
		return
	}
	defer in.Close()

	tmpPath := dstPath + ".tmp"
	out, err := os.Create(tmpPath)
	if err != nil {
		return
	}

	gw := gzip.NewWriter(out)

	if _, err := io.Copy(gw, in); err != nil {
		gw.Close()
		out.Close()
		os.Remove(tmpPath)
		return
	}

	if err := gw.Close(); err != nil {
		out.Close()
		os.Remove(tmpPath)
		return
	}

	if err := out.Close(); err != nil {
		os.Remove(tmpPath)
		return
	}

	if err := os.Rename(tmpPath, dstPath); err != nil {
		os.Remove(tmpPath)
		return
	}

	os.Remove(srcPath)
}
