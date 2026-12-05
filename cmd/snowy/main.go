package main

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/build"
	"github.com/bgalush/snowys3/internal/server"
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "snowy",
		Short:         "SnowyS3 S3-compatible object storage server and CLI",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.AddCommand(newVersionCmd(), newServeCmd())
	return root
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, _ []string) {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "snowy %s (%s, %s)\n", build.Version, build.Commit, build.Date)
		},
	}
}

func newServeCmd() *cobra.Command {
	var (
		dev        bool
		listenAddr string
		dataDir    string
	)

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the SnowyS3 server",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if listenAddr == "" {
				listenAddr = envOr("SNOWY_SERVER_LISTEN", "127.0.0.1:9000")
			}
			if dataDir == "" {
				dataDir = os.Getenv("SNOWY_SERVER_DATA_DIR")
			}

			if dev && dataDir == "" {
				tmpDir, err := os.MkdirTemp("", "snowy-dev-*")
				if err != nil {
					return fmt.Errorf("create temp data dir: %w", err)
				}
				defer func() { _ = os.RemoveAll(tmpDir) }()
				dataDir = tmpDir
			}
			if dataDir == "" {
				dataDir = "./data"
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			srv, err := server.New(ctx, server.Config{
				DataDir:           dataDir,
				ListenAddr:        listenAddr,
				SecretKey:         os.Getenv("SNOWY_SERVER_SECRET_KEY"),
				Dev:               dev,
				WorkerConcurrency: 4,
			})
			if err != nil {
				return err
			}

			ln, err := net.Listen("tcp", listenAddr)
			if err != nil {
				return err
			}

			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "SnowyS3 listening on http://%s (control plane: http://%s/snowy)\n", ln.Addr(), ln.Addr())
			return srv.ServeListener(ctx, ln)
		},
	}

	cmd.Flags().BoolVar(&dev, "dev", false, "Run in ephemeral development mode")
	cmd.Flags().StringVar(&listenAddr, "listen", "", "Listen address (default SNOWY_SERVER_LISTEN or 127.0.0.1:9000)")
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "Data directory (default SNOWY_SERVER_DATA_DIR or ./data)")

	return cmd
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
