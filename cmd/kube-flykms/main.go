package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	kms "cloud.google.com/go/kms/apiv1"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	jwtsignerv1 "k8s.io/externaljwt/apis/v1"
	kmsv2 "k8s.io/kms/apis/v2"
	"lds.li/flykms/client"
)

// version is set at build time via -ldflags "-X main.version=..."
var version = "dev"

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	// GCP KMS (transitional: the gcp-kms-plugin provider and old JWT keys).
	kmsSocket := flag.String("kms-socket-path", "/var/run/kmsplugin/socket.sock", "Unix socket for the GCP KMS v2 plugin (served only with --gcp-kms-key)")
	gcpKmsKey := flag.String("gcp-kms-key", "", "GCP KMS key name for the GCP KMS v2 plugin")
	gcpJwtKey := flag.String("gcp-jwt-key", "", "GCP KMS key name whose enabled P-256 versions are JWT keys")

	// flykms.
	flykmsURL := flag.String("flykms-url", "", "flykms base URL, e.g. https://lstoll-flykms.fly.dev")
	flykmsTokenFile := flag.String("flykms-token-file", "", "File holding the flykms bearer token (re-read periodically)")
	flykmsKMSSocket := flag.String("flykms-kms-socket-path", "/var/run/kmsplugin/flykms.sock", "Unix socket for the flykms KMS v2 plugin (served only with --flykms-kms-handles-file)")
	flykmsKMSHandles := flag.String("flykms-kms-handles-file", "", "File of flykms AES-256-GCM handles, one per line; the first encrypts")
	flykmsJWTHandles := flag.String("flykms-jwt-handles-file", "", "File of flykms ECDSA P-256/P-384 handles, one per line, published as JWT keys")

	jwtSocket := flag.String("jwt-socket-path", "/var/run/jwtplugin/socket.sock", "Unix socket for the external JWT signer")
	jwtKeyLeadIn := flag.Duration("jwt-key-lead-in", 24*time.Hour, "Minimum age of a JWT key before it signs, so its public key has propagated. Counted from key creation")
	metricsAddr := flag.String("metrics-addr", ":9090", "Address to serve Prometheus metrics on (/metrics)")
	printVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *printVersion {
		fmt.Println(version)
		os.Exit(0)
	}

	slog.Info("Starting kube-flykms", "version", version)

	fatal := func(msg string, args ...any) {
		slog.Error(msg, args...)
		os.Exit(1)
	}

	if *gcpKmsKey == "" && *flykmsKMSHandles == "" {
		fatal("Set --gcp-kms-key and/or --flykms-kms-handles-file")
	}
	if *gcpJwtKey == "" && *flykmsJWTHandles == "" {
		fatal("Set --gcp-jwt-key and/or --flykms-jwt-handles-file")
	}

	ctx := context.Background()

	var gcp *kms.KeyManagementClient
	if *gcpKmsKey != "" || *gcpJwtKey != "" {
		var err error
		gcp, err = kms.NewKeyManagementClient(ctx)
		if err != nil {
			fatal("Failed to create GCP KMS client", "error", err)
		}
		defer gcp.Close()
	}

	var fk flykmsAPI
	if *flykmsKMSHandles != "" || *flykmsJWTHandles != "" {
		if *flykmsURL == "" || *flykmsTokenFile == "" {
			fatal("--flykms-url and --flykms-token-file are required with flykms handles")
		}
		fk = flykmsClient{client.New(*flykmsURL, client.FileToken(*flykmsTokenFile, 0))}
	}

	type server struct {
		name, socket string
		grpc         *grpc.Server
	}
	var servers []server

	if *gcpKmsKey != "" {
		g := grpc.NewServer()
		kmsv2.RegisterKeyManagementServiceServer(g, &kmsServer{client: gcp, keyID: *gcpKmsKey})
		servers = append(servers, server{"GCP KMS", *kmsSocket, g})
	}
	if *flykmsKMSHandles != "" {
		hs, err := readHandles(*flykmsKMSHandles)
		if err != nil {
			fatal("Reading flykms KMS handles", "error", err)
		}
		g := grpc.NewServer()
		kmsv2.RegisterKeyManagementServiceServer(g, &flykmsKMSServer{api: fk, handles: hs})
		servers = append(servers, server{"flykms KMS", *flykmsKMSSocket, g})
	}

	jwts := &externalJWTServer{keyLeadIn: *jwtKeyLeadIn}
	if *gcpJwtKey != "" {
		jwts.sources = append(jwts.sources, &gcpJWTSource{client: gcp, keyName: *gcpJwtKey})
	}
	if *flykmsJWTHandles != "" {
		hs, err := readHandles(*flykmsJWTHandles)
		if err != nil {
			fatal("Reading flykms JWT handles", "error", err)
		}
		jwts.sources = append(jwts.sources, &flykmsJWTSource{api: fk, handles: hs})
	}
	{
		g := grpc.NewServer()
		jwtsignerv1.RegisterExternalJWTSignerServer(g, jwts)
		servers = append(servers, server{"External JWT", *jwtSocket, g})
	}

	for _, s := range servers {
		if err := os.Remove(s.socket); err != nil && !os.IsNotExist(err) {
			fatal("Failed to remove existing socket", "socket", s.socket, "error", err)
		}
		listener, err := net.Listen("unix", s.socket)
		if err != nil {
			fatal("Failed to listen on socket", "socket", s.socket, "error", err)
		}
		if err := os.Chmod(s.socket, 0600); err != nil {
			fatal("Failed to set socket permissions", "socket", s.socket, "error", err)
		}
		slog.Info("Starting server", "name", s.name, "socket", s.socket)
		go func() {
			if err := s.grpc.Serve(listener); err != nil {
				fatal("Failed to serve", "name", s.name, "socket", s.socket, "error", err)
			}
		}()
	}

	slog.Info("Starting metrics server", "addr", *metricsAddr)
	go func() {
		mux := http.NewServeMux()
		mux.Handle("/metrics", promhttp.Handler())
		if err := http.ListenAndServe(*metricsAddr, mux); err != nil {
			fatal("Metrics server failed", "error", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	slog.Info("Shutting down...")

	var wg sync.WaitGroup
	for _, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			done := make(chan struct{})
			go func() { s.grpc.GracefulStop(); close(done) }()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				s.grpc.Stop()
			}
		}()
	}
	wg.Wait()
}
