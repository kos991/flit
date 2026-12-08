package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"honkd/internal/admin"
	"honkd/internal/auth"
	"honkd/internal/autopilot"
	"honkd/internal/backup"
	"honkd/internal/bootstrap"
	"honkd/internal/doctor"
	"honkd/internal/guardian"
	"honkd/internal/installer"
	"honkd/internal/kernel"
	"honkd/internal/logging"
	"honkd/internal/mosdns"
	"honkd/internal/network"
	"honkd/internal/proxy"
	"honkd/internal/service"
	"honkd/internal/sysapi"
	"honkd/internal/trace"
	"honkd/internal/tune"
	"honkd/internal/updater"
	"honkd/internal/version"
	"honkd/internal/webui"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "serve":
		err = runServe(args)
	case "doctor":
		err = runDoctor(args)
	case "install":
		err = runInstall(args)
	case "admin":
		err = runAdmin(args)
	case "service":
		err = runService(args)
	case "backup":
		err = runBackup(args)
	case "restore":
		err = runRestore(args)
	case "kernel":
		err = runKernel(args)
	case "tune":
		err = runTune(args)
	case "dns-engine":
		err = runDNSEngine(args)
	case "logs":
		err = runLogs(args)
	case "version", "-v", "--version":
		err = runVersion(args)
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", cmd)
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`honkd - lightweight single-binary control plane for honk-core + honk-panel

Usage:
  honkd <command> [flags]

Commands:
  serve       Start HTTP server (embedded Web UI, /api reverse proxy, /sys/* API)
  doctor      Run host environment and configuration diagnostics
  install     Initialize /etc/honk skeleton configs and systemd service units
  admin       Inspect, initialize, or reset administrator account (status|setup|reset)
  service     Manage honk-core systemd service (status|start|stop|restart|reload)
  backup      Create a tar.gz backup archive of /etc/honk
  restore     Safely restore a tar.gz backup archive into /etc/honk
  kernel      Inspect host kernel status or upgrade kernel (status|upgrade)
  tune        Inspect, apply, or roll back TCP sysctl tuning (status|apply|rollback)
  dns-engine  Manage local DNS cache engine (OxiDNS / mosdns: status|enable|disable|warmup|flush|update-cn-ip)
  logs        View or follow honkd and honk-core logs
  version     Print version and build information

Run "honkd <command> -h" for command-specific flags.
`)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", ":9528", "HTTP listen address")
	tlsListen := fs.String("tls-listen", "", "optional HTTPS listen address (e.g. :443)")
	tlsCert := fs.String("tls-cert", "", "TLS certificate PEM path (auto-generated if empty or missing)")
	tlsKey := fs.String("tls-key", "", "TLS private key PEM path (auto-generated if empty or missing)")
	upstream := fs.String("upstream", "http://127.0.0.1:9527", "upstream honk-core API URL")
	configDir := fs.String("config-dir", "/etc/honk", "honk-core configuration directory")
	dataDir := fs.String("data-dir", "/var/lib/honk", "honk-core geodata directory")
	uiDir := fs.String("ui-dir", "", "optional directory overriding embedded Web UI")
	serviceName := fs.String("service-name", "honk-core", "systemd service unit name")
	logFile := fs.String("log-file", logging.DefaultLogFile, "structured log file path (empty disables file logging)")
	logLevelStr := fs.String("log-level", "info", "minimum log level (debug|info|warn|error)")
	guardianInterval := fs.Duration("guardian-interval", guardian.DefaultInterval, "upstream health guardian check interval (0 disables guardian)")
	guardianThreshold := fs.Int("guardian-threshold", guardian.DefaultFailureThreshold, "consecutive failures before guardian triggers fallback or degradation")
	if err := fs.Parse(args); err != nil {
		return err
	}

	logLevel, err := logging.ParseLevel(*logLevelStr)
	if err != nil {
		return err
	}

	logger := logging.New(logging.Config{
		FilePath: *logFile,
		Level:    logLevel,
	})
	defer logger.Close()
	logging.SetDefault(logger)

	handler, mosdnsMgr, networkMgr, healthGuardian, autoCtrl, err := buildServeComponents(*listen, *upstream, *configDir, *dataDir, *uiDir, *serviceName, *guardianInterval, *guardianThreshold, logger)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	var tlsSrv *http.Server
	var resolvedCert, resolvedKey string
	if addr := strings.TrimSpace(*tlsListen); addr != "" {
		resolvedCert = strings.TrimSpace(*tlsCert)
		resolvedKey = strings.TrimSpace(*tlsKey)
		if resolvedCert == "" {
			resolvedCert = filepath.Join(*dataDir, "state", "webui.crt")
		}
		if resolvedKey == "" {
			resolvedKey = filepath.Join(*dataDir, "state", "webui.key")
		}
		if err := ensureSelfSignedTLSCert(resolvedCert, resolvedKey); err != nil {
			return fmt.Errorf("prepare TLS certificate: %w", err)
		}
		tlsSrv = &http.Server{
			Addr:              addr,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := networkMgr.Recover(ctx); err != nil {
		logger.Warn("network_recover_failed", "error", err.Error())
	}

	if grpRes, gerr := autopilot.ReconcileGroupsAndRouting(*configDir); gerr != nil {
		logger.Warn("startup_groups_reconcile_failed", "error", gerr.Error())
	} else if grpRes.GroupsUpdated || grpRes.RoutingUpdated {
		logger.Info("startup_groups_reconciled", "nodes", grpRes.NodeCount, "subtags", grpRes.SubtagCount)
	}

	if syncRes, serr := mosdnsMgr.SyncDualCoreNodes(ctx); serr != nil {
		logger.Warn("dualcore_startup_sync_failed", "error", serr.Error())
	} else if syncRes.RoutingUpdated || syncRes.OxiDNSUpdated {
		logger.Info("dualcore_startup_sync", "summary", syncRes.Summary)
	}

	mosdnsMgr.StartCNIPAutoUpdater(ctx, func(format string, args ...any) {
		logger.Info("cn_ip_auto_update", "detail", fmt.Sprintf(format, args...))
	})
	if healthGuardian != nil {
		healthGuardian.Start(ctx)
	}
	if autoCtrl != nil {
		autoCtrl.Start(ctx)
	}

	errCh := make(chan error, 2)
	go func() {
		logger.Info("honkd_started",
			"version", version.Version,
			"listen", *listen,
			"tls_listen", strings.TrimSpace(*tlsListen),
			"upstream", *upstream,
			"config_dir", *configDir,
			"data_dir", *dataDir,
			"log_file", logger.FilePath(),
			"log_level", logLevel.String(),
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("http %s: %w", *listen, err)
		}
	}()

	if tlsSrv != nil {
		go func() {
			logger.Info("honkd_tls_started", "tls_listen", tlsSrv.Addr, "cert", resolvedCert)
			if err := tlsSrv.ListenAndServeTLS(resolvedCert, resolvedKey); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("https %s: %w", tlsSrv.Addr, err)
			}
		}()
	}

	select {
	case err := <-errCh:
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		if tlsSrv != nil {
			_ = tlsSrv.Shutdown(shutdownCtx)
		}
		return err
	case <-ctx.Done():
		logger.Info("honkd_stopping")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err1 := srv.Shutdown(shutdownCtx)
		var err2 error
		if tlsSrv != nil {
			err2 = tlsSrv.Shutdown(shutdownCtx)
		}
		if err1 != nil {
			return err1
		}
		return err2
	}
}

func ensureSelfSignedTLSCert(certPath, keyPath string) error {
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
		return err
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return err
	}

	dnsNames := []string{"localhost"}
	if host, herr := os.Hostname(); herr == nil && strings.TrimSpace(host) != "" && host != "localhost" {
		dnsNames = append(dnsNames, strings.TrimSpace(host))
	}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	seenIP := map[string]bool{"127.0.0.1": true, "::1": true}
	if ifAddrs, ierr := net.InterfaceAddrs(); ierr == nil {
		for _, a := range ifAddrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				ip := ipNet.IP
				if v4 := ip.To4(); v4 != nil {
					ip = v4
				}
				key := ip.String()
				if !seenIP[key] {
					seenIP[key] = true
					ips = append(ips, ip)
				}
			}
		}
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "honk-gateway",
			Organization: []string{"Honk Gateway"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	return nil
}

func buildServeHandler(upstream, configDir, dataDir, uiDir, serviceName string, logger *logging.Logger) (http.Handler, error) {
	handler, _, _, _, _, err := buildServeComponents("", upstream, configDir, dataDir, uiDir, serviceName, guardian.DefaultInterval, guardian.DefaultFailureThreshold, logger)
	return handler, err
}

func buildServeComponents(listenAddr, upstream, configDir, dataDir, uiDir, serviceName string, guardianInterval time.Duration, guardianThreshold int, logger *logging.Logger) (http.Handler, *mosdns.Manager, *network.Manager, *guardian.Guardian, *autopilot.Controller, error) {
	mux := http.NewServeMux()

	if err := webui.Register(mux, uiDir); err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("init webui: %w", err)
	}

	verifier := auth.NewVerifier(upstream, 10*time.Second)
	tokenStore := auth.NewTokenStore(dataDir)

	svcMgr := service.NewManager(serviceName)
	mosdnsMgr := mosdns.NewManager(mosdns.ManagerOptions{
		ConfigDir:       configDir,
		DataDir:         dataDir,
		HonkServiceName: serviceName,
		HonkServiceMgr:  svcMgr,
	})
	networkMgr := network.NewManager(network.ManagerOptions{
		ConfigDir:       configDir,
		DataDir:         dataDir,
		HonkServiceName: serviceName,
		HonkServiceMgr:  svcMgr,
		ListenAddr:      listenAddr,
		Logger:          logger,
	})

	autoCtrl := autopilot.New(autopilot.Config{
		Upstream:        upstream,
		ConfigDir:       configDir,
		DataDir:         dataDir,
		Interval:        autopilot.DefaultInterval,
		TokenProvider:   tokenStore.Token,
		OnTokenRejected: tokenStore.InvalidateToken,
		ServiceMgr:      svcMgr,
		MosdnsMgr:       mosdnsMgr,
		Logger:          logger,
	})

	apiProxy, err := proxy.NewWithOptions(upstream, proxy.Options{
		Logger: logger,
		OnAuthToken: func(tok string) {
			if tokenStore.HasSessionToken(tok) {
				return
			}
			// Verify the token against an authenticated upstream endpoint before
			// persisting to session.token so forged tokens sent to public 2xx
			// endpoints cannot poison background health checks.
			vctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if !verifier.Verify(vctx, tok) {
				return
			}
			tokenStore.SaveSessionToken(tok)
		},
		OnMutation: func(_, _ string) {
			autoCtrl.NotifyAPIMutation()
		},
		OnLifecycleAction: func(suspended bool) {
			autoCtrl.SetSuspended(suspended)
		},
	})
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("init reverse proxy: %w", err)
	}
	mux.Handle("/api", apiProxy)
	mux.Handle("/api/", apiProxy)

	sysHandler := sysapi.New(sysapi.Config{
		Upstream:    upstream,
		ConfigDir:   configDir,
		DataDir:     dataDir,
		ServiceName: serviceName,
		LogFile:     logger.FilePath(),
		Logger:      logger,
		StartTime:   time.Now(),
		Verifier:    verifier,
		TokenStore:  tokenStore,
		ServiceMgr:  svcMgr,
		MosdnsMgr:   mosdnsMgr,
		NetworkMgr:  networkMgr,
		Autopilot:   autoCtrl,
	})
	sysHandler.Register(mux)

	traceHandler := trace.New(trace.Config{
		Upstream:  upstream,
		ConfigDir: configDir,
		DataDir:   dataDir,
		Verifier:  verifier,
	})
	traceHandler.Register(mux)

	updaterHandler := updater.New(updater.Config{
		Upstream:    upstream,
		DataDir:     dataDir,
		ServiceName: serviceName,
		Verifier:    verifier,
	})
	updaterHandler.Register(mux)

	var healthGuardian *guardian.Guardian
	if guardianInterval > 0 {
		healthGuardian = guardian.New(guardian.Config{
			Upstream:         upstream,
			Interval:         guardianInterval,
			FailureThreshold: guardianThreshold,
			TokenProvider:    tokenStore.Token,
			OnTokenRejected:  tokenStore.InvalidateToken,
			OnDegradedChange: func(degraded bool) {
				if derr := mosdnsMgr.SetCircuitBreakerDirect(degraded); derr != nil && logger != nil {
					logger.Warn("guardian_dns_circuit_breaker_failed", "degraded", degraded, "error", derr.Error())
				} else if logger != nil {
					logger.Info("guardian_dns_circuit_breaker", "degraded_domestic_dns", degraded)
				}
			},
			Logger: logger,
		})
	}

	return logging.HTTPMiddleware(logger, mux), mosdnsMgr, networkMgr, healthGuardian, autoCtrl, nil
}

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	configDir := fs.String("config-dir", "/etc/honk", "honk-core configuration directory")
	dataDir := fs.String("data-dir", "/var/lib/honk", "honk-core geodata directory")
	serviceName := fs.String("service-name", "honk-core", "systemd service unit name")
	asJSON := fs.Bool("json", false, "output report as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	report := doctor.Run(context.Background(), doctor.Options{
		ConfigDir:   *configDir,
		DataDir:     *dataDir,
		ServiceName: *serviceName,
	})

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}

	fmt.Print(report.FormatText())
	return nil
}

func runInstall(args []string) error {
	defaults := installer.DefaultOptions()
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	dryRun := fs.Bool("dry-run", false, "preview planned changes without modifying disk")
	lanIf := fs.String("lan-if", "", "LAN interface name (auto-detected if empty)")
	listen := fs.String("listen", defaults.Listen, "honkd HTTP listen address for systemd unit")
	honkListen := fs.String("honk-listen", defaults.HonkListen, "honk-core API listen address")
	forceConfig := fs.Bool("force-config", false, "overwrite existing config and service files")
	forceBin := fs.Bool("force-bin", false, "overwrite existing bundled binaries and runtime assets")
	configDir := fs.String("config-dir", defaults.ConfigDir, "target configuration directory")
	dataDir := fs.String("data-dir", defaults.DataDir, "target geodata directory")
	logDir := fs.String("log-dir", defaults.LogDir, "honkd log directory")
	logFile := fs.String("log-file", defaults.LogFile, "honkd log file path for systemd unit")
	systemdDir := fs.String("systemd-dir", defaults.SystemdDir, "systemd unit directory")
	honkBin := fs.String("honk-bin", defaults.HonkBin, "path to honk-core binary")
	honkdBin := fs.String("honkd-bin", defaults.HonkdBin, "path to honkd binary")
	skipPreflight := fs.Bool("skip-preflight", false, "skip Debian OS / BTF / root preflight checks")
	skipApt := fs.Bool("skip-apt", false, "skip installing missing Debian apt dependencies")
	skipSelfInstall := fs.Bool("skip-self-install", false, "skip copying current honkd binary to --honkd-bin")
	skipSystemd := fs.Bool("skip-systemd", false, "skip generating and starting systemd unit files")
	skipTune := fs.Bool("skip-tune", false, "skip applying default TCP sysctl and CAKE qdisc tuning")
	skipExtras := fs.Bool("skip-extras", false, "skip enabling honk-quic-reject and honk-route-tune")
	skipNetbird := fs.Bool("skip-netbird", false, "skip installing NetBird mesh client and netbird.service")
	skipHealth := fs.Bool("skip-health", false, "skip post-install /sys/health verification")
	asJSON := fs.Bool("json", false, "output result as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	res, err := bootstrap.Run(context.Background(), bootstrap.Options{
		DryRun:          *dryRun,
		LanInterface:    *lanIf,
		Listen:          *listen,
		HonkListen:      *honkListen,
		ForceConfig:     *forceConfig,
		ForceBin:        *forceBin,
		ConfigDir:       *configDir,
		DataDir:         *dataDir,
		LogDir:          *logDir,
		LogFile:         *logFile,
		SystemdDir:      *systemdDir,
		HonkBin:         *honkBin,
		HonkdBin:        *honkdBin,
		SkipPreflight:   *skipPreflight,
		SkipApt:         *skipApt,
		SkipSelfInstall: *skipSelfInstall,
		SkipSystemd:     *skipSystemd,
		SkipTune:        *skipTune,
		SkipExtras:      *skipExtras,
		SkipNetbird:     *skipNetbird,
		SkipHealthCheck: *skipHealth,
	})
	if err != nil {
		if res != nil && *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(res)
		}
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}

	fmt.Print(res.FormatText())
	if !*dryRun {
		fmt.Println("\nNext step: initialize the administrator account via:")
		fmt.Println("  honkd admin setup --username admin --generate")
		fmt.Println("or open the web UI to complete first-time setup.")
	}
	return nil
}

func runService(args []string) error {
	fs := flag.NewFlagSet("service", flag.ExitOnError)
	serviceName := fs.String("service-name", "honk-core", "systemd service unit name")
	asJSON := fs.Bool("json", false, "output result as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if fs.NArg() < 1 {
		return fmt.Errorf("usage: honkd service [--service-name honk-core] <%s>", strings.Join(service.AllowedActions, "|"))
	}
	action := fs.Arg(0)

	mgr := service.NewManager(*serviceName)
	res, err := mgr.Do(context.Background(), action)

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return err
	}

	if res.Status != nil {
		fmt.Printf("%s: active=%v state=%s (%s) pid=%d\n",
			res.Unit, res.Status.Active, res.Status.ActiveState, res.Status.SubState, res.Status.MainPID)
	} else if res.Output != "" {
		fmt.Println(res.Output)
	}
	return err
}

func runBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	configDir := fs.String("config-dir", "/etc/honk", "configuration directory to archive")
	output := fs.String("output", "", "destination tar.gz file path")
	fs.StringVar(output, "o", "", "destination tar.gz file path (shorthand)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	dst := strings.TrimSpace(*output)
	if dst == "" {
		dst = fmt.Sprintf("honk-backup-%s.tar.gz", time.Now().UTC().Format("20060102-150405"))
	}

	res, err := backup.Create(*configDir, dst)
	if err != nil {
		return err
	}
	fmt.Printf("backup created: %s (%d files, %d bytes)\n", res.Output, res.Files, res.Bytes)
	return nil
}

func runRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	configDir := fs.String("config-dir", "/etc/honk", "target configuration directory")
	input := fs.String("input", "", "source tar.gz archive path")
	fs.StringVar(input, "i", "", "source tar.gz archive path (shorthand)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	archive := strings.TrimSpace(*input)
	if archive == "" && fs.NArg() > 0 {
		archive = fs.Arg(0)
	}
	if archive == "" {
		return errors.New("usage: honkd restore [--config-dir /etc/honk] <archive.tar.gz>")
	}

	res, err := backup.Restore(archive, *configDir)
	if err != nil {
		return err
	}
	if res.SnapshotPath != "" {
		fmt.Printf("pre-restore snapshot: %s\n", res.SnapshotPath)
	}
	fmt.Printf("restored %d files (%d bytes) into %s\n", res.Files, res.Bytes, res.TargetDir)
	return nil
}

func runVersion(args []string) error {
	fs := flag.NewFlagSet("version", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "output version as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(version.Get())
	}

	fmt.Println(version.String())
	return nil
}

func runKernel(args []string) error {
	if len(args) < 1 {
		printKernelUsage()
		return errors.New("missing kernel subcommand (expected: status, upgrade)")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "status":
		fs := flag.NewFlagSet("kernel status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "output kernel status as JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		st := kernel.Status()
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		fmt.Print(st.FormatText())
		return nil

	case "upgrade":
		fs := flag.NewFlagSet("kernel upgrade", flag.ExitOnError)
		flavor := fs.String("flavor", "", "kernel flavor (xanmod|debian-backports; defaults to xanmod on amd64, debian-backports otherwise)")
		level := fs.String("level", "auto", "x86-64 psABI level (auto|v1|v2|v3|v4)")
		branch := fs.String("branch", "main", "XanMod branch (main|lts|edge)")
		dryRun := fs.Bool("dry-run", false, "preview planned upgrade steps without modifying host")
		yes := fs.Bool("yes", false, "confirm installing the kernel package")
		reboot := fs.Bool("reboot", false, "reboot host immediately after installation")
		asJSON := fs.Bool("json", false, "output result as JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}

		res, err := kernel.Upgrade(kernel.UpgradeOptions{
			Flavor: *flavor,
			Level:  *level,
			Branch: *branch,
			DryRun: *dryRun,
			Yes:    *yes,
			Reboot: *reboot,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(res)
		}
		fmt.Print(res.FormatText())
		return nil

	case "-h", "--help", "help":
		printKernelUsage()
		return nil

	default:
		printKernelUsage()
		return fmt.Errorf("unknown kernel subcommand: %s", sub)
	}
}

func printKernelUsage() {
	fmt.Print(`Usage:
  honkd kernel status [--json]
  honkd kernel upgrade [--flavor xanmod|debian-backports] [--level auto|v1|v2|v3|v4] [--branch main|lts|edge] [--dry-run] [--yes] [--reboot] [--json]
`)
}

func runTune(args []string) error {
	if len(args) < 1 {
		printTuneUsage()
		return errors.New("missing tune subcommand (expected: status, apply, rollback)")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "status":
		fs := flag.NewFlagSet("tune status", flag.ExitOnError)
		configPath := fs.String("config-path", tune.DefaultConfigPath, "sysctl drop-in config path")
		asJSON := fs.Bool("json", false, "output tune status as JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		st := tune.StatusWithPath(*configPath)
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		fmt.Print(st.FormatText())
		return nil

	case "apply":
		fs := flag.NewFlagSet("tune apply", flag.ExitOnError)
		profile := fs.String("profile", tune.ProfileAuto, "tuning profile (auto|balanced|aggressive|low-mem)")
		bw := fs.Int("bw", 500, "link bandwidth in Mbps for BDP sizing")
		rtt := fs.Int("rtt", 150, "link RTT in ms for BDP sizing")
		cc := fs.String("cc", "bbr", "TCP congestion control algorithm")
		qdisc := fs.String("qdisc", "fq", "default qdisc (fq|cake)")
		configPath := fs.String("config-path", tune.DefaultConfigPath, "sysctl drop-in config path")
		dryRun := fs.Bool("dry-run", false, "preview rendered config and diff without applying")
		asJSON := fs.Bool("json", false, "output result as JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}

		res, err := tune.Apply(tune.ApplyOptions{
			Profile:       *profile,
			BandwidthMbps: *bw,
			RTTMs:         *rtt,
			CC:            *cc,
			Qdisc:         *qdisc,
			ConfigPath:    *configPath,
			DryRun:        *dryRun,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(res)
		}
		fmt.Print(res.FormatText())
		return nil

	case "rollback":
		fs := flag.NewFlagSet("tune rollback", flag.ExitOnError)
		configPath := fs.String("config-path", tune.DefaultConfigPath, "sysctl drop-in config path")
		asJSON := fs.Bool("json", false, "output result as JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}

		res, err := tune.Rollback(*configPath)
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(res)
		}
		fmt.Print(res.FormatText())
		return nil

	case "-h", "--help", "help":
		printTuneUsage()
		return nil

	default:
		printTuneUsage()
		return fmt.Errorf("unknown tune subcommand: %s", sub)
	}
}

func printTuneUsage() {
	fmt.Print(`Usage:
  honkd tune status [--json]
  honkd tune apply [--profile auto|balanced|aggressive|low-mem] [--bw 500] [--rtt 150] [--cc bbr] [--qdisc fq|cake] [--dry-run] [--json]
  honkd tune rollback [--json]
`)
}

func runAdmin(args []string) error {
	if len(args) < 1 {
		printAdminUsage()
		return errors.New("missing admin subcommand (expected: status, setup, reset)")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "status":
		fs := flag.NewFlagSet("admin status", flag.ExitOnError)
		upstream := fs.String("upstream", "", "upstream honk-core API URL (auto-detected if empty)")
		asJSON := fs.Bool("json", false, "output admin status as JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}

		st, err := admin.Status(context.Background(), admin.DetectUpstream(*upstream), nil)
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		fmt.Print(st.FormatText())
		return nil

	case "setup":
		fs := flag.NewFlagSet("admin setup", flag.ExitOnError)
		upstream := fs.String("upstream", "", "upstream honk-core API URL (auto-detected if empty)")
		username := fs.String("username", admin.DefaultUsername, "administrator username")
		password := fs.String("password", "", "administrator password (8-128 chars)")
		passwordFile := fs.String("password-file", "", "read administrator password from file")
		passwordStdin := fs.Bool("password-stdin", false, "read administrator password from stdin")
		generate := fs.Bool("generate", false, "generate a random strong password")
		asJSON := fs.Bool("json", false, "output result as JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}

		var hasUsername, hasPassword, hasPasswordFile, hasPasswordStdin, hasGenerate bool
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "username":
				hasUsername = true
			case "password":
				hasPassword = true
			case "password-file":
				hasPasswordFile = true
			case "password-stdin":
				hasPasswordStdin = *passwordStdin
			case "generate":
				hasGenerate = *generate
			}
		})

		if hasUsername && strings.TrimSpace(*username) == "" {
			return errors.New("username must not be empty")
		}

		sources := 0
		if hasPassword {
			sources++
		}
		if hasPasswordFile {
			sources++
		}
		if hasPasswordStdin {
			sources++
		}
		if hasGenerate {
			sources++
		}
		if sources == 0 {
			return errors.New("missing password source: specify one of --password, --password-file, --password-stdin, or --generate")
		}
		if sources > 1 {
			return errors.New("conflicting password flags: specify only one of --password, --password-file, --password-stdin, or --generate")
		}

		var pwd string
		switch {
		case hasPassword:
			pwd = *password
		case hasPasswordFile:
			data, err := os.ReadFile(*passwordFile)
			if err != nil {
				return fmt.Errorf("read password file %q: %w", *passwordFile, err)
			}
			pwd = strings.TrimRight(string(data), "\r\n")
		case hasPasswordStdin:
			data, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
			if err != nil {
				return fmt.Errorf("read password from stdin: %w", err)
			}
			raw := string(data)
			if idx := strings.IndexByte(raw, '\n'); idx >= 0 {
				raw = raw[:idx]
			}
			pwd = strings.TrimRight(raw, "\r")
		}

		res, err := admin.Setup(context.Background(), admin.SetupOptions{
			Upstream: admin.DetectUpstream(*upstream),
			Username: *username,
			Password: pwd,
			Generate: *generate,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(res)
		}
		fmt.Print(res.FormatText())
		return nil

	case "reset":
		fs := flag.NewFlagSet("admin reset", flag.ExitOnError)
		serviceName := fs.String("service-name", admin.DefaultServiceName, "systemd service unit name")
		honkBin := fs.String("honk-bin", admin.DefaultHonkBin, "path to honk-core binary")
		dataDir := fs.String("data-dir", admin.DefaultDataDir, "honk-core data directory")
		start := fs.Bool("start", false, "start honk-core service after reset even if it was stopped")
		dryRun := fs.Bool("dry-run", false, "preview planned reset commands without executing")
		yes := fs.Bool("yes", false, "confirm resetting administrator credentials")
		asJSON := fs.Bool("json", false, "output result as JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}

		res, err := admin.Reset(context.Background(), admin.ResetOptions{
			ServiceName: *serviceName,
			HonkBin:     *honkBin,
			DataDir:     *dataDir,
			Start:       *start,
			DryRun:      *dryRun,
			Yes:         *yes,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(res)
		}
		fmt.Print(res.FormatText())
		return nil

	case "-h", "--help", "help":
		printAdminUsage()
		return nil

	default:
		printAdminUsage()
		return fmt.Errorf("unknown admin subcommand: %s", sub)
	}
}

func printAdminUsage() {
	fmt.Print(`Usage:
  honkd admin status [--upstream <url>] [--json]
  honkd admin setup [--upstream <url>] [--username admin] [--password <pwd> | --password-file <path> | --password-stdin | --generate] [--json]
  honkd admin reset [--service-name honk-core] [--honk-bin /usr/local/bin/honk-core] [--data-dir /var/lib/honk] [--start] [--dry-run] [--yes] [--json]
`)
}

func runDNSEngine(args []string) error {
	if len(args) < 1 {
		printDNSEngineUsage()
		return errors.New("missing dns-engine subcommand (expected: status, enable, disable, warmup, flush, update-cn-ip)")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-h", "--help", "help":
		printDNSEngineUsage()
		return nil
	case "status", "enable", "disable", "warmup", "flush", "update-cn-ip":
	default:
		printDNSEngineUsage()
		return fmt.Errorf("unknown dns-engine subcommand: %s", sub)
	}

	fs := flag.NewFlagSet("dns-engine "+sub, flag.ExitOnError)
	configDir := fs.String("config-dir", mosdns.DefaultConfigDir, "honk-core configuration directory")
	dataDir := fs.String("data-dir", mosdns.DefaultDataDir, "honk-core data directory")
	serviceName := fs.String("service-name", mosdns.DefaultHonkServiceName, "honk-core systemd service unit name")
	asJSON := fs.Bool("json", false, "output result as JSON")
	var packsCSV, domainsCSV *string
	if sub == "warmup" {
		packsCSV = fs.String("packs", "", "comma-separated warmup packs (defaults to configured packs)")
		domainsCSV = fs.String("domains", "", "comma-separated extra domains to warm up")
	}
	if err := fs.Parse(rest); err != nil {
		return err
	}

	mgr := mosdns.NewManager(mosdns.ManagerOptions{
		ConfigDir:       *configDir,
		DataDir:         *dataDir,
		HonkServiceName: *serviceName,
		HonkServiceMgr:  service.NewManager(*serviceName),
	})

	ctx := context.Background()
	writeJSONOut := func(v any) error {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}

	switch sub {
	case "status":
		st := mgr.Status(ctx)
		if *asJSON {
			return writeJSONOut(st)
		}
		fmt.Print(st.FormatText())
		return nil

	case "enable":
		st, err := mgr.Enable(ctx, nil)
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSONOut(st)
		}
		fmt.Print(st.FormatText())
		return nil

	case "disable":
		st, err := mgr.Disable(ctx)
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSONOut(st)
		}
		fmt.Print(st.FormatText())
		return nil

	case "flush":
		flushed, err := mgr.FlushCache(ctx)
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSONOut(map[string]any{
				"ok":      true,
				"flushed": flushed,
			})
		}
		fmt.Printf("flushed DNS engine caches: %s\n", strings.Join(flushed, ", "))
		return nil

	case "warmup":
		var packs, domains []string
		if packsCSV != nil && strings.TrimSpace(*packsCSV) != "" {
			for _, p := range strings.Split(*packsCSV, ",") {
				if p = strings.TrimSpace(p); p != "" {
					packs = append(packs, p)
				}
			}
		}
		if domainsCSV != nil && strings.TrimSpace(*domainsCSV) != "" {
			for _, d := range strings.Split(*domainsCSV, ",") {
				if d = strings.TrimSpace(d); d != "" {
					domains = append(domains, d)
				}
			}
		}
		wctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		res, err := mgr.Warmup(wctx, packs, domains)
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSONOut(res)
		}
		fmt.Print(res.FormatText())
		return nil

	case "update-cn-ip":
		uctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		res, err := mgr.UpdateCNIP(uctx)
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSONOut(res)
		}
		fmt.Print(res.FormatText())
		return nil
	}

	return nil
}

func printDNSEngineUsage() {
	fmt.Print(`Usage:
  honkd dns-engine <status|enable|disable|warmup|flush|update-cn-ip> [flags]

Flags:
  --config-dir <dir>      honk-core configuration directory (default /etc/honk)
  --data-dir <dir>        honk-core data directory (default /var/lib/honk)
  --service-name <unit>   honk-core systemd service unit name (default honk-core)
  --json                  output result as JSON

Warmup-specific flags:
  --packs <p1,p2>         comma-separated scenario packs (youtube,google,ai,github,social,cn)
  --domains <d1,d2>       comma-separated custom domains to pre-warm
`)
}
