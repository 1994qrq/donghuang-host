package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"donghuang/hostweb"
	"donghuang/internal/defense"
	"donghuang/internal/diagnostic"
	"donghuang/internal/hostagent"
	"donghuang/internal/intelligence"
	"donghuang/internal/vuln"
)

// Run is the only production startup path. Both command names are aliases.
func Run(args []string) error {
	// Keep headroom within the installed 256 MiB cgroup while streaming large
	// security feeds. Respect an operator-provided Go memory limit.
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(160 << 20)
	}
	if len(args) > 0 && args[0] == "storage" {
		return runStorage(args[1:])
	}
	if len(args) == 1 && args[0] == "--snapshot-item-limit" {
		fmt.Println(vuln.SnapshotItemLimit)
		return nil
	}
	if len(args) == 1 && args[0] == "--snapshot-read-limit" {
		fmt.Println(vuln.SnapshotReadLimit())
		return nil
	}
	flag := flag.NewFlagSet("donghuang", flag.ContinueOnError)
	configPath := flag.String("config", "/etc/donghuang/host.json", "host agent configuration")
	data := flag.String("data", "/var/lib/donghuang-host", "private state directory")
	listen := flag.String("listen", "127.0.0.1:18083", "local console address; console.json decides whether it is also open to other machines")
	replay := flag.String("replay", "", "offline journald JSONL file; observation only")
	hostRoot := flag.String("root", "/", "Linux host root for behavior snapshots")
	printRules := flag.Bool("print-network-rules", false, "print configured nftables rules without applying them")
	webConfig := flag.String("web-config", "", "optional HTTP sensor configuration; disabled by default")
	webListen := flag.String("web-listen", "127.0.0.1:18080", "optional loopback HTTP sensor listener behind the existing ingress")
	if err := flag.Parse(args); err != nil {
		return err
	}
	if *printRules {
		c, err := hostagent.LoadConfig(*configPath)
		if err != nil {
			return err
		}
		fmt.Print((&hostagent.Firewall{Config: c}).Rules(false))
		return nil
	}
	if runtime.GOOS != "linux" && *replay == "" {
		return fmt.Errorf("主机实时采集仅支持 Linux；其他平台只能显式使用 --replay 离线验证")
	}
	host, _, err := net.SplitHostPort(*listen)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("--listen 只接受本机地址；要从公网打开，请运行 sudo donghuang web on")
	}
	c, err := hostagent.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	a, err := hostagent.NewWithConfig(c, *data, *replay != "", *configPath)
	if err != nil {
		return err
	}
	if *replay == "" {
		logs, e := diagnostic.Open(filepath.Join(*data, "diagnostics"))
		if e != nil {
			return fmt.Errorf("无法初始化有界运行日志: %w", e)
		}
		previous := log.Writer()
		log.Printf("donghuang diagnostics: %s (16 MiB maximum, 7 days)", filepath.Join(*data, "diagnostics/agent.log"))
		log.SetOutput(logs)
		defer func() { log.SetOutput(previous); logs.Close() }()
	}
	// Loading durable snapshots creates temporary decoding buffers. Return their
	// unused pages before live collectors and requests begin; do not run periodic
	// forced GC or change an operator's GOMEMLIMIT/GOGC settings.
	var startupBefore, startupAfter runtime.MemStats
	runtime.ReadMemStats(&startupBefore)
	releaseStarted := time.Now()
	debug.FreeOSMemory()
	runtime.ReadMemStats(&startupAfter)
	log.Printf("donghuang-startup memory_release_ms=%d heap_before_bytes=%d heap_after_bytes=%d idle_unreleased_before_bytes=%d idle_unreleased_after_bytes=%d gc_cycles=%d",
		time.Since(releaseStarted).Milliseconds(), startupBefore.HeapAlloc, startupAfter.HeapAlloc,
		startupBefore.HeapIdle-startupBefore.HeapReleased, startupAfter.HeapIdle-startupAfter.HeapReleased,
		startupAfter.NumGC-startupBefore.NumGC)
	if *replay == "" {
		if err = a.InitSensors(filepath.Clean(*hostRoot)); err != nil {
			return err
		}
	}
	token := strings.TrimSpace(os.Getenv("DONGHUANG_HOST_TOKEN"))
	tokenPath := filepath.Join(*data, "admin.token")
	if token == "" {
		b, err := os.ReadFile(tokenPath)
		if os.IsNotExist(err) {
			b = make([]byte, 32)
			if _, err = rand.Read(b); err != nil {
				return err
			}
			b = []byte(hex.EncodeToString(b))
			if err = os.WriteFile(tokenPath, b, 0600); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		token = strings.TrimSpace(string(b))
	}
	if len(token) < 32 {
		return fmt.Errorf("主机控制台令牌至少需要 32 个字符")
	}
	listener, remote, err := openConsole(*listen, filepath.Join(filepath.Dir(*configPath), "console.json"), *data)
	if err != nil {
		return err
	}
	defer listener.Close()
	// Port 0 is resolved by the listener; the console compares against loopback.
	_, consolePort, _ := net.SplitHostPort(listener.Addr().String())
	consoleAddress := net.JoinHostPort(host, consolePort)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	a.StartReadModels(ctx)
	defer a.StopReadModels()
	if *replay == "" {
		go a.MonitorResources(ctx, filepath.Clean(*hostRoot))
		// The persistence set is watched directly rather than inferred from
		// journald: a cron entry or an authorized_keys line leaves no other
		// trace that is reliable.
		go a.StartFileIntegrity(ctx)
		// Process starts come from the kernel tracepoint, not from journald:
		// journald is rate limited and misses processes that live briefly.
		go a.StartKernelEvents(ctx)
	}
	server := &http.Server{Handler: remoteGate(remote, token, consoleAddress, hostagent.Handler(a, token, consoleAddress, hostweb.Assets)), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	serverErr := make(chan error, 2)
	var webServer *http.Server
	if *webConfig != "" {
		if *replay != "" {
			return fmt.Errorf("离线回放不启动可选 HTTP 传感器")
		}
		webHost, _, parseErr := net.SplitHostPort(*webListen)
		webIP := net.ParseIP(webHost)
		if parseErr != nil || webIP == nil || !webIP.IsLoopback() {
			return fmt.Errorf("HTTP 传感器当前只接受回环地址，请通过现有入口接入")
		}
		wc, loadErr := defense.LoadConfig(*webConfig)
		if loadErr != nil {
			return loadErr
		}
		// P1 reuses providers for asset profiling. Automatic incident-model triggers
		// remain off until the P6 authorization chain is connected to this console.
		wc.Jev.Enabled = false
		wc.LLM.Enabled = false
		wc.Mail.Enabled = false
		engine, engineErr := defense.NewEngine(wc, filepath.Join(*data, "http-sensor"))
		if engineErr != nil {
			return engineErr
		}
		defer engine.Close()
		engine.SetProviderBudget(a.ProviderBudget())
		queue := intelligence.NewQueue[defense.Event](64)
		engine.SetEventSink(func(event defense.Event) {
			if event.Kind == "request" && len(event.Signals) > 0 {
				if !queue.TryPush(event) {
					a.WebSensorDropped()
				}
			}
		})
		webListener, bindErr := net.Listen("tcp", *webListen)
		if bindErr != nil {
			return bindErr
		}
		defer webListener.Close()
		webServer = &http.Server{Handler: engine, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32768}
		a.WebSensorState("active")
		go func() { serverErr <- webServer.Serve(webListener) }()
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case event := <-queue:
					_ = a.RecordSensorEvent(ctx, hostagent.Event{ID: "web-" + event.RequestID, Time: event.Time, Kind: "web_rule_hit", Source: "http:" + event.SourceRef, Summary: "HTTP 协议规则命中；需核对业务请求", Detail: fmt.Sprintf("HTTP %s；状态 %d；模块动作 %s；信号 %s", event.Method, event.Status, event.Action, strings.Join(event.Signals, ", "))})
				}
			}
		}()
	}
	go func() { serverErr <- server.Serve(listener) }()
	collectorDone := make(chan struct{})
	behaviorDone := make(chan struct{})
	inventoryDone := make(chan struct{})
	vulnDone := make(chan struct{})
	logsDone := make(chan struct{})
	go func() {
		defer close(logsDone)
		if *replay == "" {
			a.MonitorWebLogs(ctx, filepath.Clean(*hostRoot))
		}
	}()
	go func() {
		defer close(vulnDone)
		if *replay == "" {
			a.MonitorVulnerabilities(ctx, filepath.Clean(*hostRoot))
		}
	}()
	go func() {
		defer close(collectorDone)
		if *replay != "" {
			f, err := os.Open(*replay)
			if err != nil {
				a.CollectorState("error", "无法读取离线样本")
				return
			}
			defer f.Close()
			if err = a.Replay(ctx, f); err != nil {
				log.Printf("回放失败: %v", err)
			}
			return
		}
		if err := a.InitNetwork(ctx, hostagent.NFTRunner{Path: "/usr/sbin/nft"}); err != nil {
			log.Printf("网络监测未启动: %v", err)
		}
		a.Collect(ctx, "/usr/bin/journalctl")
	}()
	if *replay == "" {
		a.UseServiceControl(filepath.Join(*data, "service-requests"))
		go a.MonitorNotifications(ctx)
		go a.MonitorEmergency(ctx)
		go a.MonitorAutonomy(ctx)
		go a.MonitorBlockEffects(ctx)
	}
	go func() {
		defer close(behaviorDone)
		if *replay == "" {
			a.MonitorBehavior(ctx, filepath.Clean(*hostRoot))
		}
	}()
	go func() {
		defer close(inventoryDone)
		if *replay == "" {
			a.MonitorInventory(ctx, filepath.Clean(*hostRoot))
		}
	}()
	log.Printf("东皇钟 Linux 主机代理；模式=%s；控制台=http://%s；公网访问=%t；令牌文件=%s；离线回放=%t", c.Mode, consoleAddress, remote.Remote, tokenPath, *replay != "")
	select {
	case <-ctx.Done():
	case err = <-serverErr:
		if err != http.ErrServerClosed {
			stop()
		}
	}
	a.CollectorState("stopped", "代理正在停止")
	a.BehaviorState("stopped", "代理正在停止")
	stop()
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a.StopReadModels()
	_ = server.Shutdown(shutdown)
	if webServer != nil {
		_ = webServer.Shutdown(shutdown)
	}
	select {
	case <-collectorDone:
	case <-shutdown.Done():
	}
	select {
	case <-behaviorDone:
	case <-shutdown.Done():
	}
	select {
	case <-inventoryDone:
	case <-shutdown.Done():
	}
	select {
	case <-vulnDone:
	case <-shutdown.Done():
	}
	select {
	case <-logsDone:
	case <-shutdown.Done():
	}
	_ = a.WaitReadModels(shutdown)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
