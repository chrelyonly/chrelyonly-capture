package main

import (
	"crypto/tls"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/sys/windows/registry"
)

type SetRulesRequest struct {
	Rules []Rule `json:"rules"`
}

type ToggleProxyRequest struct {
	Enable bool `json:"enable"`
}

var (
	hub       = NewHub()
	bpManager = NewBreakpointManager()
	upgrader  = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
)

func SetWinProxy(enable bool, proxyServer string) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.SET_VALUE)
	if err != nil {
		log.Println("[SysProxy Err]", err)
		return err
	}
	defer key.Close()

	if enable {
		_ = key.SetDWordValue("ProxyEnable", 1)
		_ = key.SetStringValue("ProxyServer", proxyServer)
		log.Printf("[SysProxy] 已开启系统代理: %s\n", proxyServer)
	} else {
		_ = key.SetDWordValue("ProxyEnable", 0)
		log.Println("[SysProxy] 已关闭系统代理")
	}
	return nil
}

func main() {
	go hub.Run()
	proxy := setupProxyEngine(bpManager, hub)

	// Restore system proxy state
	_ = SetWinProxy(false, "")

	// 1. Proxy service (8899)
	go func() {
		log.Println("[Proxy] 运行在 127.0.0.1:8899")
		_ = http.ListenAndServe("127.0.0.1:8899", proxy)
	}()

	// 2. Control API & WebSocket (9000)
	mux := http.NewServeMux()

	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		hub.Register(conn)
		defer hub.Unregister(conn)

		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				break
			}
			var cmd BreakpointCommand
			if err := json.Unmarshal(msg, &cmd); err == nil {
				bpManager.Resolve(cmd)
			}
		}
	})

	mux.HandleFunc("/api/proxy/system", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", 405)
			return
		}
		var req ToggleProxyRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = SetWinProxy(req.Enable, "127.0.0.1:8899")
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"code": 0, "message": "success"}`))
	})

	mux.HandleFunc("/api/breakpoint/rules", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", 405)
			return
		}
		var req SetRulesRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		bpManager.SetRules(req.Rules)
		log.Printf("[Rule] 更新了 %d 条断点规则\n", len(req.Rules))
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"code": 0, "message": "rules updated"}`))
	})

	mux.HandleFunc("/api/request/repeat", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", 405)
			return
		}
		var packet PacketData
		_ = json.NewDecoder(r.Body).Decode(&packet)

		go func() {
			proxyURL, _ := url.Parse("http://127.0.0.1:8899")
			client := &http.Client{
				Transport: &http.Transport{
					Proxy:           http.ProxyURL(proxyURL),
					TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
				},
				Timeout: 30 * time.Second,
			}
			req, err := http.NewRequest(packet.Method, packet.URL, strings.NewReader(packet.ReqBody))
			if err != nil {
				return
			}
			for k, values := range packet.ReqHeaders {
				for _, v := range values {
					req.Header.Add(k, v)
				}
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
		}()

		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"code": 0, "message": "request repeated"}`))
	})

	log.Println("[Control API] 运行在 http://127.0.0.1:9000")
	_ = http.ListenAndServe("127.0.0.1:9000", mux)
}
