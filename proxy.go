package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/elazarl/goproxy"
)

// PacketData represents an intercepted HTTP transaction.
type PacketData struct {
	ID           int64               `json:"id"`
	IsBreakpoint bool                `json:"is_breakpoint"`
	Method       string              `json:"method"`
	URL          string              `json:"url"`
	StatusCode   int                 `json:"status_code"`
	ReqHeaders   map[string][]string `json:"req_headers"`
	RespHeaders  map[string][]string `json:"resp_headers"`
	ReqBody      string              `json:"req_body"`
	RespBody     string              `json:"resp_body"`
	DurationMs   int64               `json:"duration_ms"`
}

// BreakpointCommand is sent from the client to resolve a held packet.
type BreakpointCommand struct {
	PacketID int64               `json:"packet_id"`
	Action   string              `json:"action"` // "forward", "drop"
	Headers  map[string][]string `json:"headers"`
	Body     string              `json:"body"`
}

func setupProxyEngine(bm *BreakpointManager, h *Hub) *goproxy.ProxyHttpServer {
	proxy := goproxy.NewProxyHttpServer()
	proxy.Verbose = false

	// CA Configuration
	certPem, _ := os.ReadFile("source/ca.pem")
	keyPem, _ := os.ReadFile("source/ca.key")
	caCert, _ := tls.X509KeyPair(certPem, keyPem)
	if caCert.Leaf == nil {
		leaf, _ := x509.ParseCertificate(caCert.Certificate[0])
		caCert.Leaf = leaf
	}
	goproxy.GoproxyCa = caCert
	goproxy.OkConnect = &goproxy.ConnectAction{
		Action: goproxy.ConnectMitm,
		TLSConfig: func(host string, ctx *goproxy.ProxyCtx) (*tls.Config, error) {
			cfg, _ := goproxy.TLSConfigFromCA(&goproxy.GoproxyCa)(host, ctx)
			cfg.InsecureSkipVerify = true
			return cfg, nil
		},
	}
	proxy.OnRequest().HandleConnect(goproxy.AlwaysMitm)

	var counter int64

	// Request Interception
	proxy.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		id := atomic.AddInt64(&counter, 1)
		ctx.UserData = map[string]interface{}{"startTime": time.Now(), "packetID": id}

		if req.Body != nil {
			bodyBytes, _ := io.ReadAll(req.Body)
			_ = string(bodyBytes) // Prevent unused warning if needed, though better just remove if truly unused
			req.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
		}

		// Apply Static Rewrites for Request
		for _, rule := range bm.GetActiveRules() {
			if rule.Action == "rewrite" && rule.Target == "request" && strings.Contains(req.URL.String(), rule.Keyword) {
				if rule.RewriteBody != "" {
					req.Body = io.NopCloser(strings.NewReader(rule.RewriteBody))
					req.ContentLength = int64(len(rule.RewriteBody))
				}
				for k, v := range rule.RewriteHeaders {
					req.Header[k] = v
				}
			}
		}
		return req, nil
	})

	// Response Interception
	proxy.OnResponse().DoFunc(func(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
		if resp == nil || ctx.UserData == nil {
			return resp
		}
		userData := ctx.UserData.(map[string]interface{})
		startTime := userData["startTime"].(time.Time)
		id := userData["packetID"].(int64)

		var respBodyStr string
		if resp.Body != nil {
			bodyBytes, _ := io.ReadAll(resp.Body)
			respBodyStr = string(bodyBytes)
			resp.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
		}

		// Apply Static Rewrites for Response
		for _, rule := range bm.GetActiveRules() {
			if rule.Action == "rewrite" && rule.Target == "response" && strings.Contains(ctx.Req.URL.String(), rule.Keyword) {
				if rule.RewriteStatus != 0 {
					resp.StatusCode = rule.RewriteStatus
				}
				if rule.RewriteBody != "" {
					resp.Body = io.NopCloser(strings.NewReader(rule.RewriteBody))
					resp.ContentLength = int64(len(rule.RewriteBody))
					respBodyStr = rule.RewriteBody
				}
				for k, v := range rule.RewriteHeaders {
					resp.Header[k] = v
				}
			}
		}

		h.Broadcast(PacketData{
			ID:          id,
			Method:      ctx.Req.Method,
			URL:         ctx.Req.URL.String(),
			StatusCode:  resp.StatusCode,
			ReqHeaders:  ctx.Req.Header,
			RespHeaders: resp.Header,
			RespBody:    respBodyStr,
			DurationMs:  time.Since(startTime).Milliseconds(),
		})
		return resp
	})

	return proxy
}
