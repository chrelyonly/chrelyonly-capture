package main

import (
	"strings"
	"sync"
)

type Rule struct {
	Name           string              `json:"name"`
	Enabled        bool                `json:"enabled"`
	Keyword        string              `json:"keyword"`
	Action         string              `json:"action"` // "intercept", "rewrite", "block"
	Target         string              `json:"target"` // "url", "request", "response"
	RewriteStatus  int                 `json:"rewrite_status"`
	RewriteHeaders map[string][]string `json:"rewrite_headers"`
	RewriteBody    string              `json:"rewrite_body"`
}

func (bm *BreakpointManager) GetActiveRules() []Rule {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	active := make([]Rule, 0)
	for _, r := range bm.rules {
		if r.Enabled {
			active = append(active, r)
		}
	}
	return active
}

func (bm *BreakpointManager) GetRewriteRule(urlStr string) (string, bool) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	for _, rule := range bm.rules {
		if rule.Action == "rewrite" && rule.Keyword != "" && strings.Contains(urlStr, rule.Keyword) {
			return rule.RewriteBody, true
		}
	}
	return "", false
}

type BreakpointManager struct {
	pendingRequests sync.Map
	rules           []Rule
	mu              sync.Mutex
}

func NewBreakpointManager() *BreakpointManager {
	return &BreakpointManager{
		rules: make([]Rule, 0),
	}
}

func (bm *BreakpointManager) SetRules(rules []Rule) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.rules = rules
}

func (bm *BreakpointManager) ShouldInterceptRequest(urlStr string) bool {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	for _, rule := range bm.rules {
		if rule.Keyword != "" && strings.Contains(urlStr, rule.Keyword) {
			return rule.Action == "intercept" && (rule.Target == "request" || rule.Target == "both")
		}
	}
	return false
}

func (bm *BreakpointManager) ShouldInterceptResponse(urlStr string) bool {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	for _, rule := range bm.rules {
		if rule.Keyword != "" && strings.Contains(urlStr, rule.Keyword) {
			return rule.Action == "intercept" && (rule.Target == "response" || rule.Target == "both")
		}
	}
	return false
}

func (bm *BreakpointManager) Hold(packetID int64) BreakpointCommand {
	ch := make(chan BreakpointCommand)
	bm.pendingRequests.Store(packetID, ch)
	cmd := <-ch
	bm.pendingRequests.Delete(packetID)
	return cmd
}

func (bm *BreakpointManager) Resolve(cmd BreakpointCommand) bool {
	if ch, ok := bm.pendingRequests.Load(cmd.PacketID); ok {
		ch.(chan BreakpointCommand) <- cmd
		return true
	}
	return false
}
