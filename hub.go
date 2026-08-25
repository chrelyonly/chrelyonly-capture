package main

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// Hub handles all WebSocket connections and broadcasts packet data.
type Hub struct {
	clients   map[*websocket.Conn]bool
	broadcast chan PacketData
	mu        sync.Mutex
}

func NewHub() *Hub {
	return &Hub{
		broadcast: make(chan PacketData, 1000),
		clients:   make(map[*websocket.Conn]bool),
	}
}

func (h *Hub) Run() {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case packet := <-h.broadcast:
			h.mu.Lock()
			data, err := json.Marshal(packet)
			if err == nil {
				for client := range h.clients {
					err := client.WriteMessage(websocket.TextMessage, data)
					if err != nil {
						client.Close()
						delete(h.clients, client)
					}
				}
			}
			h.mu.Unlock()
		case <-ticker.C:
			h.mu.Lock()
			for client := range h.clients {
				err := client.WriteMessage(websocket.TextMessage, []byte(`{"type": "system", "message": "heartbeat"}`))
				if err != nil {
					client.Close()
					delete(h.clients, client)
				}
			}
			h.mu.Unlock()
		}
	}
}

func (h *Hub) Register(conn *websocket.Conn) {
	h.mu.Lock()
	h.clients[conn] = true
	h.mu.Unlock()
	// Send initial connection status
	_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"type": "system", "message": "connected"}`))
}

func (h *Hub) Unregister(conn *websocket.Conn) {
	h.mu.Lock()
	if _, ok := h.clients[conn]; ok {
		delete(h.clients, conn)
		conn.Close()
	}
	h.mu.Unlock()
}

func (h *Hub) Broadcast(packet PacketData) {
	h.broadcast <- packet
}
