```
┌─────────────────────────────────── TLS (wss://) ──────────────────────────┐
│                                                                            │
│  WsClient::do_tcp_connect()                                               │
│       └─ 创建 TlsConn(TcpConn::Config + sni)                             │
│              │                                                             │
│  TCP EST → TlsConn::do_handshake() → mbedtls_ssl_handshake()             │
│              │  Bio send  →  TcpConn::write()  →  DPDK TX                │
│              │  Bio recv  ←  rx_buf_  ←  TcpConn::on_data()  ←  DPDK RX │
│              │                                                             │
│  TLS OK → app_open_cb_() → WsClient 发 HTTP Upgrade                      │
│           app_data_cb_() → WsClient 解析 WS 帧                           │
└────────────────────────────────────────────────────────────────────────────┘

┌───────────────────────── 多连接 (MultiWsClient) ───────────────────────────┐
│                                                                            │
│  tick() → rte_eth_rx_burst() → dispatch(frame)                           │
│                  │                                                         │
│                  ├─ ARP 帧  → 广播给所有 ARP_RESOLVING 连接               │
│                  │                                                         │
│                  └─ TCP 帧  → 解析五元组 key                              │
│                                    │                                       │
│                         conns_[key].tcp->on_frame()                       │
│                                    │                                       │
│                         per-conn 独立状态机 / WS decoder                  │
└────────────────────────────────────────────────────────────────────────────┘

┌──────────────────────── 多核 (WsMcEngine) ─────────────────────────────────┐
│                                                                            │
│  主核 (lcore 0)                worker lcore 1        worker lcore 2       │
│  ───────────────               ──────────────         ──────────────       │
│  engine.send_to_lcore(1, msg)  ring_in[1] → dequeue  ring_in[2] → …      │
│                          ↓         └─ cli.send_text()                     │
│                       ring_in[1]                                           │
│                                                                            │
│  engine.poll_output(handler)   ring_out[1] ← on_message  ring_out[2] ←… │
│          ↑                          └─ cli.tick() (DPDK RX/TX)           │
│       ring_out[1/2]                                                        │
└────────────────────────────────────────────────────────────────────────────┘
```
