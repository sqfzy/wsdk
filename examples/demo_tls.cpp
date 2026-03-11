/**
 * demo_tls.cpp  —  wss:// (TLS WebSocket) 使用示例
 *
 * 运行方式：
 *   sudo ./demo-tls \
 *       --vdev=eth_af_packet0,iface=eth0 \
 *       --no-pci -- \
 *       --local-ip 192.168.1.100 \
 *       --remote-ip 192.168.1.1 \
 *       --remote-port 443 \
 *       --path /ws \
 *       --sni example.com
 */

#include <rte_byteorder.h>
#include <rte_eal.h>

#include <csignal>
#include <cstdlib>
#include <cstring>
#include <print>
#include <string>

#include "wsdk/wsdk.hpp"

static volatile bool g_quit = false;
static void on_signal(int) { g_quit = true; }

int main(int argc, char* argv[]) {
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    int eal_ret = rte_eal_init(argc, argv);
    if (eal_ret < 0) { std::print(stderr, "eal init failed\n"); return 1; }
    argc -= eal_ret; argv += eal_ret;

    // ── 参数解析（简化版）──────────────────────────────────────────────────
    uint32_t    local_ip    = RTE_IPV4(192, 168, 1, 100);
    uint16_t    local_port  = 54321;
    uint32_t    remote_ip   = RTE_IPV4(192, 168, 1, 1);
    uint16_t    remote_port = 443;
    std::string path        = "/ws";
    std::string sni         = "example.com";
    std::string host        = "example.com";

    for (int i = 0; i < argc; ++i) {
        std::string_view a = argv[i];
        auto next = [&]() -> const char* {
            return (i + 1 < argc) ? argv[++i] : "";
        };
        if (a == "--local-ip")    { unsigned p,q,r,s;
                                    std::sscanf(next(),"%u.%u.%u.%u",&p,&q,&r,&s);
                                    local_ip = RTE_IPV4(p,q,r,s); }
        else if (a == "--local-port")  local_port  = std::atoi(next());
        else if (a == "--remote-ip")   { unsigned p,q,r,s;
                                         std::sscanf(next(),"%u.%u.%u.%u",&p,&q,&r,&s);
                                         remote_ip = RTE_IPV4(p,q,r,s); }
        else if (a == "--remote-port") remote_port = std::atoi(next());
        else if (a == "--path")        path = next();
        else if (a == "--sni")         sni  = next();
        else if (a == "--host")        host = next();
    }

    // ── 打开 DPDK 端口 ───────────────────────────────────────────────────────
    wsdk::DpdkPort port;
    try { port = wsdk::DpdkPort::open(); }
    catch (const std::exception& e) {
        std::print(stderr, "DpdkPort::open failed: {}\n", e.what());
        rte_eal_cleanup(); return 1;
    }

    // ── 构建 TlsConn 配置 ────────────────────────────────────────────────────
    //
    //  WsClient 内部默认使用 TcpConn；若要 TLS，需要使用 TlsConn 替换。
    //  这里演示直接使用 TlsConn + 手工驱动（等同于 WsClient 内部逻辑）。
    //
    //  实际项目中可以将 WsClient 模板化（template<class Transport>），
    //  这里为简洁起见直接展示 TlsConn 的使用方式。

    wsdk::ArpResolver arp(port.port_id, port.pool, local_ip, port.mac);

    wsdk::TlsConn::Config tls_cfg{
        .tcp = {
            .port_id     = port.port_id,
            .pool        = port.pool,
            .local_ip    = local_ip,
            .local_port  = local_port,
            .local_mac   = port.mac,
            .remote_ip   = remote_ip,
            .remote_port = remote_port,
            .remote_mac  = {},  // 由 ARP 填充
        },
        .sni         = sni,
        .verify_cert = false,   // 生产环境应设为 true 并提供 CA 证书
    };

    wsdk::WsDecoder decoder;
    std::string http_buf;
    std::string ws_key = wsdk::make_ws_key();
    bool ws_open       = false;

    // ARP 解析完成后启动 TLS 连接
    std::unique_ptr<wsdk::TlsConn> tls;

    arp.resolve(remote_ip, [&](const rte_ether_addr* mac) {
        if (!mac) { std::print(stderr, "ARP failed\n"); g_quit = true; return; }
        tls_cfg.tcp.remote_mac = *mac;
        tls = std::make_unique<wsdk::TlsConn>(tls_cfg);

        tls->on_open([&] {
            // TLS 握手完成，发送 HTTP Upgrade
            std::string req = wsdk::make_upgrade_req(host, path, ws_key);
            tls->write(reinterpret_cast<const uint8_t*>(req.data()),
                       static_cast<uint32_t>(req.size()));
        });

        tls->on_data([&](const uint8_t* d, uint32_t n) {
            if (!ws_open) {
                http_buf.append(reinterpret_cast<const char*>(d), n);
                auto pos = http_buf.find("\r\n\r\n");
                if (pos == std::string::npos) return;
                if (http_buf.find("101") == std::string::npos) {
                    std::print(stderr, "HTTP Upgrade rejected\n");
                    g_quit = true; return;
                }
                if (!wsdk::verify_accept(http_buf, ws_key)) {
                    std::print(stderr, "Bad WS Accept\n");
                    g_quit = true; return;
                }
                ws_open = true;
                std::print("[TLS-WS] OPEN\n");
                // 发一条消息
                const char* hello = "Hello wss!";
                auto frame = wsdk::encode_frame(
                    wsdk::WsOp::Text,
                    reinterpret_cast<const uint8_t*>(hello),
                    std::strlen(hello), true);
                tls->write(frame.data(), static_cast<uint32_t>(frame.size()));
                // 处理握手后可能紧跟的 WS 数据
                size_t ws_start = pos + 4;
                if (ws_start < http_buf.size()) {
                    const uint8_t* extra =
                        reinterpret_cast<const uint8_t*>(http_buf.data()) +
                        ws_start;
                    decoder.feed(extra,
                        static_cast<uint32_t>(http_buf.size() - ws_start),
                        [](wsdk::WsFrame f) {
                            std::print("[TLS-WS] frame op={}\n",
                                       uint8_t(f.opcode));
                        });
                }
                http_buf.clear();
            } else {
                decoder.feed(d, n, [&](wsdk::WsFrame f) {
                    if (f.opcode == wsdk::WsOp::Text)
                        std::print("[TLS-WS] Text: {}\n",
                            std::string_view(
                                reinterpret_cast<const char*>(f.payload.data()),
                                f.payload.size()));
                });
            }
        });

        tls->on_close([&](std::string_view r) {
            std::print("[TLS-WS] closed: {}\n", r);
            g_quit = true;
        });

        tls->connect();
    });

    // ── 主事件循环 ────────────────────────────────────────────────────────────
    while (!g_quit) {
        rte_mbuf* bufs[32];
        uint16_t nb = rte_eth_rx_burst(port.port_id, 0, bufs, 32);
        for (uint16_t i = 0; i < nb; ++i) {
            const uint8_t* p   = rte_pktmbuf_mtod(bufs[i], uint8_t*);
            uint16_t       len = rte_pktmbuf_data_len(bufs[i]);
            arp.tick(p, len);
            if (tls) tls->on_frame(p, len);
            rte_pktmbuf_free(bufs[i]);
        }
        if (tls) tls->tick();
        // ARP 重试
        if (!tls) arp.tick(nullptr, 0);
        rte_delay_us_sleep(100);
    }

    if (tls && ws_open) {
        auto frame = wsdk::encode_frame(wsdk::WsOp::Close, nullptr, 0, true);
        tls->write(frame.data(), static_cast<uint32_t>(frame.size()));
        tls->close();
    }
    port.close();
    rte_eal_cleanup();
    return 0;
}