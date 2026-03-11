#pragma once
/**
 * wsdk/multi_conn.hpp  —  多连接 WebSocket 客户端
 *
 * 设计：
 *  FiveTuple    : {src_ip, src_port, dst_ip, dst_port, proto} 作为连接 key
 *  MultiWsClient: 内部维护 unordered_map<FiveTuple, WsConnCtx>，
 *                 tick() 中收包后按五元组分发给对应连接，
 *                 支持同时建立 N 条 WebSocket 连接（到不同服务器/端口）。
 *
 * 用法：
 *   MultiWsClient mc(port);
 *   auto id = mc.connect({...});     // 返回 FiveTuple id
 *   mc.send_text(id, "hello");
 *   while (true) mc.tick();
 */

#include <rte_ether.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

#include "arp.hpp"
#include "tcp.hpp"
#include "util.hpp"
#include "ws_client.hpp"
#include "ws_codec.hpp"

namespace wsdk {

// ─── 五元组 ──────────────────────────────────────────────────────────────────
struct FiveTuple {
    uint32_t src_ip;
    uint16_t src_port;
    uint32_t dst_ip;
    uint16_t dst_port;
    uint8_t  proto = IPPROTO_TCP;

    bool operator==(const FiveTuple& o) const noexcept {
        return src_ip == o.src_ip && src_port == o.src_port &&
               dst_ip == o.dst_ip && dst_port == o.dst_port &&
               proto  == o.proto;
    }
};

struct FiveTupleHash {
    size_t operator()(const FiveTuple& t) const noexcept {
        // FNV-1a 简易变体
        size_t h = 2166136261ULL;
        auto mix = [&](uint64_t v) {
            h ^= v;
            h *= 1099511628211ULL;
        };
        mix(t.src_ip);
        mix((uint32_t(t.src_port) << 16) | t.dst_port);
        mix(t.dst_ip);
        mix(t.proto);
        return h;
    }
};

// ─── 单条连接上下文 ──────────────────────────────────────────────────────────
struct WsConnCtx {
    FiveTuple              key;
    WsState                state  = WsState::IDLE;
    std::unique_ptr<ArpResolver> arp;
    std::unique_ptr<TcpConn>     tcp;
    WsDecoder              decoder;
    std::string            ws_key;
    std::string            http_buf;
    WsClient::ConnectOpts  opts;

    OnOpenCb    on_open;
    OnMessageCb on_message;
    OnCloseCb   on_close;
    OnErrorCb   on_error;
};

// ─── MultiWsClient ───────────────────────────────────────────────────────────
class MultiWsClient {
   public:
    explicit MultiWsClient(DpdkPort& port) : port_(port) {}

    // ── 注册新连接（返回 FiveTuple 作为句柄） ────────────────────────────────
    FiveTuple connect(WsClient::ConnectOpts opts,
                      OnOpenCb    on_open    = {},
                      OnMessageCb on_message = {},
                      OnCloseCb   on_close   = {},
                      OnErrorCb   on_error   = {}) {
        FiveTuple key{
            .src_ip   = opts.local_ip,
            .src_port = opts.local_port,
            .dst_ip   = opts.remote_ip,
            .dst_port = opts.remote_port,
        };
        if (conns_.count(key))
            throw std::runtime_error("duplicate five-tuple connection");

        auto& ctx         = conns_[key];
        ctx.key           = key;
        ctx.opts          = opts;
        ctx.on_open       = std::move(on_open);
        ctx.on_message    = std::move(on_message);
        ctx.on_close      = std::move(on_close);
        ctx.on_error      = std::move(on_error);
        ctx.ws_key        = make_ws_key();
        ctx.state         = WsState::ARP_RESOLVING;

        // ARP or direct
        bool mac_known = false;
        for (auto b : opts.remote_mac.addr_bytes) if (b) { mac_known = true; break; }

        if (mac_known) {
            do_tcp_connect(ctx, opts.remote_mac);
        } else {
            ctx.arp = std::make_unique<ArpResolver>(
                port_.port_id, port_.pool, opts.local_ip, port_.mac);
            ctx.arp->resolve(opts.remote_ip,
                [this, key](const rte_ether_addr* mac) {
                    auto it = conns_.find(key);
                    if (it == conns_.end()) return;
                    if (!mac) {
                        emit_error(it->second, "ARP failed");
                        it->second.state = WsState::CLOSED;
                        return;
                    }
                    do_tcp_connect(it->second, *mac);
                });
        }
        return key;
    }

    // ── 发送接口 ─────────────────────────────────────────────────────────────
    bool send_text(const FiveTuple& id, std::string_view text) {
        auto it = conns_.find(id);
        if (it == conns_.end()) return false;
        return send_ws_frame(it->second, WsOp::Text,
                             reinterpret_cast<const uint8_t*>(text.data()),
                             text.size());
    }

    bool send_binary(const FiveTuple& id, const void* data, size_t len) {
        auto it = conns_.find(id);
        if (it == conns_.end()) return false;
        return send_ws_frame(it->second, WsOp::Binary,
                             static_cast<const uint8_t*>(data), len);
    }

    bool send_ping(const FiveTuple& id,
                   const void* data = nullptr, size_t len = 0) {
        auto it = conns_.find(id);
        if (it == conns_.end()) return false;
        return send_ws_frame(it->second, WsOp::Ping,
                             static_cast<const uint8_t*>(data), len);
    }

    void close(const FiveTuple& id,
               uint16_t code = 1000, std::string_view reason = "") {
        auto it = conns_.find(id);
        if (it == conns_.end()) return;
        auto& ctx = it->second;
        if (ctx.state != WsState::OPEN) return;
        ctx.state = WsState::CLOSING;
        std::vector<uint8_t> pl;
        pl.push_back((code >> 8) & 0xFF);
        pl.push_back(code & 0xFF);
        pl.insert(pl.end(), reason.begin(), reason.end());
        send_ws_frame(ctx, WsOp::Close, pl.data(), pl.size());
    }

    WsState state(const FiveTuple& id) const {
        auto it = conns_.find(id);
        return (it == conns_.end()) ? WsState::CLOSED : it->second.state;
    }

    // ── 主循环：收包 → 按五元组分发 ─────────────────────────────────────────
    void tick() {
        rte_mbuf* bufs[64];
        uint16_t nb = rte_eth_rx_burst(port_.port_id, 0, bufs, 64);

        for (uint16_t i = 0; i < nb; ++i) {
            const uint8_t* p   = rte_pktmbuf_mtod(bufs[i], uint8_t*);
            uint16_t       len = rte_pktmbuf_data_len(bufs[i]);

            // 解析以太帧，提取五元组，分发
            dispatch(p, len);

            rte_pktmbuf_free(bufs[i]);
        }

        // 驱动所有连接的 TCP 重传时钟 & ARP 重试
        for (auto& [key, ctx] : conns_) {
            if (ctx.tcp)  ctx.tcp->tick();
            if (ctx.arp && ctx.state == WsState::ARP_RESOLVING)
                ctx.arp->tick(nullptr, 0);
        }
    }

    size_t conn_count() const { return conns_.size(); }

   private:
    // ── 按五元组分发入帧 ─────────────────────────────────────────────────────
    void dispatch(const uint8_t* frame, uint16_t flen) {
        if (flen < sizeof(rte_ether_hdr) + sizeof(rte_ipv4_hdr) +
                       sizeof(rte_tcp_hdr))
            return;

        const auto* eth = reinterpret_cast<const rte_ether_hdr*>(frame);
        uint16_t etype  = rte_be_to_cpu_16(eth->ether_type);

        // ARP 广播：喂给所有处于 ARP_RESOLVING 的连接
        if (etype == RTE_ETHER_TYPE_ARP) {
            for (auto& [key, ctx] : conns_) {
                if (ctx.arp) ctx.arp->tick(frame, flen);
            }
            return;
        }
        if (etype != RTE_ETHER_TYPE_IPV4) return;

        const auto* ip = reinterpret_cast<const rte_ipv4_hdr*>(eth + 1);
        if (ip->next_proto_id != IPPROTO_TCP) return;

        uint32_t ip_hlen = (ip->version_ihl & 0x0F) << 2;
        const auto* tcp = reinterpret_cast<const rte_tcp_hdr*>(
            reinterpret_cast<const uint8_t*>(ip) + ip_hlen);

        // TCP: 入帧的 src = remote，dst = local
        FiveTuple key{
            .src_ip   = rte_be_to_cpu_32(ip->dst_addr),   // local ip
            .src_port = rte_be_to_cpu_16(tcp->dst_port),  // local port
            .dst_ip   = rte_be_to_cpu_32(ip->src_addr),   // remote ip
            .dst_port = rte_be_to_cpu_16(tcp->src_port),  // remote port
            .proto    = IPPROTO_TCP,
        };

        auto it = conns_.find(key);
        if (it == conns_.end()) return;

        if (it->second.tcp) it->second.tcp->on_frame(frame, flen);
    }

    // ── 建立 TCP 连接 ─────────────────────────────────────────────────────────
    void do_tcp_connect(WsConnCtx& ctx, const rte_ether_addr& remote_mac) {
        ctx.state = WsState::TCP_CONNECTING;
        TcpConn::Config cfg{
            .port_id    = port_.port_id,
            .pool       = port_.pool,
            .local_ip   = ctx.opts.local_ip,
            .local_port = ctx.opts.local_port,
            .local_mac  = port_.mac,
            .remote_ip  = ctx.opts.remote_ip,
            .remote_port= ctx.opts.remote_port,
            .remote_mac = remote_mac,
        };
        ctx.tcp = std::make_unique<TcpConn>(cfg);

        ctx.tcp->on_open([this, key = ctx.key] {
            auto it = conns_.find(key);
            if (it == conns_.end()) return;
            auto& c = it->second;
            c.state = WsState::WS_HANDSHAKING;
            std::string req = make_upgrade_req(c.opts.host, c.opts.path,
                                               c.ws_key, c.opts.protocols);
            c.tcp->write(reinterpret_cast<const uint8_t*>(req.data()),
                         static_cast<uint32_t>(req.size()));
        });

        ctx.tcp->on_data([this, key = ctx.key](const uint8_t* d, uint32_t n) {
            auto it = conns_.find(key);
            if (it == conns_.end()) return;
            handle_tcp_data(it->second, d, n);
        });

        ctx.tcp->on_close([this, key = ctx.key](std::string_view r) {
            auto it = conns_.find(key);
            if (it == conns_.end()) return;
            auto& c = it->second;
            bool was_open = (c.state == WsState::OPEN ||
                             c.state == WsState::CLOSING);
            c.state = WsState::CLOSED;
            if (was_open && c.on_close) c.on_close(1006, r);
        });

        ctx.tcp->connect();
    }

    // ── TCP 数据到达：HTTP 握手 or WS 帧 ─────────────────────────────────────
    void handle_tcp_data(WsConnCtx& ctx,
                         const uint8_t* data, uint32_t len) {
        if (ctx.state == WsState::WS_HANDSHAKING) {
            ctx.http_buf.append(reinterpret_cast<const char*>(data), len);
            auto hdr_end = ctx.http_buf.find("\r\n\r\n");
            if (hdr_end == std::string::npos) return;

            if (ctx.http_buf.find("101") == std::string::npos) {
                emit_error(ctx, "HTTP Upgrade rejected");
                ctx.state = WsState::CLOSED;
                if (ctx.tcp) ctx.tcp->close();
                return;
            }
            if (!verify_accept(ctx.http_buf, ctx.ws_key)) {
                emit_error(ctx, "Bad Sec-WebSocket-Accept");
                ctx.state = WsState::CLOSED;
                if (ctx.tcp) ctx.tcp->close();
                return;
            }
            ctx.state = WsState::OPEN;
            if (ctx.on_open) ctx.on_open();

            size_t ws_start = hdr_end + 4;
            if (ws_start < ctx.http_buf.size()) {
                const uint8_t* extra =
                    reinterpret_cast<const uint8_t*>(ctx.http_buf.data()) +
                    ws_start;
                uint32_t extra_len =
                    static_cast<uint32_t>(ctx.http_buf.size() - ws_start);
                ctx.decoder.feed(extra, extra_len,
                    [this, &ctx](WsFrame f) {
                        handle_ws_frame(ctx, std::move(f));
                    });
            }
            ctx.http_buf.clear();
            return;
        }

        if (ctx.state == WsState::OPEN || ctx.state == WsState::CLOSING) {
            ctx.decoder.feed(data, len,
                [this, &ctx](WsFrame f) {
                    handle_ws_frame(ctx, std::move(f));
                });
        }
    }

    // ── WebSocket 帧处理 ──────────────────────────────────────────────────────
    void handle_ws_frame(WsConnCtx& ctx, WsFrame frame) {
        switch (frame.opcode) {
            case WsOp::Text:
            case WsOp::Binary: {
                if (ctx.state != WsState::OPEN) break;
                WsMessage msg;
                msg.type    = (frame.opcode == WsOp::Text) ? MsgType::Text
                                                           : MsgType::Binary;
                msg.payload = std::move(frame.payload);
                if (ctx.on_message) ctx.on_message(msg);
                break;
            }
            case WsOp::Ping:
                send_ws_frame(ctx, WsOp::Pong,
                              frame.payload.data(), frame.payload.size());
                if (ctx.on_message) {
                    WsMessage msg{MsgType::Ping, frame.payload};
                    ctx.on_message(msg);
                }
                break;
            case WsOp::Pong:
                if (ctx.on_message) {
                    WsMessage msg{MsgType::Pong, frame.payload};
                    ctx.on_message(msg);
                }
                break;
            case WsOp::Close: {
                uint16_t code = 1005;
                std::string reason;
                if (frame.payload.size() >= 2) {
                    code = (uint16_t(frame.payload[0]) << 8) | frame.payload[1];
                    reason.assign(frame.payload.begin() + 2,
                                  frame.payload.end());
                }
                if (ctx.state == WsState::OPEN)
                    send_ws_frame(ctx, WsOp::Close,
                                  frame.payload.data(), frame.payload.size());
                ctx.state = WsState::CLOSING;
                if (ctx.tcp) ctx.tcp->close();
                if (ctx.on_close) ctx.on_close(code, reason);
                break;
            }
            default:
                break;
        }
    }

    bool send_ws_frame(WsConnCtx& ctx, WsOp op,
                       const uint8_t* data, size_t len) {
        if (ctx.state != WsState::OPEN && ctx.state != WsState::CLOSING)
            return false;
        auto f = encode_frame(op, data, len, /*mask=*/true);
        if (!ctx.tcp) return false;
        return ctx.tcp->write(f.data(), static_cast<uint32_t>(f.size()));
    }

    void emit_error(WsConnCtx& ctx, std::string_view msg) {
        WSDK_ERROR("[{}:{}] {}", ip_str(ctx.key.dst_ip),
                   ctx.key.dst_port, msg);
        if (ctx.on_error) ctx.on_error(msg);
    }

    // ── 成员 ─────────────────────────────────────────────────────────────────
    DpdkPort& port_;
    std::unordered_map<FiveTuple, WsConnCtx, FiveTupleHash> conns_;
};

}  // namespace wsdk