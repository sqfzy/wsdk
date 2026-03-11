#pragma once

#include <rte_ethdev.h>
#include <rte_mbuf.h>

#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

#include "arp.hpp"
#include "tcp.hpp"
#include "util.hpp"
#include "ws_codec.hpp"

namespace wsdk {

// ─── WebSocket 客户端状态
// ─────────────────────────────────────────────────────
enum class WsState {
    IDLE,
    ARP_RESOLVING,
    TCP_CONNECTING,
    WS_HANDSHAKING,
    OPEN,
    CLOSING,
    CLOSED,
};

// ─── 消息类型
// ─────────────────────────────────────────────────────────────────
enum class MsgType { Text, Binary, Ping, Pong, Close };

struct WsMessage {
    MsgType type;
    std::vector<uint8_t> payload;
    uint16_t close_code = 0;
    std::string close_reason;

    std::string_view as_text() const {
        return {reinterpret_cast<const char*>(payload.data()), payload.size()};
    }
};

// ─── 用户回调
// ─────────────────────────────────────────────────────────────────
using OnOpenCb = std::function<void()>;
using OnMessageCb = std::function<void(const WsMessage&)>;
using OnCloseCb = std::function<void(uint16_t code, std::string_view reason)>;
using OnErrorCb = std::function<void(std::string_view msg)>;

// ─── DPDK 端口描述符（RAII）
// ──────────────────────────────────────────────────
struct DpdkPort {
    uint16_t port_id = RTE_MAX_ETHPORTS;
    rte_mempool* pool = nullptr;
    rte_ether_addr mac = {};

    /// 自动扫描指定驱动名的端口并完成初始化
    static DpdkPort open(std::string_view driver_name = "net_af_packet",
                         uint32_t num_mbufs = 8191, uint16_t rx_ring = 512,
                         uint16_t tx_ring = 512) {
        DpdkPort p;

        // 扫描匹配驱动
        uint16_t pid;
        RTE_ETH_FOREACH_DEV(pid) {
            rte_eth_dev_info info{};
            int ret = rte_eth_dev_info_get(pid, &info);
            if (ret != 0) {
                WSDK_WARN("rte_eth_dev_info_get failed for port {}, err: {}",
                          pid, ret);
                continue;
            }
            if (info.driver_name &&
                std::string_view(info.driver_name) == driver_name) {
                p.port_id = pid;
                break;
            }
        }
        if (p.port_id == RTE_MAX_ETHPORTS)
            throw std::runtime_error(std::string("DPDK port not found: ") +
                                     std::string(driver_name));

        // 创建 mbuf pool
        p.pool =
            rte_pktmbuf_pool_create("WSDK_POOL", num_mbufs, 250, 0,
                                    RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
        if (!p.pool) throw std::runtime_error("mbuf pool create failed");

        // 配置端口
        rte_eth_conf conf{};
        if (rte_eth_dev_configure(p.port_id, 1, 1, &conf) < 0)
            throw std::runtime_error("rte_eth_dev_configure failed");

        if (rte_eth_rx_queue_setup(p.port_id, 0, rx_ring,
                                   rte_eth_dev_socket_id(p.port_id), nullptr,
                                   p.pool) < 0)
            throw std::runtime_error("rx_queue_setup failed");

        if (rte_eth_tx_queue_setup(p.port_id, 0, tx_ring,
                                   rte_eth_dev_socket_id(p.port_id),
                                   nullptr) < 0)
            throw std::runtime_error("tx_queue_setup failed");

        if (rte_eth_dev_start(p.port_id) < 0)
            throw std::runtime_error("rte_eth_dev_start failed");

        rte_eth_macaddr_get(p.port_id, &p.mac);
        WSDK_INFO("Port {} opened, MAC {}", p.port_id, mac_str(p.mac));
        return p;
    }

    /// 关闭端口（在 rte_eal_cleanup 之前调用）
    void close() {
        uint16_t pid;
        // 必须遍历关闭所有被 EAL 探测到的端口，防止 WSL 僵尸设备导致 cleanup
        // 崩溃
        RTE_ETH_FOREACH_DEV(pid) {
            if (pid == port_id) {
                rte_eth_dev_stop(pid);
            }
            rte_eth_dev_close(pid);
        }
        port_id = RTE_MAX_ETHPORTS;
        WSDK_INFO("All DPDK ports closed safely");
    }
};

// ─── WebSocket Client
// ─────────────────────────────────────────────────────────
//
// 特性：
//  * 自动 ARP 解析（含重试）
//  * 完整 TCP 状态机（重传/乱序/窗口）
//  * WebSocket 握手验证 + 帧分片重组
//  * Ping/Pong 自动回应
//  * Close 握手（双向）
//  * 全回调驱动，tick() 驱动主循环

class WsClient {
   public:
    struct ConnectOpts {
        uint32_t local_ip;      // host byte order，如 RTE_IPV4(192,168,1,100)
        uint16_t local_port;    // 本机 TCP 源端口
        uint32_t remote_ip;     // host byte order
        uint16_t remote_port;   // 目标端口（80/8080 等）
        std::string host;       // HTTP Host 头
        std::string path;       // WebSocket 路径，如 "/ws"
        std::string protocols;  // Sec-WebSocket-Protocol（可为空）
        // 若已知对端 MAC，可直接填入（跳过 ARP 解析）；全 0 表示需要 ARP
        rte_ether_addr remote_mac = {};
    };

    explicit WsClient(DpdkPort& port) : port_(port) {}

    // ── 回调注册（链式调用）
    // ──────────────────────────────────────────────────
    WsClient& on_open(OnOpenCb cb) {
        on_open_ = std::move(cb);
        return *this;
    }
    WsClient& on_message(OnMessageCb cb) {
        on_message_ = std::move(cb);
        return *this;
    }
    WsClient& on_close(OnCloseCb cb) {
        on_close_ = std::move(cb);
        return *this;
    }
    WsClient& on_error(OnErrorCb cb) {
        on_error_ = std::move(cb);
        return *this;
    }

    // ── 发起连接（非阻塞，通过 tick() 驱动） ─────────────────────────────────
    void connect(ConnectOpts opts) {
        if (state_ != WsState::IDLE && state_ != WsState::CLOSED) {
            emit_error("connect() called in non-idle state");
            return;
        }
        opts_ = std::move(opts);
        ws_key_ = make_ws_key();
        http_buf_.clear();
        decoder_.reset();
        state_ = WsState::ARP_RESOLVING;

        // 检查 remote_mac 是否已填（全0则需 ARP）
        bool mac_known = false;
        for (auto b : opts_.remote_mac.addr_bytes)
            if (b) {
                mac_known = true;
                break;
            }

        if (mac_known) {
            do_tcp_connect(opts_.remote_mac);
        } else {
            WSDK_INFO("ARP resolving {}...", ip_str(opts_.remote_ip));
            arp_ = std::make_unique<ArpResolver>(port_.port_id, port_.pool,
                                                 opts_.local_ip, port_.mac);
            arp_->resolve(opts_.remote_ip, [this](const rte_ether_addr* mac) {
                if (!mac) {
                    emit_error("ARP resolution failed");
                    state_ = WsState::CLOSED;
                    return;
                }
                do_tcp_connect(*mac);
            });
        }
    }

    // ── 发送文本
    // ──────────────────────────────────────────────────────────────
    bool send_text(std::string_view text) {
        return send_ws_frame(WsOp::Text,
                             reinterpret_cast<const uint8_t*>(text.data()),
                             text.size());
    }

    // ── 发送二进制
    // ────────────────────────────────────────────────────────────
    bool send_binary(const void* data, size_t len) {
        return send_ws_frame(WsOp::Binary, static_cast<const uint8_t*>(data),
                             len);
    }

    // ── 发送 Ping
    // ─────────────────────────────────────────────────────────────
    bool send_ping(const void* data = nullptr, size_t len = 0) {
        return send_ws_frame(WsOp::Ping, static_cast<const uint8_t*>(data),
                             len);
    }

    // ── 主动关闭 WebSocket（发 Close 帧，等对端回 Close 后再 TCP close） ─────
    void close(uint16_t code = 1000, std::string_view reason = "") {
        if (state_ != WsState::OPEN) return;
        state_ = WsState::CLOSING;

        std::vector<uint8_t> pl;
        pl.push_back((code >> 8) & 0xFF);
        pl.push_back(code & 0xFF);
        pl.insert(pl.end(), reason.begin(), reason.end());
        send_ws_frame(WsOp::Close, pl.data(), pl.size());

        WSDK_INFO("WS Close sent (code={} reason={})", code, reason);
    }

    // ── 主循环驱动函数（在 while(!quit) 中调用）
    // ──────────────────────────────
    void tick() {
        // 1. 收包
        rte_mbuf* bufs[32];
        uint16_t nb = rte_eth_rx_burst(port_.port_id, 0, bufs, 32);
        for (uint16_t i = 0; i < nb; ++i) {
            const uint8_t* p = rte_pktmbuf_mtod(bufs[i], uint8_t*);
            uint16_t len = rte_pktmbuf_data_len(bufs[i]);

            // ARP 层处理
            if (arp_) arp_->tick(p, len);

            // TCP 层处理
            if (tcp_) tcp_->on_frame(p, len);

            rte_pktmbuf_free(bufs[i]);
        }

        // 2. 无包时仍需驱动 TCP 重传时钟
        if (tcp_) tcp_->tick();

        // 3. ARP 超时重试
        if (arp_ && state_ == WsState::ARP_RESOLVING)
            arp_->tick(nullptr, 0);  // retry_pending 在 tick 内
    }

    WsState state() const { return state_; }

   private:
    // ── 建立 TCP 连接
    // ─────────────────────────────────────────────────────────
    void do_tcp_connect(const rte_ether_addr& remote_mac) {
        state_ = WsState::TCP_CONNECTING;
        WSDK_INFO("TCP connecting to {}:{}", ip_str(opts_.remote_ip),
                  opts_.remote_port);

        TcpConn::Config cfg{
            .port_id = port_.port_id,
            .pool = port_.pool,
            .local_ip = opts_.local_ip,
            .local_port = opts_.local_port,
            .local_mac = port_.mac,
            .remote_ip = opts_.remote_ip,
            .remote_port = opts_.remote_port,
            .remote_mac = remote_mac,
        };

        tcp_ = std::make_unique<TcpConn>(cfg);

        tcp_->on_open([this] {
            WSDK_INFO("TCP ESTABLISHED, sending HTTP Upgrade");
            state_ = WsState::WS_HANDSHAKING;
            std::string req = make_upgrade_req(opts_.host, opts_.path, ws_key_,
                                               opts_.protocols);
            tcp_->write(reinterpret_cast<const uint8_t*>(req.data()),
                        static_cast<uint32_t>(req.size()));
        });

        tcp_->on_data([this](const uint8_t* data, uint32_t len) {
            handle_tcp_data(data, len);
        });

        tcp_->on_close([this](std::string_view reason) {
            WSDK_WARN("TCP closed: {}", reason);
            if (tcp_ && tcp_->state() == TcpState::CLOSE_WAIT) {
                tcp_->close();
            }
            bool was_open =
                (state_ == WsState::OPEN || state_ == WsState::CLOSING);
            state_ = WsState::CLOSED;
            if (was_open && on_close_) on_close_(1006, reason);
        });

        tcp_->connect();
    }

    // ── TCP 数据到达：握手阶段解析 HTTP，OPEN 阶段解析 WS 帧 ─────────────────
    void handle_tcp_data(const uint8_t* data, uint32_t len) {
        if (state_ == WsState::WS_HANDSHAKING) {
            http_buf_.append(reinterpret_cast<const char*>(data), len);

            auto hdr_end = http_buf_.find("\r\n\r\n");
            if (hdr_end == std::string::npos) return;  // 等待更多数据

            // 检查 HTTP 101
            if (http_buf_.find("101") == std::string::npos) {
                emit_error("HTTP Upgrade rejected: " +
                           http_buf_.substr(0, 200));
                do_fatal_close();
                return;
            }

            // 验证 Sec-WebSocket-Accept
            if (!verify_accept(http_buf_, ws_key_)) {
                emit_error("Bad Sec-WebSocket-Accept");
                do_fatal_close();
                return;
            }

            WSDK_INFO("WebSocket OPEN");
            state_ = WsState::OPEN;
            if (on_open_) on_open_();

            // HTTP 响应之后可能紧跟 WebSocket 帧（pipelining）
            size_t ws_start = hdr_end + 4;
            if (ws_start < http_buf_.size()) {
                const uint8_t* extra =
                    reinterpret_cast<const uint8_t*>(http_buf_.data()) +
                    ws_start;
                uint32_t extra_len =
                    static_cast<uint32_t>(http_buf_.size() - ws_start);
                decoder_.feed(extra, extra_len, [this](WsFrame f) {
                    handle_ws_frame(std::move(f));
                });
            }
            http_buf_.clear();
            return;
        }

        if (state_ == WsState::OPEN || state_ == WsState::CLOSING) {
            decoder_.feed(data, len,
                          [this](WsFrame f) { handle_ws_frame(std::move(f)); });
        }
    }

    // ── WebSocket 帧处理
    // ──────────────────────────────────────────────────────
    void handle_ws_frame(WsFrame frame) {
        switch (frame.opcode) {
            // 数据帧
            case WsOp::Text:
            case WsOp::Binary: {
                if (state_ != WsState::OPEN) break;
                WsMessage msg;
                msg.type = (frame.opcode == WsOp::Text) ? MsgType::Text
                                                        : MsgType::Binary;
                msg.payload = std::move(frame.payload);
                if (on_message_) on_message_(msg);
                break;
            }
            // Ping → 自动回 Pong
            case WsOp::Ping: {
                WSDK_DBG("WS Ping received, sending Pong");
                send_ws_frame(WsOp::Pong, frame.payload.data(),
                              frame.payload.size());
                WsMessage msg{MsgType::Ping, frame.payload};
                if (on_message_) on_message_(msg);
                break;
            }
            // Pong
            case WsOp::Pong: {
                WsMessage msg{MsgType::Pong, frame.payload};
                if (on_message_) on_message_(msg);
                break;
            }
            // Close 帧（RFC 6455 §5.5.1）
            case WsOp::Close: {
                uint16_t code = 1005;
                std::string reason;
                if (frame.payload.size() >= 2) {
                    code = (uint16_t(frame.payload[0]) << 8) | frame.payload[1];
                    reason.assign(frame.payload.begin() + 2,
                                  frame.payload.end());
                }
                WSDK_INFO("WS Close frame: code={} reason={}", code, reason);

                // 无论哪端发起，收到 Close 后都回 Close（幂等）
                if (state_ == WsState::OPEN) {
                    // 对端发起：回复 Close 再关 TCP
                    send_ws_frame(WsOp::Close, frame.payload.data(),
                                  frame.payload.size());
                }
                // 两端均已交换 Close，关 TCP
                state_ = WsState::CLOSING;
                if (tcp_) tcp_->close();

                if (on_close_) on_close_(code, reason);
                break;
            }
            default:
                WSDK_WARN("Unknown WS opcode {:#x}",
                          static_cast<uint8_t>(frame.opcode));
                break;
        }
    }

    // ── 发送 WebSocket 帧（通过 TCP write） ──────────────────────────────────
    bool send_ws_frame(WsOp op, const uint8_t* data, size_t len) {
        if (state_ != WsState::OPEN && state_ != WsState::CLOSING) {
            WSDK_WARN("send_ws_frame: not open (state={})",
                      static_cast<int>(state_));
            return false;
        }
        auto frame = encode_frame(op, data, len, /*mask=*/true);
        if (!tcp_) return false;
        return tcp_->write(frame.data(), static_cast<uint32_t>(frame.size()));
    }

    // ── 致命错误：通知用户并强制关闭 ─────────────────────────────────────────
    void emit_error(std::string_view msg) {
        WSDK_ERROR("{}", msg);
        if (on_error_) on_error_(msg);
    }

    void do_fatal_close() {
        state_ = WsState::CLOSED;
        if (tcp_) tcp_->close();
    }

    // ── 成员
    // ──────────────────────────────────────────────────────────────────
    DpdkPort& port_;
    ConnectOpts opts_{};
    WsState state_ = WsState::IDLE;

    std::unique_ptr<ArpResolver> arp_;
    std::unique_ptr<TcpConn> tcp_;
    WsDecoder decoder_;

    std::string ws_key_;
    std::string http_buf_;

    OnOpenCb on_open_;
    OnMessageCb on_message_;
    OnCloseCb on_close_;
    OnErrorCb on_error_;
};

}  // namespace wsdk
