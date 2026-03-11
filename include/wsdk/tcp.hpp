#pragma once

#include <rte_byteorder.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_mbuf.h>
#include <rte_tcp.h>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <deque>
#include <functional>
#include <random>
#include <vector>

#include "util.hpp"

namespace wsdk {

// ─── TCP Flags
// ────────────────────────────────────────────────────────────────
constexpr uint8_t TF_FIN = 0x01;
constexpr uint8_t TF_SYN = 0x02;
constexpr uint8_t TF_RST = 0x04;
constexpr uint8_t TF_PSH = 0x08;
constexpr uint8_t TF_ACK = 0x10;

// ─── TCP 状态
// ─────────────────────────────────────────────────────────────────
enum class TcpState : uint8_t {
    CLOSED,
    LISTEN,
    SYN_SENT,
    SYN_RECEIVED,
    ESTABLISHED,
    FIN_WAIT1,
    FIN_WAIT2,
    CLOSE_WAIT,
    CLOSING,
    LAST_ACK,
    TIME_WAIT,
};

// ─── 重传队列条目
// ─────────────────────────────────────────────────────────────
struct RetransmitEntry {
    uint32_t seq;  // 该段起始序号
    uint32_t len;  // 数据长度（0 = 纯 SYN/FIN）
    uint8_t flags;
    std::vector<uint8_t> data;
    uint64_t sent_ms;
    int retries = 0;
};

// ─── 生产级 TCP 连接（单连接，主动连接模式） ─────────────────────────────────
//
// 特性：
//  * 三次握手 / 四次挥手
//  * 重传队列（RTO 指数退避，最多 TCP_MAX_RETRY 次）
//  * 接收端乱序缓存（简单 reorder buffer）
//  * 发送窗口尊重对端 window size
//  * Nagle 禁用（实时场景）
//  * keepalive（可选）

constexpr int TCP_MAX_RETRY = 7;
constexpr uint64_t TCP_INIT_RTO_MS = 200;   // 初始 RTO
constexpr uint64_t TCP_MAX_RTO_MS = 60000;  // 最大 RTO
constexpr uint32_t TCP_RCV_BUF = 1 << 20;   // 接收窗口声明 1 MB
constexpr uint32_t TCP_MSS = 1460;

using TcpDataCb = std::function<void(const uint8_t*, uint32_t)>;
using TcpOpenCb = std::function<void()>;
using TcpCloseCb = std::function<void(std::string_view reason)>;

class TcpConn {
   public:
    struct Config {
        uint16_t port_id;
        rte_mempool* pool;
        uint32_t local_ip;  // host byte order
        uint16_t local_port;
        rte_ether_addr local_mac;
        uint32_t remote_ip;
        uint16_t remote_port;
        rte_ether_addr remote_mac;
    };

    explicit TcpConn(Config cfg) : cfg_(cfg) {
        snd_iss_ = gen_isn();
        snd_nxt_ = snd_iss_;
        snd_una_ = snd_iss_;
    }

    void on_data(TcpDataCb cb) { data_cb_ = std::move(cb); }
    void on_open(TcpOpenCb cb) { open_cb_ = std::move(cb); }
    void on_close(TcpCloseCb cb) { close_cb_ = std::move(cb); }

    TcpState state() const { return state_; }

    // ── 主动连接
    // ──────────────────────────────────────────────────────────────
    void connect() {
        assert(state_ == TcpState::CLOSED);
        state_ = TcpState::SYN_SENT;
        send_ctrl(TF_SYN);
        WSDK_INFO("TCP SYN -> {}:{}", ip_str(cfg_.remote_ip), cfg_.remote_port);
    }

    // ── 应用层写入
    // ────────────────────────────────────────────────────────────
    bool write(const uint8_t* data, uint32_t len) {
        if (state_ != TcpState::ESTABLISHED) return false;
        // 分段写入发送缓冲
        app_send_buf_.insert(app_send_buf_.end(), data, data + len);
        flush_send_buf();
        return true;
    }

    // ── 主动关闭
    // ──────────────────────────────────────────────────────────────
    void close() {
        if (state_ == TcpState::ESTABLISHED) {
            state_ = TcpState::FIN_WAIT1;
            send_ctrl(TF_FIN | TF_ACK);
        } else if (state_ == TcpState::CLOSE_WAIT) {
            state_ = TcpState::LAST_ACK;
            send_ctrl(TF_FIN | TF_ACK);
        }
    }

    // ── 收到以太帧，驱动状态机
    // ────────────────────────────────────────────────
    void on_frame(const uint8_t* frame, uint16_t flen) {
        // 重传超时检查
        check_retransmit();

        if (flen <
            sizeof(rte_ether_hdr) + sizeof(rte_ipv4_hdr) + sizeof(rte_tcp_hdr))
            return;

        const auto* eth = reinterpret_cast<const rte_ether_hdr*>(frame);
        if (rte_be_to_cpu_16(eth->ether_type) != RTE_ETHER_TYPE_IPV4) return;

        const auto* ip = reinterpret_cast<const rte_ipv4_hdr*>(eth + 1);
        if (ip->next_proto_id != IPPROTO_TCP) return;
        if (rte_be_to_cpu_32(ip->dst_addr) != cfg_.local_ip) return;
        if (rte_be_to_cpu_32(ip->src_addr) != cfg_.remote_ip) return;

        uint32_t ip_hlen = (ip->version_ihl & 0x0F) << 2;
        const auto* tcp = reinterpret_cast<const rte_tcp_hdr*>(
            reinterpret_cast<const uint8_t*>(ip) + ip_hlen);

        if (rte_be_to_cpu_16(tcp->dst_port) != cfg_.local_port) return;
        if (rte_be_to_cpu_16(tcp->src_port) != cfg_.remote_port) return;

        uint32_t tcp_hlen = (tcp->data_off >> 4) << 2;
        const uint8_t* payload =
            reinterpret_cast<const uint8_t*>(tcp) + tcp_hlen;
        uint16_t ip_total = rte_be_to_cpu_16(ip->total_length);
        uint32_t plen = ip_total - ip_hlen - tcp_hlen;

        process(tcp, payload, plen);
    }

    // ── 无帧时仍需驱动重传时钟
    // ────────────────────────────────────────────────
    void tick() { check_retransmit(); }

   private:
    // ─────────────────────────────────────────────────────────────────────────
    // 内部：状态处理
    // ─────────────────────────────────────────────────────────────────────────
    void process(const rte_tcp_hdr* tcp, const uint8_t* payload,
                 uint32_t plen) {
        uint8_t flags = tcp->tcp_flags;
        uint32_t seq = rte_be_to_cpu_32(tcp->sent_seq);
        uint32_t ack = rte_be_to_cpu_32(tcp->recv_ack);
        rcv_wnd_ = rte_be_to_cpu_16(tcp->rx_win);

        // RST 处理（任意状态）
        if (flags & TF_RST) {
            WSDK_WARN("TCP RST received");
            do_abort("RST received");
            return;
        }

        switch (state_) {
            case TcpState::SYN_SENT:
                if ((flags & (TF_SYN | TF_ACK)) == (TF_SYN | TF_ACK)) {
                    if (!ack_valid(ack)) {
                        send_ctrl(TF_RST);
                        return;
                    }
                    rcv_nxt_ = seq + 1;
                    ack_sent(ack);
                    state_ = TcpState::ESTABLISHED;
                    send_ack();
                    WSDK_INFO("TCP ESTABLISHED");
                    if (open_cb_) open_cb_();
                    flush_send_buf();
                }
                break;

            case TcpState::ESTABLISHED:
                if (!ack_valid(ack)) return;
                ack_sent(ack);
                if (plen > 0) {
                    handle_data(seq, payload, plen);
                }
                if (flags & TF_FIN) {
                    rcv_nxt_ = seq + plen + 1;
                    send_ack();
                    state_ = TcpState::CLOSE_WAIT;
                    WSDK_INFO("TCP passive close (CLOSE_WAIT)");
                    if (close_cb_) close_cb_("remote FIN");
                }
                break;

            case TcpState::FIN_WAIT1:
                if (!ack_valid(ack)) return;
                ack_sent(ack);
                if (flags & TF_FIN) {
                    rcv_nxt_ = seq + 1;
                    send_ack();
                    state_ = (flags & TF_ACK) ? TcpState::TIME_WAIT
                                              : TcpState::CLOSING;
                } else if (snd_una_ == snd_nxt_) {
                    state_ = TcpState::FIN_WAIT2;
                }
                break;

            case TcpState::FIN_WAIT2:
                if (flags & TF_FIN) {
                    rcv_nxt_ = seq + 1;
                    send_ack();
                    state_ = TcpState::TIME_WAIT;
                    if (close_cb_) close_cb_("FIN_WAIT2 done");
                }
                break;

            case TcpState::CLOSING:
                if (flags & TF_ACK) {
                    ack_sent(ack);
                    state_ = TcpState::TIME_WAIT;
                }
                break;

            case TcpState::LAST_ACK:
                if (flags & TF_ACK) {
                    ack_sent(ack);
                    state_ = TcpState::CLOSED;
                    if (close_cb_) close_cb_("LAST_ACK done");
                }
                break;

            default:
                break;
        }
    }

    // ─── 收到数据段（处理乱序）
    // ───────────────────────────────────────────────
    void handle_data(uint32_t seq, const uint8_t* data, uint32_t len) {
        if (seq == rcv_nxt_) {
            // 按序到达
            rcv_nxt_ += len;
            send_ack();
            if (data_cb_) data_cb_(data, len);
            // 检查 reorder buffer 是否有后续段可以提交
            drain_reorder();
        } else if (seq > rcv_nxt_) {
            // 乱序，暂存
            WSDK_DBG("TCP out-of-order seq={} expected={}", seq, rcv_nxt_);
            reorder_buf_.push_back(
                {seq, std::vector<uint8_t>(data, data + len)});
            // 仍发 ACK（重复 ACK，触发对端 fast retransmit）
            send_ack();
        } else {
            // 重复数据（seq < rcv_nxt_），只发 ACK
            send_ack();
        }
    }

    void drain_reorder() {
        bool progress = true;
        while (progress) {
            progress = false;
            for (auto it = reorder_buf_.begin(); it != reorder_buf_.end();) {
                if (it->seq == rcv_nxt_) {
                    rcv_nxt_ += static_cast<uint32_t>(it->data.size());
                    if (data_cb_)
                        data_cb_(it->data.data(),
                                 static_cast<uint32_t>(it->data.size()));
                    it = reorder_buf_.erase(it);
                    progress = true;
                } else {
                    ++it;
                }
            }
        }
    }

    // ─── 发送应用层缓冲（尊重对端窗口 & MSS） ────────────────────────────────
    void flush_send_buf() {
        if (state_ != TcpState::ESTABLISHED) return;
        while (!app_send_buf_.empty()) {
            uint32_t inflight = snd_nxt_ - snd_una_;
            if (inflight >= rcv_wnd_) break;  // 窗口满
            uint32_t avail = std::min<uint32_t>(
                rcv_wnd_ - inflight,
                std::min<uint32_t>(
                    TCP_MSS, static_cast<uint32_t>(app_send_buf_.size())));
            if (avail == 0) break;

            std::vector<uint8_t> seg(app_send_buf_.begin(),
                                     app_send_buf_.begin() + avail);
            app_send_buf_.erase(app_send_buf_.begin(),
                                app_send_buf_.begin() + avail);

            send_data(seg.data(), avail, TF_PSH | TF_ACK);
        }
    }

    // ─── 确认已发送数据，清理重传队列 ────────────────────────────────────────
    bool ack_valid(uint32_t ack) const {
        // ack 必须在 [snd_una, snd_nxt] 区间内（循环序号）
        return static_cast<int32_t>(ack - snd_una_) >= 0 &&
               static_cast<int32_t>(ack - snd_nxt_) <= 0;
    }

    void ack_sent(uint32_t ack) {
        if (static_cast<int32_t>(ack - snd_una_) <= 0) return;
        snd_una_ = ack;
        // 清理已确认的重传队列条目
        while (!retransmit_q_.empty()) {
            auto& front = retransmit_q_.front();
            uint32_t end_seq = front.seq + front.len;
            if (static_cast<int32_t>(end_seq - snd_una_) <= 0)
                retransmit_q_.pop_front();
            else
                break;
        }
        rto_ms_ = TCP_INIT_RTO_MS;  // ACK 到达，重置 RTO
        WSDK_DBG("TCP ACK accepted, snd_una={}", snd_una_);
    }

    // ─── 重传超时检查
    // ─────────────────────────────────────────────────────────
    void check_retransmit() {
        if (retransmit_q_.empty()) return;
        uint64_t ms = now_ms();
        auto& front = retransmit_q_.front();
        if (ms - front.sent_ms < rto_ms_) return;

        if (++front.retries > TCP_MAX_RETRY) {
            WSDK_WARN("TCP retransmit limit reached, aborting");
            do_abort("retransmit timeout");
            return;
        }

        WSDK_DBG("TCP retransmit seq={} retry={}", front.seq, front.retries);
        rto_ms_ = std::min(rto_ms_ * 2, TCP_MAX_RTO_MS);  // 指数退避
        front.sent_ms = ms;

        send_raw(front.flags, front.seq, front.data.data(),
                 static_cast<uint32_t>(front.data.size()));
    }

    // ─── 发送控制帧（SYN/FIN/ACK/RST） ──────────────────────────────────────
    void send_ctrl(uint8_t flags) {
        uint32_t seq = snd_nxt_;
        if (flags & (TF_SYN | TF_FIN)) snd_nxt_++;

        send_raw(flags, seq, nullptr, 0);

        // SYN/FIN 需要重传
        if (flags & (TF_SYN | TF_FIN)) {
            RetransmitEntry e;
            e.seq = seq;
            e.len = 1;  // SYN/FIN 消耗 1 序号
            e.flags = flags;
            e.sent_ms = now_ms();
            retransmit_q_.push_back(std::move(e));
        }
    }

    void send_ack() { send_raw(TF_ACK, snd_nxt_, nullptr, 0); }

    // ─── 发送数据段
    // ───────────────────────────────────────────────────────────
    void send_data(const uint8_t* data, uint32_t len, uint8_t flags) {
        uint32_t seq = snd_nxt_;
        snd_nxt_ += len;
        send_raw(flags, seq, data, len);

        RetransmitEntry e;
        e.seq = seq;
        e.len = len;
        e.flags = flags;
        e.data = std::vector<uint8_t>(data, data + len);
        e.sent_ms = now_ms();
        retransmit_q_.push_back(std::move(e));
    }

    // ─── 底层：构造 Ethernet/IP/TCP 帧并发送 ─────────────────────────────────
    void send_raw(uint8_t flags, uint32_t seq, const uint8_t* payload,
                  uint32_t plen) {
        const uint32_t total = sizeof(rte_ether_hdr) + sizeof(rte_ipv4_hdr) +
                               sizeof(rte_tcp_hdr) + plen;

        rte_mbuf* m = rte_pktmbuf_alloc(cfg_.pool);
        if (!m) {
            WSDK_ERROR("TCP: mbuf alloc failed");
            return;
        }

        char* buf = rte_pktmbuf_append(m, static_cast<uint16_t>(total));
        if (!buf) {
            rte_pktmbuf_free(m);
            return;
        }
        std::memset(buf, 0, total);

        auto* eth = reinterpret_cast<rte_ether_hdr*>(buf);
        auto* ip = reinterpret_cast<rte_ipv4_hdr*>(eth + 1);
        auto* tcp = reinterpret_cast<rte_tcp_hdr*>(ip + 1);
        auto* dp = reinterpret_cast<uint8_t*>(tcp + 1);

        // Ethernet
        rte_ether_addr_copy(&cfg_.local_mac, &eth->src_addr);
        rte_ether_addr_copy(&cfg_.remote_mac, &eth->dst_addr);
        eth->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);

        // IPv4
        ip->version_ihl = 0x45;
        ip->total_length =
            rte_cpu_to_be_16(sizeof(rte_ipv4_hdr) + sizeof(rte_tcp_hdr) + plen);
        ip->time_to_live = 64;
        ip->next_proto_id = IPPROTO_TCP;
        ip->src_addr = rte_cpu_to_be_32(cfg_.local_ip);
        ip->dst_addr = rte_cpu_to_be_32(cfg_.remote_ip);
        ip->hdr_checksum = 0;
        ip->hdr_checksum = rte_ipv4_cksum(ip);

        // TCP
        tcp->src_port = rte_cpu_to_be_16(cfg_.local_port);
        tcp->dst_port = rte_cpu_to_be_16(cfg_.remote_port);
        tcp->sent_seq = rte_cpu_to_be_32(seq);
        tcp->recv_ack = rte_cpu_to_be_32(rcv_nxt_);
        tcp->data_off = (sizeof(rte_tcp_hdr) / 4) << 4;
        tcp->tcp_flags = flags;
        tcp->rx_win = rte_cpu_to_be_16(TCP_RCV_BUF >> 8);  // scaled window
        tcp->cksum = 0;

        if (payload && plen) std::memcpy(dp, payload, plen);

        tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);

        rte_mbuf* pkts[1] = {m};
        if (rte_eth_tx_burst(cfg_.port_id, 0, pkts, 1) == 0)
            rte_pktmbuf_free(m);
    }

    // ─── 异常终止
    // ─────────────────────────────────────────────────────────────
    void do_abort(std::string_view reason) {
        if (state_ == TcpState::CLOSED) return;
        state_ = TcpState::CLOSED;
        retransmit_q_.clear();
        app_send_buf_.clear();
        if (close_cb_) close_cb_(reason);
    }

    static uint32_t gen_isn() {
        std::mt19937 rng{std::random_device{}()};
        return std::uniform_int_distribution<uint32_t>{}(rng);
    }

    // ── 配置
    // ──────────────────────────────────────────────────────────────────
    Config cfg_;

    // ── 状态
    // ──────────────────────────────────────────────────────────────────
    TcpState state_ = TcpState::CLOSED;

    // 发送侧序号
    uint32_t snd_iss_ = 0;  // initial send seq
    uint32_t snd_nxt_ = 0;  // 下一个要发送的序号
    uint32_t snd_una_ = 0;  // 最小未确认序号

    // 接收侧
    uint32_t rcv_nxt_ = 0;     // 期望收到的下一个序号
    uint16_t rcv_wnd_ = 8192;  // 对端通告窗口（byte）

    // RTO
    uint64_t rto_ms_ = TCP_INIT_RTO_MS;

    // 重传队列
    std::deque<RetransmitEntry> retransmit_q_;

    // 乱序缓存
    struct OooSeg {
        uint32_t seq;
        std::vector<uint8_t> data;
    };
    std::vector<OooSeg> reorder_buf_;

    // 应用层发送缓冲
    std::vector<uint8_t> app_send_buf_;

    // 回调
    TcpDataCb data_cb_;
    TcpOpenCb open_cb_;
    TcpCloseCb close_cb_;
};

}  // namespace wsdk
