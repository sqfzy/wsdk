#pragma once

#include "util.hpp"

#include <rte_arp.h>
#include <rte_byteorder.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_mbuf.h>
#include <rte_ethdev.h>

#include <cstring>
#include <functional>
#include <unordered_map>
#include <vector>

namespace wsdk {

// ─── ARP 缓存 + 解析器 ────────────────────────────────────────────────────────
//
// 设计：
//  * resolve(ip, cb)  — 若缓存命中直接回调；否则发 ARP 请求，等收到 Reply 后回调
//  * tick(frame, len) — 每次主循环喂入以太帧，处理 ARP Reply / ARP Request
//  * 最多重试 ARP_MAX_RETRY 次，间隔 ARP_RETRY_MS 毫秒

constexpr int     ARP_MAX_RETRY = 5;
constexpr uint64_t ARP_RETRY_MS = 500;

using ArpCallback = std::function<void(const rte_ether_addr* mac)>; // nullptr 表示失败

struct ArpPendingEntry {
    std::vector<ArpCallback> cbs;
    uint64_t last_sent_ms = 0;
    int      retries      = 0;
};

class ArpResolver {
public:
    ArpResolver(uint16_t port_id, rte_mempool* pool,
                uint32_t local_ip, const rte_ether_addr& local_mac)
        : port_id_(port_id), pool_(pool),
          local_ip_(local_ip), local_mac_(local_mac) {}

    // ── 公开 API ──────────────────────────────────────────────────────────────

    /// 查询 MAC，命中则同步回调，否则异步（可重入）
    void resolve(uint32_t ip_hbo, ArpCallback cb) {
        if (auto it = cache_.find(ip_hbo); it != cache_.end()) {
            cb(&it->second);
            return;
        }
        auto& entry = pending_[ip_hbo];
        entry.cbs.push_back(std::move(cb));
        if (entry.retries == 0) send_request(ip_hbo);
    }

    /// 直接插入缓存（静态 ARP 表项）
    void add_static(uint32_t ip_hbo, const rte_ether_addr& mac) {
        cache_[ip_hbo] = mac;
    }

    /// 每次主循环调用，喂入以太帧
    void tick(const uint8_t* frame, uint16_t len) {
        process_frame(frame, len);
        retry_pending();
    }

    const std::unordered_map<uint32_t, rte_ether_addr>& cache() const {
        return cache_;
    }

private:
    // ── 发送 ARP Request ──────────────────────────────────────────────────────
    void send_request(uint32_t target_ip_hbo) {
        rte_mbuf* m = rte_pktmbuf_alloc(pool_);
        if (!m) { WSDK_ERROR("ARP: alloc failed"); return; }

        constexpr uint16_t SZ =
            sizeof(rte_ether_hdr) + sizeof(rte_arp_hdr);
        char* buf = rte_pktmbuf_append(m, SZ);
        if (!buf) { rte_pktmbuf_free(m); return; }
        std::memset(buf, 0, SZ);

        auto* eth = reinterpret_cast<rte_ether_hdr*>(buf);
        auto* arp = reinterpret_cast<rte_arp_hdr*>(eth + 1);

        // Ethernet
        rte_eth_macaddr_get(port_id_, &eth->src_addr);
        std::memset(eth->dst_addr.addr_bytes, 0xFF, RTE_ETHER_ADDR_LEN);
        eth->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP);

        // ARP
        arp->arp_hardware = rte_cpu_to_be_16(RTE_ARP_HRD_ETHER);
        arp->arp_protocol = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);
        arp->arp_hlen     = RTE_ETHER_ADDR_LEN;
        arp->arp_plen     = 4;
        arp->arp_opcode   = rte_cpu_to_be_16(RTE_ARP_OP_REQUEST);
        rte_ether_addr_copy(&local_mac_, &arp->arp_data.arp_sha);
        arp->arp_data.arp_sip = rte_cpu_to_be_32(local_ip_);
        std::memset(arp->arp_data.arp_tha.addr_bytes, 0, RTE_ETHER_ADDR_LEN);
        arp->arp_data.arp_tip = rte_cpu_to_be_32(target_ip_hbo);

        rte_mbuf* pkts[1] = {m};
        if (rte_eth_tx_burst(port_id_, 0, pkts, 1) == 0)
            rte_pktmbuf_free(m);

        auto& entry = pending_[target_ip_hbo];
        entry.last_sent_ms = now_ms();
        ++entry.retries;
        WSDK_DBG("ARP Request for {} (retry {})",
                 ip_str(target_ip_hbo), entry.retries);
    }

    // ── 处理收到的帧（ARP Reply / 顺道学习 Request） ─────────────────────────
    void process_frame(const uint8_t* frame, uint16_t len) {
        if (len < sizeof(rte_ether_hdr) + sizeof(rte_arp_hdr)) return;

        const auto* eth = reinterpret_cast<const rte_ether_hdr*>(frame);
        if (rte_be_to_cpu_16(eth->ether_type) != RTE_ETHER_TYPE_ARP) return;

        const auto* arp = reinterpret_cast<const rte_arp_hdr*>(eth + 1);
        uint32_t sender_ip = rte_be_to_cpu_32(arp->arp_data.arp_sip);

        // 更新缓存（无论 Request/Reply 都学习）
        rte_ether_addr sender_mac;
        rte_ether_addr_copy(&arp->arp_data.arp_sha, &sender_mac);
        cache_[sender_ip] = sender_mac;

        // 如果是 Request 且目标是我，回复
        uint16_t op = rte_be_to_cpu_16(arp->arp_opcode);
        uint32_t target_ip = rte_be_to_cpu_32(arp->arp_data.arp_tip);
        if (op == RTE_ARP_OP_REQUEST && target_ip == local_ip_) {
            send_reply(sender_ip, sender_mac);
        }

        // 触发 pending 回调
        if (auto it = pending_.find(sender_ip); it != pending_.end()) {
            WSDK_INFO("ARP resolved {} -> {}", ip_str(sender_ip),
                      mac_str(sender_mac));
            for (auto& cb : it->second.cbs) cb(&sender_mac);
            pending_.erase(it);
        }
    }

    // ── 发送 ARP Reply ────────────────────────────────────────────────────────
    void send_reply(uint32_t target_ip_hbo, const rte_ether_addr& target_mac) {
        rte_mbuf* m = rte_pktmbuf_alloc(pool_);
        if (!m) return;
        constexpr uint16_t SZ = sizeof(rte_ether_hdr) + sizeof(rte_arp_hdr);
        char* buf = rte_pktmbuf_append(m, SZ);
        if (!buf) { rte_pktmbuf_free(m); return; }
        std::memset(buf, 0, SZ);

        auto* eth = reinterpret_cast<rte_ether_hdr*>(buf);
        auto* arp = reinterpret_cast<rte_arp_hdr*>(eth + 1);

        rte_ether_addr_copy(&target_mac, &eth->dst_addr);
        rte_ether_addr_copy(&local_mac_, &eth->src_addr);
        eth->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP);

        arp->arp_hardware = rte_cpu_to_be_16(RTE_ARP_HRD_ETHER);
        arp->arp_protocol = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);
        arp->arp_hlen     = RTE_ETHER_ADDR_LEN;
        arp->arp_plen     = 4;
        arp->arp_opcode   = rte_cpu_to_be_16(RTE_ARP_OP_REPLY);
        rte_ether_addr_copy(&local_mac_, &arp->arp_data.arp_sha);
        arp->arp_data.arp_sip = rte_cpu_to_be_32(local_ip_);
        rte_ether_addr_copy(&target_mac, &arp->arp_data.arp_tha);
        arp->arp_data.arp_tip = rte_cpu_to_be_32(target_ip_hbo);

        rte_mbuf* pkts[1] = {m};
        if (rte_eth_tx_burst(port_id_, 0, pkts, 1) == 0)
            rte_pktmbuf_free(m);
    }

    // ── 重试超时的 pending 条目 ───────────────────────────────────────────────
    void retry_pending() {
        uint64_t ms = now_ms();
        std::vector<uint32_t> failed;
        for (auto& [ip, entry] : pending_) {
            if (ms - entry.last_sent_ms < ARP_RETRY_MS) continue;
            if (entry.retries >= ARP_MAX_RETRY) {
                WSDK_WARN("ARP failed for {}", ip_str(ip));
                for (auto& cb : entry.cbs) cb(nullptr);
                failed.push_back(ip);
            } else {
                send_request(ip);
            }
        }
        for (uint32_t ip : failed) pending_.erase(ip);
    }

    uint16_t        port_id_;
    rte_mempool*    pool_;
    uint32_t        local_ip_;
    rte_ether_addr  local_mac_;

    std::unordered_map<uint32_t, rte_ether_addr>    cache_;
    std::unordered_map<uint32_t, ArpPendingEntry>   pending_;
};

} // namespace wsdk
