#pragma once
/**
 * wsdk/multicore.hpp  —  多核 WebSocket 客户端框架
 *
 * 设计：
 *  每个 DPDK lcore 独立运行一个 WsClient（或 MultiWsClient），
 *  核间通过 rte_ring 传递 WsMsg（应用层消息）。
 *
 *  LcoreCtx   : 单个 lcore 的运行上下文（ring + client）
 *  WsMcEngine : 初始化所有 lcore，提供 send_to_lcore / broadcast 接口
 *
 * 消息流：
 *   主核  → ring_in[lcore]  → lcore 的 tick() 检查 ring 并发送
 *   lcore → ring_out[lcore] → 主核/消费者线程 poll
 *
 * 用法（见 examples/demo_multi.cpp）：
 *   WsMcEngine engine(port, lcore_list);
 *   engine.lcore(1).client.connect({...});
 *   rte_eal_mp_remote_launch(WsMcEngine::lcore_func, &engine, SKIP_MAIN);
 *   while (true) { engine.poll_output([](uint32_t lc, WsMsg& m){...}); }
 */

#include <rte_eal.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_ring.h>

#include <atomic>
#include <cassert>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "ws_client.hpp"

namespace wsdk {

// ─── 核间消息 ─────────────────────────────────────────────────────────────────
struct WsMsg {
    enum class Dir : uint8_t { TO_WS, FROM_WS };
    Dir     dir      = Dir::TO_WS;
    uint8_t op       = uint8_t(WsOp::Text);  // WsOp
    std::vector<uint8_t> payload;
    uint16_t close_code   = 0;
    char     close_reason[64] = {};
};

// ─── 单个 lcore 上下文 ────────────────────────────────────────────────────────
struct LcoreCtx {
    uint32_t  lcore_id  = RTE_MAX_LCORE;
    WsClient* client    = nullptr;  // 由 WsMcEngine 拥有
    rte_ring* ring_in   = nullptr;  // 主核 → 本 lcore
    rte_ring* ring_out  = nullptr;  // 本 lcore → 主核
    std::atomic<bool> quit{false};
};

// ─── WsMcEngine ──────────────────────────────────────────────────────────────
class WsMcEngine {
   public:
    static constexpr uint32_t RING_SIZE = 1024;

    explicit WsMcEngine(DpdkPort& port, std::vector<uint32_t> lcores)
        : port_(port), lcore_ids_(std::move(lcores)) {

        for (uint32_t lc : lcore_ids_) {
            auto& ctx = ctxs_.emplace_back();
            ctx.lcore_id = lc;

            // 每个 lcore 一个独立 WsClient（拥有所有权）
            clients_.push_back(std::make_unique<WsClient>(port_));
            ctx.client = clients_.back().get();

            // 创建 rte_ring（单生产者-单消费者，无锁）
            char name[64];
            std::snprintf(name, sizeof(name), "wsdk_in_%u", lc);
            ctx.ring_in = rte_ring_create(name, RING_SIZE,
                                          rte_socket_id(),
                                          RING_F_SP_ENQ | RING_F_SC_DEQ);
            assert(ctx.ring_in && "ring_in create failed");

            std::snprintf(name, sizeof(name), "wsdk_out_%u", lc);
            ctx.ring_out = rte_ring_create(name, RING_SIZE,
                                           rte_socket_id(),
                                           RING_F_SP_ENQ | RING_F_SC_DEQ);
            assert(ctx.ring_out && "ring_out create failed");
        }
    }

    ~WsMcEngine() {
        for (auto& ctx : ctxs_) {
            if (ctx.ring_in)  rte_ring_free(ctx.ring_in);
            if (ctx.ring_out) rte_ring_free(ctx.ring_out);
        }
    }

    // ── 获取指定 lcore 上下文 ─────────────────────────────────────────────────
    LcoreCtx& lcore(uint32_t lcore_id) {
        for (auto& c : ctxs_)
            if (c.lcore_id == lcore_id) return c;
        throw std::runtime_error("lcore not found");
    }

    WsClient& client(uint32_t lcore_id) {
        return *lcore(lcore_id).client;
    }

    // ── 向指定 lcore 的 ring_in 投递消息（主核调用）─────────────────────────
    bool send_to_lcore(uint32_t lcore_id, WsMsg msg) {
        LcoreCtx& ctx = lcore(lcore_id);
        // 堆分配，ring 内存放裸指针
        auto* p = new WsMsg(std::move(msg));
        if (rte_ring_enqueue(ctx.ring_in, p) != 0) {
            delete p;
            WSDK_WARN("ring_in[{}] full, msg dropped", lcore_id);
            return false;
        }
        return true;
    }

    bool broadcast(WsMsg msg) {
        bool ok = true;
        for (auto& ctx : ctxs_)
            ok &= send_to_lcore(ctx.lcore_id, msg);
        return ok;
    }

    // ── 从所有 ring_out 消费（主核调用，非阻塞）──────────────────────────────
    using OutHandler = std::function<void(uint32_t lcore_id, WsMsg&)>;
    void poll_output(const OutHandler& handler) {
        for (auto& ctx : ctxs_) {
            void* p = nullptr;
            while (rte_ring_dequeue(ctx.ring_out, &p) == 0) {
                auto* msg = static_cast<WsMsg*>(p);
                handler(ctx.lcore_id, *msg);
                delete msg;
            }
        }
    }

    // ── lcore 入口函数��传给 rte_eal_remote_launch）───────────────────────────
    static int lcore_func(void* arg) {
        auto* engine = static_cast<WsMcEngine*>(arg);
        uint32_t lc  = rte_lcore_id();

        LcoreCtx* ctx = nullptr;
        for (auto& c : engine->ctxs_)
            if (c.lcore_id == lc) { ctx = &c; break; }
        if (!ctx) return 0;

        WsClient& cli = *ctx->client;

        // 注册 on_message：把消息推入 ring_out
        cli.on_message([ctx](const WsMessage& msg) {
            auto* m = new WsMsg;
            m->dir  = WsMsg::Dir::FROM_WS;
            m->op   = uint8_t(msg.type == MsgType::Text   ? WsOp::Text
                            : msg.type == MsgType::Binary ? WsOp::Binary
                            : msg.type == MsgType::Ping   ? WsOp::Ping
                            : msg.type == MsgType::Pong   ? WsOp::Pong
                                                          : WsOp::Close);
            m->payload = msg.payload;
            if (rte_ring_enqueue(ctx->ring_out, m) != 0) {
                delete m;
                WSDK_WARN("ring_out[{}] full", ctx->lcore_id);
            }
        });

        // 主循环
        while (!ctx->quit.load(std::memory_order_relaxed)) {
            // 1. 驱动网络
            cli.tick();

            // 2. 消费 ring_in，发送应用消息
            void* p = nullptr;
            while (rte_ring_dequeue(ctx->ring_in, &p) == 0) {
                auto* msg = static_cast<WsMsg*>(p);
                if (cli.state() == WsState::OPEN) {
                    WsOp op = static_cast<WsOp>(msg->op);
                    if (op == WsOp::Text) {
                        cli.send_text(std::string_view(
                            reinterpret_cast<const char*>(msg->payload.data()),
                            msg->payload.size()));
                    } else if (op == WsOp::Binary) {
                        cli.send_binary(msg->payload.data(),
                                        msg->payload.size());
                    } else if (op == WsOp::Ping) {
                        cli.send_ping(msg->payload.data(),
                                      msg->payload.size());
                    } else if (op == WsOp::Close) {
                        cli.close(msg->close_code, msg->close_reason);
                    }
                }
                delete msg;
            }
        }
        return 0;
    }

    // ── 停止所有 lcore ────────────────────────────────────────────────────────
    void stop_all() {
        for (auto& ctx : ctxs_)
            ctx.quit.store(true, std::memory_order_relaxed);
        // 等待所有 lcore 退出
        uint32_t lc;
        RTE_LCORE_FOREACH_WORKER(lc) {
            rte_eal_wait_lcore(lc);
        }
    }

   private:
    DpdkPort&                          port_;
    std::vector<uint32_t>              lcore_ids_;
    std::vector<LcoreCtx>             ctxs_;
    std::vector<std::unique_ptr<WsClient>> clients_;
};

}  // namespace wsdk