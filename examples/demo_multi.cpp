/**
 * demo_multi.cpp  —  多连接（MultiWsClient）+ 多核（WsMcEngine）示例
 *
 * 运行方式（需要至少 3 个 lcore）：
 *   sudo ./demo-multi \
 *       --vdev=eth_af_packet0,iface=eth0 \
 *       --no-pci -l 0-2 -- \
 *       --local-ip 192.168.1.100 \
 *       --remote-ip 192.168.1.1
 *
 * 演示：
 *   Section A: MultiWsClient — 在主核同时维护 2 条 WebSocket 连接
 *   Section B: WsMcEngine    — lcore 1/2 各持一个 WsClient，主核通过 ring 收发
 */

#include <rte_byteorder.h>
#include <rte_eal.h>
#include <rte_lcore.h>

#include <csignal>
#include <cstdlib>
#include <cstring>
#include <print>
#include <string>

#include "wsdk/wsdk.hpp"

static volatile bool g_quit = false;
static void on_signal(int) { g_quit = true; }

// ════════════════════════════════════════════════════════════════════════════
// Section A：多连接演示（单核，两条 WebSocket 到不同端口）
// ════════════════════════════════════════════════════════════════════════════
static void demo_multi_conn(wsdk::DpdkPort& port,
                             uint32_t local_ip,
                             uint32_t remote_ip) {
    wsdk::MultiWsClient mc(port);

    // 注意：id1/id2 先声明为默认值，在 lambda 内按值捕获之前需先赋值。
    // 为避免捕获未初始化问题，这里用 shared 包装句柄。
    wsdk::FiveTuple id1{}, id2{};

    id1 = mc.connect(
        {.local_ip    = local_ip,  .local_port  = 49001,
         .remote_ip   = remote_ip, .remote_port = 8080,
         .host = wsdk::ip_str(remote_ip) + ":8080",
         .path = "/ws"},
        /* on_open    */ [&] {
            std::print("[A][conn1] OPEN\n");
            mc.send_text(id1, "hello from conn1");
        },
        /* on_message */ [](const wsdk::WsMessage& m) {
            std::print("[A][conn1] recv {} B: {}\n",
                       m.payload.size(), m.as_text());
        },
        /* on_close   */ [](uint16_t c, std::string_view r) {
            std::print("[A][conn1] closed code={} reason={}\n", c, r);
        },
        /* on_error   */ [](std::string_view e) {
            std::print(stderr, "[A][conn1] error: {}\n", e);
        });

    id2 = mc.connect(
        {.local_ip    = local_ip,  .local_port  = 49002,
         .remote_ip   = remote_ip, .remote_port = 8081,
         .host = wsdk::ip_str(remote_ip) + ":8081",
         .path = "/feed"},
        /* on_open    */ [&] {
            std::print("[A][conn2] OPEN\n");
            mc.send_text(id2, "hello from conn2");
        },
        /* on_message */ [](const wsdk::WsMessage& m) {
            std::print("[A][conn2] recv {} B\n", m.payload.size());
        },
        /* on_close   */ [](uint16_t c, std::string_view r) {
            std::print("[A][conn2] closed code={} reason={}\n", c, r);
        });

    std::print("[A] MultiWsClient running: {} connections\n", mc.conn_count());

    uint64_t loop = 0;
    while (!g_quit) {
        mc.tick();
        // 每 ~5 秒 ping 两条连接（100µs × 50000 = 5s）
        if (loop % 50000 == 0 && loop > 0) {
            if (mc.state(id1) == wsdk::WsState::OPEN) mc.send_ping(id1);
            if (mc.state(id2) == wsdk::WsState::OPEN) mc.send_ping(id2);
            std::print("[A] ping sent (loop={})\n", loop);
        }
        ++loop;
        rte_delay_us_sleep(100);
    }

    // 优雅关闭
    if (mc.state(id1) == wsdk::WsState::OPEN) mc.close(id1, 1000, "bye");
    if (mc.state(id2) == wsdk::WsState::OPEN) mc.close(id2, 1000, "bye");
    for (int i = 0; i < 20000; ++i) {
        mc.tick();
        rte_delay_us_sleep(100);
        if (mc.state(id1) == wsdk::WsState::CLOSED &&
            mc.state(id2) == wsdk::WsState::CLOSED)
            break;
    }
    std::print("[A] MultiWsClient done\n");
}

// ════════════════════════════════════════════════════════════════════════════
// Section B：多核演示（lcore 1/2 各持一个独立 WsClient）
// ════════════════════════════════════════════════════════════════════════════
static void demo_multicore(wsdk::DpdkPort& port,
                            uint32_t local_ip,
                            uint32_t remote_ip) {
    // 收集可用 worker lcore（最多取 2 个）
    std::vector<uint32_t> workers;
    uint32_t lc;
    RTE_LCORE_FOREACH_WORKER(lc) {
        workers.push_back(lc);
        if (workers.size() >= 2) break;
    }
    if (workers.empty()) {
        std::print(stderr,
            "[B] No worker lcores available, skipping multicore demo\n");
        return;
    }
    std::print("[B] Using {} worker lcore(s)\n", workers.size());

    wsdk::WsMcEngine engine(port, workers);

    // ── 为每个 worker lcore 配置 WsClient 并发起连接 ─────────────────────
    for (size_t i = 0; i < workers.size(); ++i) {
        uint32_t wlc        = workers[i];
        uint16_t local_port = static_cast<uint16_t>(49100 + i);
        uint16_t remote_port= static_cast<uint16_t>(8080 + i);

        wsdk::WsClient& cli = engine.client(wlc);

        cli.on_open([wlc, &engine, wlc_cap = wlc] {
            std::print("[B][lcore {}] WS OPEN\n", wlc_cap);
            // 连接建立后立刻通过 ring 发一条消息
            wsdk::WsMsg msg;
            msg.dir  = wsdk::WsMsg::Dir::TO_WS;
            msg.op   = uint8_t(wsdk::WsOp::Text);
            std::string text = "hello from lcore " + std::to_string(wlc_cap);
            msg.payload.assign(text.begin(), text.end());
            engine.send_to_lcore(wlc_cap, std::move(msg));
        })
        .on_close([wlc](uint16_t code, std::string_view r) {
            std::print("[B][lcore {}] WS CLOSED code={} reason={}\n",
                       wlc, code, r);
        })
        .on_error([wlc](std::string_view e) {
            std::print(stderr, "[B][lcore {}] ERROR: {}\n", wlc, e);
        });

        cli.connect({
            .local_ip    = local_ip,
            .local_port  = local_port,
            .remote_ip   = remote_ip,
            .remote_port = remote_port,
            .host = wsdk::ip_str(remote_ip) + ":" +
                    std::to_string(remote_port),
            .path = "/ws",
        });
    }

    // ── 启动所有 worker lcore ────────────────────────────────────────────
    for (uint32_t wlc : workers) {
        int ret = rte_eal_remote_launch(
            wsdk::WsMcEngine::lcore_func, &engine, wlc);
        if (ret != 0)
            std::print(stderr, "[B] Failed to launch lcore {}\n", wlc);
    }

    // ── 主核：poll ring_out，收集来自各 lcore 的消息 ─────────────────────
    uint64_t loop     = 0;
    uint64_t bc_loop  = 0;

    while (!g_quit) {
        // 消费各 lcore 的 ring_out
        engine.poll_output([](uint32_t lcore_id, wsdk::WsMsg& msg) {
            if (msg.dir == wsdk::WsMsg::Dir::FROM_WS) {
                WsOp op = static_cast<wsdk::WsOp>(msg.op);
                if (op == wsdk::WsOp::Text) {
                    std::print("[B][main←lcore{}] Text: {}\n",
                               lcore_id,
                               std::string_view(
                                   reinterpret_cast<const char*>(
                                       msg.payload.data()),
                                   msg.payload.size()));
                } else {
                    std::print("[B][main←lcore{}] op={}\n",
                               lcore_id, msg.op);
                }
            }
        });

        // 每 ~3 秒向所有 lcore 广播一条 Ping
        if (loop - bc_loop >= 30000) {
            wsdk::WsMsg ping;
            ping.dir = wsdk::WsMsg::Dir::TO_WS;
            ping.op  = uint8_t(wsdk::WsOp::Ping);
            const char* kd = "keepalive";
            ping.payload.assign(kd, kd + std::strlen(kd));
            engine.broadcast(ping);
            bc_loop = loop;
            std::print("[B][main] broadcast ping (loop={})\n", loop);
        }

        ++loop;
        rte_delay_us_sleep(100);
    }

    // ── 优雅关闭：向每个 lcore 发 Close 消息，再等退出 ──────────────────
    for (uint32_t wlc : workers) {
        wsdk::WsMsg close_msg;
        close_msg.dir        = wsdk::WsMsg::Dir::TO_WS;
        close_msg.op         = uint8_t(wsdk::WsOp::Close);
        close_msg.close_code = 1000;
        std::strncpy(close_msg.close_reason, "bye",
                     sizeof(close_msg.close_reason) - 1);
        engine.send_to_lcore(wlc, std::move(close_msg));
    }
    rte_delay_us_sleep(500'000);  // 等 500ms 让握手完成
    engine.stop_all();
    std::print("[B] WsMcEngine stopped\n");
}

// ════════════════════════════════════════════════════════════════════════════
// main
// ════════════════════════════════════════════════════════════════════════════
int main(int argc, char* argv[]) {
    signal(SIGINT,  on_signal);
    signal(SIGTERM, on_signal);

    int eal_ret = rte_eal_init(argc, argv);
    if (eal_ret < 0) {
        std::print(stderr, "rte_eal_init failed\n");
        return 1;
    }
    argc -= eal_ret;
    argv += eal_ret;

    // ── 简易参数解析 ─────────────────────────────────────────────────────
    uint32_t local_ip  = RTE_IPV4(192, 168, 1, 100);
    uint32_t remote_ip = RTE_IPV4(192, 168, 1,   1);
    bool     do_multi  = true;   // --no-multi 可跳过 Section A
    bool     do_mc     = true;   // --no-mc    可跳过 Section B

    for (int i = 0; i < argc; ++i) {
        std::string_view a = argv[i];
        auto next = [&]() -> const char* {
            return (i + 1 < argc) ? argv[++i] : "";
        };
        if (a == "--local-ip") {
            unsigned p, q, r, s;
            std::sscanf(next(), "%u.%u.%u.%u", &p, &q, &r, &s);
            local_ip = RTE_IPV4(p, q, r, s);
        } else if (a == "--remote-ip") {
            unsigned p, q, r, s;
            std::sscanf(next(), "%u.%u.%u.%u", &p, &q, &r, &s);
            remote_ip = RTE_IPV4(p, q, r, s);
        } else if (a == "--no-multi") {
            do_multi = false;
        } else if (a == "--no-mc") {
            do_mc = false;
        }
    }

    std::print("local={} remote={}\n",
               wsdk::ip_str(local_ip), wsdk::ip_str(remote_ip));

    // ── 打开 DPDK 端口 ───────────────────────────────────────────────────
    wsdk::DpdkPort port;
    try {
        port = wsdk::DpdkPort::open();
    } catch (const std::exception& e) {
        std::print(stderr, "DpdkPort::open failed: {}\n", e.what());
        rte_eal_cleanup();
        return 1;
    }

    // ── 运行演示 ─────────────────────────────────────────────────────────
    if (do_multi) {
        std::print("\n═══ Section A: MultiWsClient (multi-conn) ═══\n");
        demo_multi_conn(port, local_ip, remote_ip);
        g_quit = false;  // 重置，继续 Section B
    }

    if (do_mc) {
        std::print("\n═══ Section B: WsMcEngine (multi-core) ═══\n");
        demo_multicore(port, local_ip, remote_ip);
    }

    port.close();
    rte_eal_cleanup();
    return 0;
}