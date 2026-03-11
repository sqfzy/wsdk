/**
 * DPDK WebSocket Client — 使用示例
 *
 * 运行方式（AF_PACKET，无需 IOMMU）：
 *   sudo ./dpdk-ws-example \
 *       --vdev=eth_af_packet0,iface=eth0 \
 *       --no-pci --log-level=info -- \
 *       --local-ip 192.168.1.100 \
 *       --remote-ip 192.168.1.1 \
 *       --remote-port 8080 \
 *       --path /ws
 */

#include <rte_byteorder.h>
#include <rte_eal.h>

#include <csignal>
#include <cstdlib>
#include <cstring>
#include <print>
#include <string>

#include "wsdk/wsdk.hpp"

// ─── 信号处理
// ─────────────────────────────────────────────────────────────────
static volatile bool g_quit = false;
static void on_signal(int) { g_quit = true; }

// ─── 简单命令行解析
// ───────────────────────────────────────────────────────────
struct AppArgs {
    uint32_t local_ip = RTE_IPV4(192, 168, 1, 100);
    uint16_t local_port = 0;
    uint32_t remote_ip = RTE_IPV4(192, 168, 1, 1);
    uint16_t remote_port = 8080;
    std::string host = "192.168.1.1:8080";
    std::string path = "/ws";
    std::string protocols = "";
    std::string driver = "net_af_packet";
};

static uint32_t parse_ip(const char* s) {
    unsigned a, b, c, d;
    if (std::sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4)
        throw std::invalid_argument(std::string("invalid IP: ") + s);
    return RTE_IPV4(a, b, c, d);
}

static AppArgs parse_args(int argc, char** argv) {
    AppArgs a;
    for (int i = 0; i < argc; ++i) {
        std::string_view arg = argv[i];
        auto next = [&]() -> const char* {
            if (i + 1 >= argc)
                throw std::runtime_error(std::string(arg) +
                                         " requires a value");
            return argv[++i];
        };
        if (arg == "--local-ip")
            a.local_ip = parse_ip(next());
        else if (arg == "--local-port")
            a.local_port = std::atoi(next());
        else if (arg == "--remote-ip")
            a.remote_ip = parse_ip(next());
        else if (arg == "--remote-port")
            a.remote_port = std::atoi(next());
        else if (arg == "--host")
            a.host = next();
        else if (arg == "--path")
            a.path = next();
        else if (arg == "--protocols")
            a.protocols = next();
        else if (arg == "--driver")
            a.driver = next();
    }

    // 若未显式指定 local-port，则随机分配一个 Ephemeral Port
    if (a.local_port == 0) {
        std::mt19937 rng{std::random_device{}()};
        std::uniform_int_distribution<uint16_t> dist(49152, 65535);
        a.local_port = dist(rng);
    }

    // 若未显式指定 host，用 remote-ip:remote-port 作为默认值
    if (a.host == "192.168.1.1:8080") {
        a.host =
            wsdk::ip_str(a.remote_ip) + ":" + std::to_string(a.remote_port);
    }
    return a;
}

// ─── main
// ─────────────────────────────────────────────────────────────────────
int main(int argc, char* argv[]) {
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    // ── EAL 初始化（消费 EAL 参数，返回剩余 argc/argv） ──────────────────────
    int eal_ret = rte_eal_init(argc, argv);
    if (eal_ret < 0) {
        std::print(stderr, "rte_eal_init failed: {}\n",
                   rte_strerror(rte_errno));
        return 1;
    }
    argc -= eal_ret;
    argv += eal_ret;

    // ── 解析应用参数
    // ──────────────────────────────────────────────────────────
    AppArgs args;
    try {
        args = parse_args(argc, argv);
    } catch (const std::exception& e) {
        std::print(stderr, "Args error: {}\n", e.what());
        return 1;
    }

    std::print(
        "Config:\n"
        "  local  : {}:{}\n"
        "  remote : {}:{}\n"
        "  host   : {}\n"
        "  path   : {}\n"
        "  driver : {}\n",
        wsdk::ip_str(args.local_ip), args.local_port,
        wsdk::ip_str(args.remote_ip), args.remote_port, args.host, args.path,
        args.driver);

    // ── 打开 DPDK 端口
    // ────────────────────────────────────────────────────────
    wsdk::DpdkPort port;
    try {
        port = wsdk::DpdkPort::open(args.driver);
    } catch (const std::exception& e) {
        std::print(stderr, "DpdkPort::open failed: {}\n", e.what());
        rte_eal_cleanup();
        return 1;
    }

    // ── 统计计数
    // ──────────────────────────────────────────────────────────────
    uint64_t tx_count = 0;
    uint64_t rx_count = 0;

    // ── 创建 WebSocket Client
    // ─────────────────────────────────────────────────
    wsdk::WsClient client(port);

    client
        .on_open([&] {
            std::print("[App] WebSocket OPEN\n");
            // 连接建立后立刻发送一条文本消息
            client.send_text("Hello from DPDK WebSocket Client!");
            ++tx_count;
        })
        .on_message([&](const wsdk::WsMessage& msg) {
            ++rx_count;
            switch (msg.type) {
                case wsdk::MsgType::Text:
                    std::print("[App] Text ({} B): {}\n", msg.payload.size(),
                               msg.as_text());
                    // echo 回去（演示）
                    client.send_text(msg.as_text());
                    ++tx_count;
                    break;

                case wsdk::MsgType::Binary:
                    std::print("[App] Binary ({} B)\n", msg.payload.size());
                    break;

                case wsdk::MsgType::Ping:
                    std::print("[App] Ping (auto-Pong sent)\n");
                    break;

                case wsdk::MsgType::Pong:
                    std::print("[App] Pong\n");
                    break;

                case wsdk::MsgType::Close:
                    std::print("[App] Close message\n");
                    break;
            }
        })
        .on_close([&](uint16_t code, std::string_view reason) {
            std::print("[App] WebSocket CLOSED: code={} reason={}\n", code,
                       reason);
            g_quit = true;
        })
        .on_error([&](std::string_view msg) {
            std::print(stderr, "[App] ERROR: {}\n", msg);
            g_quit = true;
        });

    // ── 发起连接（remote_mac 全 0 → 自动 ARP）
    // ────────────────────────────────
    client.connect({
        .local_ip = args.local_ip,
        .local_port = args.local_port,
        .remote_ip = args.remote_ip,
        .remote_port = args.remote_port,
        .host = args.host,
        .path = args.path,
        .protocols = args.protocols,
    });

    // ── 主事件循环
    // ────────────────────────────────────────────────────────────
    uint64_t loop = 0;
    uint64_t ping_loop = 0;

    while (!g_quit) {
        client.tick();

        // 每 10000 次循环（约 1 秒@100µs）发一次 Ping，保活
        if (client.state() == wsdk::WsState::OPEN &&
            loop - ping_loop >= 10000) {
            const char* ping_data = "keepalive";
            client.send_ping(ping_data, std::strlen(ping_data));
            ping_loop = loop;
            std::print("[App] Ping sent (TX={} RX={})\n", tx_count, rx_count);
        }

        ++loop;
        rte_delay_us_sleep(100);  // 100µs 轮询间隔
    }

    // ── 优雅关闭
    // ──────────────────────────────────────────────────────────────
    std::print("\n[App] Shutting down... TX={} RX={}\n", tx_count, rx_count);

    if (client.state() == wsdk::WsState::OPEN) client.close(1000, "bye");

    // 等待 Close 握手完成（最多 2 秒）
    uint32_t wait = 0;
    while (client.state() != wsdk::WsState::CLOSED && wait++ < 20000) {
        client.tick();
        rte_delay_us_sleep(100);
    }

    port.close();
    rte_eal_cleanup();
    return 0;
}
