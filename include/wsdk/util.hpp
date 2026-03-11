#pragma once
#include <generic/rte_cycles.h>
#include <rte_ether.h>

#include <cstdint>
#include <print>
#include <source_location>

// ─── 日志宏 ──────────────────────────────────────────────────────────────────

#define WSDK_LOG(level, fmt, ...)                    \
    std::print(                                      \
        "[wsdk][" level "][{}:{}] " fmt "\n",        \
        std::source_location::current().file_name(), \
        std::source_location::current().line() __VA_OPT__(, ) __VA_ARGS__)

#define WSDK_INFO(fmt, ...) WSDK_LOG("INFO ", fmt, ##__VA_ARGS__)
#define WSDK_WARN(fmt, ...) WSDK_LOG("WARN ", fmt, ##__VA_ARGS__)
#define WSDK_ERROR(fmt, ...) WSDK_LOG("ERROR", fmt, ##__VA_ARGS__)
#ifdef WSDK_DEBUG_LOG
#define WSDK_DBG(fmt, ...) WSDK_LOG("DEBUG", fmt, ##__VA_ARGS__)
#else
#define WSDK_DBG(fmt, ...) (void)0
#endif

namespace wsdk {

// ─── IP/MAC 打印辅助
// ──────────────────────────────────────────────────────────

inline std::string mac_str(const rte_ether_addr& m) {
    char buf[20];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  m.addr_bytes[0], m.addr_bytes[1], m.addr_bytes[2],
                  m.addr_bytes[3], m.addr_bytes[4], m.addr_bytes[5]);
    return buf;
}

inline std::string ip_str(uint32_t ip_hbo) {
    char buf[20];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", (ip_hbo >> 24) & 0xFF,
                  (ip_hbo >> 16) & 0xFF, (ip_hbo >> 8) & 0xFF, ip_hbo & 0xFF);
    return buf;
}

// ─── 时钟辅助（TSC → 毫秒）
// ───────────────────────────────────────────────────

inline uint64_t now_ms() {
    return rte_get_tsc_cycles() * 1000 / rte_get_tsc_hz();
}

}  // namespace wsdk
