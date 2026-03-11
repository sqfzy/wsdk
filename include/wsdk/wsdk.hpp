#pragma once

// 单一入口：只需 #include "wsdk/wsdk.hpp"
#include "arp.hpp"
#include "tcp.hpp"
#include "util.hpp"
#include "ws_client.hpp"
#include "ws_codec.hpp"

// 扩展特性（按需引入）
#include "tls.hpp"        // TLS/wss:// 支持（需 mbedtls）
#include "multi_conn.hpp" // 多连接（五元组哈希表）
#include "multicore.hpp"  // 多核（rte_ring 核间消息）