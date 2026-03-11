#pragma once

#include <array>
#include <cstring>
#include <functional>
#include <random>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace wsdk {

// ─── WebSocket Opcode
// ─────────────────────────────────────────────────────────
enum class WsOp : uint8_t {
    Continuation = 0x0,
    Text = 0x1,
    Binary = 0x2,
    Close = 0x8,
    Ping = 0x9,
    Pong = 0xA,
};

struct WsFrame {
    bool fin = true;
    WsOp opcode = WsOp::Text;
    std::vector<uint8_t> payload;
};

// ─── SHA-1（RFC 3174，无外部依赖）
// ────────────────────────────────────────────

inline std::array<uint8_t, 20> sha1_digest(const void* input, size_t len) {
    auto rot = [](uint32_t v, int n) { return (v << n) | (v >> (32 - n)); };

    uint32_t h[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u,
                     0xC3D2E1F0u};

    const uint8_t* msg_src = static_cast<const uint8_t*>(input);
    std::vector<uint8_t> m(msg_src, msg_src + len);
    m.push_back(0x80);
    while (m.size() % 64 != 56) m.push_back(0);
    uint64_t bl = static_cast<uint64_t>(len) * 8;
    for (int i = 7; i >= 0; --i) m.push_back((bl >> (i * 8)) & 0xFF);

    for (size_t off = 0; off < m.size(); off += 64) {
        uint32_t w[80]{};
        for (int i = 0; i < 16; ++i)
            w[i] = (uint32_t(m[off + i * 4]) << 24) |
                   (uint32_t(m[off + i * 4 + 1]) << 16) |
                   (uint32_t(m[off + i * 4 + 2]) << 8) | m[off + i * 4 + 3];
        for (int i = 16; i < 80; ++i)
            w[i] = rot(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; ++i) {
            uint32_t f, k;
            if (i < 20) {
                f = (b & c) | (~b & d);
                k = 0x5A827999u;
            } else if (i < 40) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1u;
            } else if (i < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCu;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6u;
            }
            uint32_t t = rot(a, 5) + f + e + k + w[i];
            e = d;
            d = c;
            c = rot(b, 30);
            b = a;
            a = t;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
    }

    std::array<uint8_t, 20> out{};
    for (int i = 0; i < 5; ++i) {
        out[i * 4] = (h[i] >> 24) & 0xFF;
        out[i * 4 + 1] = (h[i] >> 16) & 0xFF;
        out[i * 4 + 2] = (h[i] >> 8) & 0xFF;
        out[i * 4 + 3] = h[i] & 0xFF;
    }
    return out;
}

// ─── Base64
// ───────────────────────────────────────────────────────────────────

inline std::string b64_encode(const uint8_t* data, size_t len) {
    static constexpr char T[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = uint32_t(data[i]) << 16;
        if (i + 1 < len) v |= uint32_t(data[i + 1]) << 8;
        if (i + 2 < len) v |= uint32_t(data[i + 2]);
        out += T[(v >> 18) & 0x3F];
        out += T[(v >> 12) & 0x3F];
        out += (i + 1 < len) ? T[(v >> 6) & 0x3F] : '=';
        out += (i + 2 < len) ? T[(v) & 0x3F] : '=';
    }
    return out;
}

// ─── WebSocket Key
// ────────────────────────────────────────────────────────────

inline std::string make_ws_key() {
    std::mt19937 rng{std::random_device{}()};
    uint8_t k[16];
    uint32_t v;
    for (int i = 0; i < 4; ++i) {
        v = std::uniform_int_distribution<uint32_t>{}(rng);
        std::memcpy(k + i * 4, &v, 4);
    }
    return b64_encode(k, 16);
}

// ─── HTTP Upgrade 请求
// ────────────────────────────────────────────────────────

inline std::string make_upgrade_req(std::string_view host,
                                    std::string_view path, std::string_view key,
                                    std::string_view protocols = "") {
    std::ostringstream ss;
    ss << "GET " << path << " HTTP/1.1\r\n"
       << "Host: " << host << "\r\n"
       << "Upgrade: websocket\r\n"
       << "Connection: Upgrade\r\n"
       << "Sec-WebSocket-Key: " << key << "\r\n"
       << "Sec-WebSocket-Version: 13\r\n";
    if (!protocols.empty())
        ss << "Sec-WebSocket-Protocol: " << protocols << "\r\n";
    ss << "\r\n";
    return ss.str();
}

// ─── 验证 Sec-WebSocket-Accept
// ────────────────────────────────────────────────

inline bool verify_accept(std::string_view response, std::string_view key) {
    constexpr std::string_view MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    std::string cat = std::string(key) + std::string(MAGIC);
    auto h = sha1_digest(cat.data(), cat.size());
    std::string expected = b64_encode(h.data(), h.size());

    auto pos = response.find("Sec-WebSocket-Accept:");
    if (pos == std::string_view::npos) return false;
    pos = response.find_first_not_of(" \t", pos + 21);
    if (pos == std::string_view::npos) return false;
    auto end = response.find("\r\n", pos);
    std::string_view got = response.substr(pos, end - pos);
    return got == expected;
}

// ─── 帧编码（客户端强制 mask）
// ────────────────────────────────────────────────

inline std::vector<uint8_t> encode_frame(WsOp op, const uint8_t* data,
                                         size_t len, bool do_mask = true) {
    std::vector<uint8_t> f;
    f.reserve(2 + 8 + 4 + len);
    f.push_back(0x80 | uint8_t(op));

    uint8_t mbit = do_mask ? 0x80 : 0x00;
    if (len < 126) {
        f.push_back(mbit | uint8_t(len));
    } else if (len < 65536) {
        f.push_back(mbit | 126);
        f.push_back((len >> 8) & 0xFF);
        f.push_back(len & 0xFF);
    } else {
        f.push_back(mbit | 127);
        for (int i = 7; i >= 0; --i) f.push_back((len >> (i * 8)) & 0xFF);
    }

    uint8_t mk[4] = {};
    if (do_mask) {
        std::mt19937 rng{std::random_device{}()};
        uint32_t kv = std::uniform_int_distribution<uint32_t>{}(rng);
        std::memcpy(mk, &kv, 4);
        f.insert(f.end(), mk, mk + 4);
    }
    for (size_t i = 0; i < len; ++i)
        f.push_back(data[i] ^ (do_mask ? mk[i % 4] : 0));
    return f;
}

// ─── 流式帧解码（处理 TCP 分包） ─────────────────────────────────────────────

class WsDecoder {
   public:
    using FrameCb = std::function<void(WsFrame)>;

    void feed(const uint8_t* data, uint32_t len, const FrameCb& cb) {
        buf_.insert(buf_.end(), data, data + len);
        while (try_decode(cb)) {
        }
    }

    void reset() {
        buf_.clear();
        frag_buf_.clear();
        frag_op_ = WsOp::Text;
    }

   private:
    bool try_decode(const FrameCb& cb) {
        if (buf_.size() < 2) return false;

        bool fin = (buf_[0] & 0x80) != 0;
        WsOp op = WsOp(buf_[0] & 0x0F);
        bool masked = (buf_[1] & 0x80) != 0;
        uint64_t plen = buf_[1] & 0x7F;
        size_t hlen = 2;

        if (plen == 126) {
            if (buf_.size() < 4) return false;
            plen = (uint64_t(buf_[2]) << 8) | buf_[3];
            hlen = 4;
        } else if (plen == 127) {
            if (buf_.size() < 10) return false;
            plen = 0;
            for (int i = 0; i < 8; ++i) plen = (plen << 8) | buf_[2 + i];
            hlen = 10;
        }
        if (masked) hlen += 4;
        if (buf_.size() < hlen + plen) return false;

        const uint8_t* mk = masked ? buf_.data() + hlen - 4 : nullptr;
        const uint8_t* src = buf_.data() + hlen;

        std::vector<uint8_t> payload(plen);
        for (uint64_t i = 0; i < plen; ++i)
            payload[i] = src[i] ^ (masked ? mk[i % 4] : 0);

        buf_.erase(buf_.begin(),
                   buf_.begin() + static_cast<ptrdiff_t>(hlen + plen));

        // 分片重组
        if (op == WsOp::Continuation) {
            frag_buf_.insert(frag_buf_.end(), payload.begin(), payload.end());
            if (fin) {
                WsFrame frame;
                frame.fin = true;
                frame.opcode = frag_op_;
                frame.payload = std::move(frag_buf_);
                frag_buf_.clear();
                cb(std::move(frame));
            }
        } else if (op == WsOp::Text || op == WsOp::Binary) {
            if (!fin) {
                // 首段
                frag_op_ = op;
                frag_buf_ = std::move(payload);
            } else {
                WsFrame frame;
                frame.fin = true;
                frame.opcode = op;
                frame.payload = std::move(payload);
                cb(std::move(frame));
            }
        } else {
            // 控制帧（Ping/Pong/Close），RFC 规定不分片
            WsFrame frame;
            frame.fin = true;
            frame.opcode = op;
            frame.payload = std::move(payload);
            cb(std::move(frame));
        }
        return true;
    }

    std::vector<uint8_t> buf_;
    // 分片重组
    WsOp frag_op_ = WsOp::Text;
    std::vector<uint8_t> frag_buf_;
};

}  // namespace wsdk
