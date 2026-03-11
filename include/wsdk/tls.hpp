#pragma once
/**
 * wsdk/tls.hpp  —  mbedTLS Bio 适配层
 *
 * 设计：
 *  TlsBio   : 实现 mbedtls_ssl_set_bio() 所需的 send/recv 回调，
 *             将明文数据通过 TcpConn::write() 发出，缓存从 TcpConn::on_data
 *             收到的密文并喂给 mbedTLS。
 *
 *  TlsConn  : 组合 TcpConn + mbedTLS，对外暴露与 TcpConn 相同的接口
 *             (on_open / on_data / on_close / write / close / tick /
 * on_frame)， 让 WsClient 无需感知 TLS 的存在。 TCP ESTABLISHED → TLS handshake
 * → on_open_cb
 *
 * 依赖：mbedtls >= 3.x  (xmake: add_requires("mbedtls"))
 */

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>  // 仅取 MBEDTLS_ERR_SSL_WANT_READ/WRITE
#include <mbedtls/ssl.h>

#include <cstring>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "tcp.hpp"
#include "util.hpp"

namespace wsdk {

// ─── TlsConn ─────────────────────────────────────────────────────────────────
//
//  使用方式与 TcpConn 完全相同（drop-in replacement）。
//  WsClient 只需将 tcp_ 从 TcpConn 换成 TlsConn。

class TlsConn {
   public:
    struct Config {
        TcpConn::Config tcp;       // 底层 TCP 配置
        std::string sni;           // SNI hostname（可为空）
        bool verify_cert = false;  // 是否校验服务器证书（生产应为 true）
    };

    explicit TlsConn(Config cfg) : cfg_(std::move(cfg)), tcp_(cfg_.tcp) {
        mbedtls_ssl_init(&ssl_);
        mbedtls_ssl_config_init(&ssl_conf_);
        mbedtls_entropy_init(&entropy_);
        mbedtls_ctr_drbg_init(&ctr_drbg_);

        // 熵源 & DRBG
        int ret =
            mbedtls_ctr_drbg_seed(&ctr_drbg_, mbedtls_entropy_func, &entropy_,
                                  reinterpret_cast<const uint8_t*>("wsdk"), 4);
        if (ret != 0) {
            WSDK_ERROR("TLS: ctr_drbg_seed failed {:x}", ret);
        }

        // TLS 客户端配置
        mbedtls_ssl_config_defaults(&ssl_conf_, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT);

        if (!cfg_.verify_cert)
            mbedtls_ssl_conf_authmode(&ssl_conf_, MBEDTLS_SSL_VERIFY_NONE);

        mbedtls_ssl_conf_rng(&ssl_conf_, mbedtls_ctr_drbg_random, &ctr_drbg_);

        mbedtls_ssl_setup(&ssl_, &ssl_conf_);

        if (!cfg_.sni.empty())
            mbedtls_ssl_set_hostname(&ssl_, cfg_.sni.c_str());

        // 注册 Bio：send → tcp write，recv ← rx_buf_
        mbedtls_ssl_set_bio(&ssl_, this, tls_send, tls_recv, nullptr);
    }

    ~TlsConn() {
        mbedtls_ssl_free(&ssl_);
        mbedtls_ssl_config_free(&ssl_conf_);
        mbedtls_ctr_drbg_free(&ctr_drbg_);
        mbedtls_entropy_free(&entropy_);
    }

    // ── 与 TcpConn 相同的回调 API
    // ─────────────────────────────────────────────
    void on_data(TcpDataCb cb) { app_data_cb_ = std::move(cb); }
    void on_open(TcpOpenCb cb) { app_open_cb_ = std::move(cb); }
    void on_close(TcpCloseCb cb) { app_close_cb_ = std::move(cb); }

    TcpState state() const { return tcp_.state(); }

    // ── 主动连接：先建 TCP，TCP 建立后自动发起 TLS 握手 ─────────────────────
    void connect() {
        tcp_.on_open([this] {
            WSDK_INFO("TLS: TCP up, starting handshake");
            tls_phase_ = TlsPhase::HANDSHAKE;
            do_handshake();
        });
        tcp_.on_data([this](const uint8_t* d, uint32_t n) {
            // 密文喂入 rx_buf_，由 tls_recv Bio 消费
            rx_buf_.insert(rx_buf_.end(), d, d + n);
            if (tls_phase_ == TlsPhase::HANDSHAKE) {
                do_handshake();
            } else if (tls_phase_ == TlsPhase::APP) {
                do_app_read();
            }
        });
        tcp_.on_close([this](std::string_view r) {
            tls_phase_ = TlsPhase::CLOSED;
            if (app_close_cb_) app_close_cb_(r);
        });
        tcp_.connect();
    }

    // ── 应用层写（明文 → TLS 加密 → TCP）─────────────────────────────────────
    bool write(const uint8_t* data, uint32_t len) {
        if (tls_phase_ != TlsPhase::APP) return false;
        size_t sent = 0;
        while (sent < len) {
            int ret = mbedtls_ssl_write(&ssl_, data + sent,
                                        static_cast<size_t>(len) - sent);
            if (ret > 0) {
                sent += static_cast<size_t>(ret);
            } else if (ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
                continue;  // 重试（Bio 内部缓冲，实际不会阻塞）
            } else {
                char errbuf[128];
                mbedtls_strerror(ret, errbuf, sizeof(errbuf));
                WSDK_ERROR("TLS write error: {}", errbuf);
                return false;
            }
        }
        return true;
    }

    // ── 主动关闭 ─────────────────────────────────────────────────────────────
    void close() {
        if (tls_phase_ == TlsPhase::APP) {
            mbedtls_ssl_close_notify(&ssl_);
        }
        tcp_.close();
    }

    // ── 收帧（转发给底层 TCP） ─────────────────────────────────────────────
    void on_frame(const uint8_t* frame, uint16_t flen) {
        tcp_.on_frame(frame, flen);
    }

    // ── 定时驱动（转发给底层 TCP） ─────────────────────────��──────────────
    void tick() { tcp_.tick(); }

   private:
    enum class TlsPhase { IDLE, HANDSHAKE, APP, CLOSED };

    // ── TLS 握手（可能需多轮喂数据）──────────────────────────────────────────
    void do_handshake() {
        int ret = mbedtls_ssl_handshake(&ssl_);
        if (ret == 0) {
            WSDK_INFO("TLS handshake complete ({})",
                      mbedtls_ssl_get_ciphersuite(&ssl_));
            tls_phase_ = TlsPhase::APP;
            if (app_open_cb_) app_open_cb_();
            // 握手期间可能已有应用数据
            do_app_read();
        } else if (ret == MBEDTLS_ERR_SSL_WANT_READ ||
                   ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            // 等待更多网络数据，什么都不做
        } else {
            char errbuf[128];
            mbedtls_strerror(ret, errbuf, sizeof(errbuf));
            WSDK_ERROR("TLS handshake failed: {}", errbuf);
            tcp_.close();
        }
    }

    // ── 读取解密后的应用数据 ─────────────────────────────────────────────────
    void do_app_read() {
        uint8_t tmp[4096];
        while (true) {
            int ret = mbedtls_ssl_read(&ssl_, tmp, sizeof(tmp));
            if (ret > 0) {
                if (app_data_cb_) app_data_cb_(tmp, static_cast<uint32_t>(ret));
            } else if (ret == MBEDTLS_ERR_SSL_WANT_READ ||
                       ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
                break;
            } else if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || ret == 0) {
                WSDK_INFO("TLS peer closed");
                tcp_.close();
                break;
            } else {
                char errbuf[128];
                mbedtls_strerror(ret, errbuf, sizeof(errbuf));
                WSDK_ERROR("TLS read error: {}", errbuf);
                tcp_.close();
                break;
            }
        }
    }

    // ── Bio 回调：mbedTLS → 我们（send 明文，实际是加密后的 TLS record）─────
    static int tls_send(void* ctx, const uint8_t* buf, size_t len) {
        auto* self = static_cast<TlsConn*>(ctx);
        // 直接调用底层 TCP 发送
        bool ok = self->tcp_.write(buf, static_cast<uint32_t>(len));
        if (!ok) return MBEDTLS_ERR_NET_SEND_FAILED;
        return static_cast<int>(len);
    }

    // ── Bio 回调：mbedTLS ← 我们（recv，从 rx_buf_ 取密文）─────────────────
    static int tls_recv(void* ctx, uint8_t* buf, size_t len) {
        auto* self = static_cast<TlsConn*>(ctx);
        if (self->rx_buf_.empty()) return MBEDTLS_ERR_SSL_WANT_READ;
        size_t n = std::min(len, self->rx_buf_.size());
        std::memcpy(buf, self->rx_buf_.data(), n);
        self->rx_buf_.erase(self->rx_buf_.begin(),
                            self->rx_buf_.begin() + static_cast<ptrdiff_t>(n));
        return static_cast<int>(n);
    }

    // ── 成员 ─────────────────────────────────────────────────────────────────
    Config cfg_;
    TcpConn tcp_;

    mbedtls_ssl_context ssl_;
    mbedtls_ssl_config ssl_conf_;
    mbedtls_entropy_context entropy_;
    mbedtls_ctr_drbg_context ctr_drbg_;

    TlsPhase tls_phase_ = TlsPhase::IDLE;

    std::vector<uint8_t> rx_buf_;  // TCP 密文缓冲（等待 Bio recv 消费）

    TcpDataCb app_data_cb_;
    TcpOpenCb app_open_cb_;
    TcpCloseCb app_close_cb_;
};

// ─── TLS 版 WsClient
// ──────────────────────────────────────────────────────────
//
// 与 WsClient 完全相同，仅将内部 TcpConn 替换为 TlsConn。
// 通过 template 参数复用 WsClient 逻辑（见 ws_client.hpp 末尾的 using）。

}  // namespace wsdk
