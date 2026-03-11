add_rules("mode.debug", "mode.release")

add_requires("dpdk")
add_requires("mbedtls", {optional = true})  -- TLS 特性可选

-- ── 公共编译选项 ──────────────────────────────────────────────────────────────
local common_cxflags = {
    "-march=native", "-O3", "-D_GNU_SOURCE",
    "-DALLOW_EXPERIMENTAL_API",
}
local common_syslinks = {"pthread", "dl", "numa", "m"}

-- ── 辅助：配置单个 target ──────────────────────────────────────────────────
local function setup_target(name, src)
    target(name)
        set_kind("binary")
        set_languages("cxx23")
        add_includedirs("include")
        add_files(src)
        add_packages("dpdk")
        add_cxflags(common_cxflags, {force = true})
        add_syslinks(common_syslinks)
        if is_mode("debug") then
            add_defines("WSDK_DEBUG_LOG")
            add_cxflags("-g", "-fsanitize=address", {force = true})
            add_ldflags("-fsanitize=address",       {force = true})
        end
    target_end()
end

-- ── demo（原始单连接示例）────────────────────────────────────────────────────
setup_target("demo", "examples/demo.cpp")

-- ── demo-tls（wss:// TLS 示例，需要 mbedtls）────────────────────────────────
target("demo-tls")
    set_kind("binary")
    set_languages("cxx23")
    add_includedirs("include")
    add_files("examples/demo_tls.cpp")
    add_packages("dpdk")
    add_cxflags(common_cxflags, {force = true})
    add_syslinks(common_syslinks)

    -- mbedtls（若未安装则跳过编译）
    if has_package("mbedtls") then
        add_packages("mbedtls")
        add_defines("WSDK_TLS_ENABLED")
    else
        add_defines("WSDK_NO_TLS")
        set_enabled(false)
        print("WARNING: mbedtls not found, demo-tls disabled")
    end

    if is_mode("debug") then
        add_defines("WSDK_DEBUG_LOG")
        add_cxflags("-g", {force = true})
    end
target_end()

-- ── demo-multi（多连接 + 多核示例）──────────────────────────────────────────
setup_target("demo-multi", "examples/demo_multi.cpp")