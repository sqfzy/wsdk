add_rules("mode.debug", "mode.release")

add_requires("dpdk")

-- ── 主目标 ────────────────────────────────────────────────────────────────────
target("demo")
    set_kind("binary")
    set_languages("cxx23")

    -- header-only 库路径
    add_includedirs("include")

    -- 示例源文件
    add_files("examples/demo.cpp")

    -- DPDK 包（自动填充 includedirs / linkdirs / links / cflags）
    add_packages("dpdk")

    -- DPDK 必须的编译选项
    add_cxflags(
        "-march=native",
        "-O3",
        "-D_GNU_SOURCE",
        "-DALLOW_EXPERIMENTAL_API", -- 某些 DPDK API 需要
        {force = true}
    )

    -- DPDK 静态链接需要 --whole-archive
    -- （动态链接可去掉这段，保留 add_packages("dpdk") 即可）
    -- add_ldflags(
    --     "-Wl,--whole-archive,-ldpdk,--no-whole-archive",
    --     {force = true}
    -- )

    -- 运行时依赖
    add_syslinks("pthread", "dl", "numa", "m")

    -- Debug 模式开启 wsdk 详细日志
    if is_mode("debug") then
        add_defines("WSDK_DEBUG_LOG")
        add_cxflags("-g", "-fsanitize=address", {force = true})
        add_ldflags("-fsanitize=address",       {force = true})
    end
