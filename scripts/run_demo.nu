#!/usr/bin/env nu

print "🚀 开始配置 DPDK 环境..."

# ==========================================
# 1. 设置大页 (Hugepages)
# ==========================================
print "📦 配置 Hugepages (分配 1024 个 2MB 大页，共 2GB)..."
# Nushell 调用 sudo 写入系统文件最稳定的方式是通过 bash -c
sudo bash -c "echo 1024 > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages"

# 挂载 hugetlbfs (DPDK 需要用到。如果你的系统已默认挂载在 /dev/hugepages，这一步是可选的保险操作)
let huge_dir = "/mnt/huge"
sudo mkdir -p $huge_dir
try {
    # 尝试挂载，如果已经挂载则忽略错误
    sudo mount -t hugetlbfs nodev $huge_dir err> /dev/null
}

# ==========================================
# 2. 创建并配置 veth 网卡
# ==========================================
print "🌐 创建 veth_dpdk 和 veth_tap 网卡对..."

# 幂等性操作：如果已经存在，先删除旧的，防止重复运行脚本报错
try { sudo ip link del veth_dpdk err> /dev/null }

sudo ip link add veth_dpdk type veth peer name veth_tap
sudo ip link set veth_dpdk up
sudo ip link set veth_tap up

# 给 Linux 内核这一端配置 IP
print "💻 给 veth_tap 配置 IP: 10.0.0.1/24..."
sudo ip addr add 10.0.0.1/24 dev veth_tap

# ==========================================
# 3. 运行 DPDK Demo
# ==========================================
print "▶️ 启动 DPDK 应用程序..."

# 在 Nushell 中，推荐使用列表来组织长参数，这样不需要写难看的换行符 `\`
let dpdk_args = [
    # --- EAL 参数 ---
    "--no-pci"
    "--vdev=eth_af_packet0,iface=veth_dpdk"
    
    # --- 分隔符 ---
    "--"
    
    # --- 应用程序参数 ---
    "--driver" "net_af_packet"
    "--local-ip" "10.0.0.2"
    "--local-port" "12345"
    "--remote-ip" "10.0.0.1"
    "--remote-port" "8080"
    "--path" "/ws"
]

# 使用展开运算符 `...` 将列表作为参数传递给程序
sudo ./build/linux/x86_64/release/demo ...$dpdk_args
