#!/bin/sh

# ================= 配置区域 =================
# 程序所在的绝对路径
PROG_DIR="/root"
PROG_BIN="$PROG_DIR/ytu-net"

# 配置文件路径
CONF_FILE="$PROG_DIR/account.conf"

# 网关 IP
GATEWAY="10.10.12.254"

# 日志标签 (使用 logread | grep ytu-net 查看)
LOG_TAG="ytu-net-keepalive"
# ===========================================

# 1. 检查配置文件是否存在
if [ ! -f "$CONF_FILE" ]; then
    logger -t "$LOG_TAG" "错误: 找不到配置文件 $CONF_FILE"
    exit 1
fi

# 2. 读取账号密码
# shellcheck source=/dev/null
. "$CONF_FILE"

if [ -z "$USER" ] || [ -z "$PASS" ]; then
    logger -t "$LOG_TAG" "错误: 配置文件中未设置 USER 或 PASS"
    exit 1
fi

# 3. 检查网关连通性
# -c 1: 发送 1 个包
# -W 2: 等待 2 秒超时
if ! ping -c 1 -W 2 "$GATEWAY" >/dev/null 2>&1; then
    # 网关不通，通常意味着网线没插好或者没有物理链路，此时尝试登录没有意义
    # logger -t "$LOG_TAG" "网关不可达，跳过检测。"
    exit 0
fi

# 4. 检查当前登录状态
# 获取 info 命令的输出
INFO_OUTPUT=$("$PROG_BIN" info 2>&1)

# 判断输出中是否包含 "离线"
# 注意：grep -q 静默模式，找到返回 0，没找到返回 1
if echo "$INFO_OUTPUT" | grep -q "离线"; then
    logger -t "$LOG_TAG" "检测到状态为离线，正在尝试登录..."

    # 执行登录
    LOGIN_OUTPUT=$("$PROG_BIN" login -u "$USER" -p "$PASS" 2>&1)

    # 简单的登录结果记录
    logger -t "$LOG_TAG" "登录结果: $LOGIN_OUTPUT"
else
    # 状态是在线，什么都不做
    # logger -t "$LOG_TAG" "状态正常(在线)，无需操作。"
    :
fi