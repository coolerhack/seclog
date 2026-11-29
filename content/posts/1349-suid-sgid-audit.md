---
id: 1349
title: Linux SUID/SGID 特权文件审计与加固
date: 2025-04-16
tags: [检测运营, Linux安全, 2026]
status: published
author: K4
cover: null
---

 Linux 的权限模型里，除了常规的 r（读）、w（写）、x（执行），还有两个特殊的 **s 标志位**：SUID（Set UID）和 SGID（Set GID）。设置了 SUID 的程序会以**文件属主（通常是 root）的身份**运行——这是正常功能所需（如 `passwd` 改密码），但也可能成为提权漏洞。本文讲怎么审计和加固。

> 本文为防御/系统安全导向，所有操作仅限你有权管理的系统。

## 0x01 SUID/SGID 是什么

```bash
# 查看权限位
ls -l /usr/bin/passwd
# -rwsr-xr-x 1 root root ...  ← 注意属主执行位上的 s

ls -l /usr/bin/wall
# -rwxr-sr-x 1 root tty ...   ← 属组执行位上的 s 是 SGID
```

- **SUID（u+s）**：程序运行时获得文件属主权限（root）
- **SGID（g+s）**：程序运行时获得文件属组权限；目录上设置则新建文件继承属组
- **Sticky Bit（o+t）**：目录上设置（如 `/tmp`），用户只能删自己的文件

数字表示：SUID=4、SGID=2、Sticky=1，放在权限位前面，如 `4755` = SUID + rwxr-xr-x。

## 0x02 为什么要审计

SUID 本身不是漏洞，但以下情况有风险：
- 不必要的程序被设了 SUID（扩大了攻击面）
- SUID 程序本身有命令注入/参数注入漏洞
- 管理员误操作给脚本加了 SUID

**经典风险程序**（不应有 SUID 或需重点关注）：`nmap`、`vim`、`find`、`bash`、`more`、`less`、`nano`、`pkexec`、`cp`、`awk`。这些程序大多支持"执行命令"的交互功能，一旦以 root 运行就等于给了 root shell。

## 0x03 审计命令

```bash
# 找出所有 SUID 文件
find / -perm -u=s -type f 2>/dev/null

# 找出所有 SGID 文件
find / -perm -g=s -type f 2>/dev/null

# 找出可写的 SUID 文件（高危）
find / -perm -u=s -type f -writable 2>/dev/null

# 更精确的现代写法
find / -perm /4000 -type f 2>/dev/null   # SUID
find / -perm /2000 -type f 2>/dev/null   # SGID
```

把结果和基线对比，任何新增的 SUID 文件都要调查。

## 0x04 风险研判

发现一个 SUID 程序后怎么判断风险：

```bash
# 1. 属主是不是 root
ls -l <文件路径>

# 2. 程序是否支持执行 shell / 外部命令
#    如 find -exec、vim :!、less !、nmap --interactive

# 3. 是否为系统必要程序
rpm -qf <文件路径>       # CentOS 查归属包
dpkg -S <文件路径>       # Debian/Ubuntu

# 4. 版本是否有已知漏洞（如 pkexec < 0.120 的 CVE-2021-4034）
<程序> --version
```

**CVE-2021-4034（PwnKit）**：`pkexec` 的老版本存在参数注入，任何非特权用户可提权到 root。这类已知漏洞必须优先补丁。

## 0x05 加固措施

```bash
# 1. 去掉不必要的 SUID 位
chmod u-s /path/to/program

# 2. 对必须保留的，限制可执行用户（用 sudo 替代 SUID）
# 编辑 /etc/sudoers
visudo
# 允许特定用户以 root 运行特定命令
# alice ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx

# 3. 给文件系统加 nosuid 选项（/etc/fstab）
# 对 /tmp、/home、移动存储挂载点：
# /dev/sdb1 /mnt/data ext4 defaults,nosuid,noexec 0 0

# 4. 更新有漏洞的程序
yum update polkit       # 修 PwnKit
apt install --only-upgrade policykit-1
```

## 0x06 检测规则

```bash
# 定期基线巡检脚本
#!/bin/bash
BASELINE=/var/lib/suid-baseline.txt
CURRENT=/tmp/suid-current.txt
find / -perm /4000 -type f 2>/dev/null | sort > $CURRENT
if [ ! -f $BASELINE ]; then
  cp $CURRENT $BASELINE
  echo "基线已建立"
else
  diff $BASELINE $CURRENT && echo "SUID 文件无变化" || echo "⚠️ SUID 文件有变化，请调查"
fi
```

把这个脚本放进 cron 每周跑一次，新增 SUID 文件立即告警。

## 0x07 常见坑

1. **盲目删除所有 SUID**：`passwd`、`sudo`、`su` 等必须保留，删了系统不能用
2. **只看 SUID 不看 SGID**：SGID 同样能提权到特定组
3. **忽略挂载点**：从外部挂载的分区如果没加 `nosuid`，SUID 照样生效
4. **容器里的 SUID**：容器逃逸场景下，容器内 SUID 程序是重要跳板
5. **没做基线**：不知道哪些是"正常"的，就无法发现"异常"

## 0x08 小结

SUID/SGID 审计的核心思路：**建立基线 → 定期巡检 → 发现新增就调查 → 不必要的去掉 → 必须的用 sudo 精细化控制**。SUID 不是洪水猛兽，但它是提权链条里最常见的一环，必须纳入常态化检查。

## 0x09 参考

- CVE-2021-4034 PwnKit：https://nvd.nist.gov/vuln/detail/CVE-2021-4034
- Linux 权限指南：https://www.gnu.org/software/coreutils/manual/html_node/File-permissions.html

> 本文用于系统安全加固实践。所有操作请在你有权管理的系统上进行。
