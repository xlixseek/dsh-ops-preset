---
name: ops-linux-host-triage
description: Use when triaging a Linux host as a sysadmin — a 14-dimension read-only evidence sweep (identity, systemd units, processes, sockets and exposure, filesystems and inodes, memory and OOM, kernel/panic/crash, modules, logs and audit, cron and timers, network/DNS/proxy/NTP, firewall, packages and patches, accounts and MAC). Loading it grants no permission to modify the host; every command is L0 read-only and every traversal has a hard limit. 中文：Linux 主机 14 维只读取证，仅在需要现场排障时加载正文。
---

# Linux 主机 14 维只读取证（ops-linux-host-triage）

L0 取证包：全部命令只读、不改状态、不做无界遍历。按现象挑维度执行，结论必须落回「判定阈值与分级」那张表。

铁律：

- **L0 只读**：免授权，直接跑并落盘（`host_info-*.md`），不用先问「可以开始吗」。三道闸门只拦写入与危险动作，不拦取证。
- **无界遍历一律算伪只读**：`find /`、`grep -rn /`、`du -sh /*`（无 `-d 1` 限深）、`tar` 全盘打包、无 `-n` / `--since` 的 `journalctl`、`dmesg -w`、`tail -f`、`tcpdump` 无 `-c`、`dd` 读块设备——一条都不许出现在取证里。每条遍历都要带 `-maxdepth`、`-n`、`--since`、`-c` 或主机清单落文件。
- **只读也可能有代价**：`journalctl` 在大 journal 上会扫盘、`ss -p` 要 root 才看得到进程名、`lsof` 全量很慢。用 `--since`/`-n`/按 PID 收敛，并给单条命令计个时间。
- 每条命令写清**在哪台主机、什么用户**（`root` / `sudo` 可用 / 普通用户）执行；输出保留原文（时间戳、PID、错误码、路径）。
- 采样类（`vmstat`/`iostat`/`pidstat`）跑 3 次或 1,3 采样，单点无意义。
- 只读证据也可能含敏感信息（`/etc/shadow` 只有哈希、私钥、token）。**不要 `cat` 全文贴进报告**，只记存在性与元数据；确需引用时打码。

## 报告用脱敏过滤器（可执行）

D2/D14 等输出在写入报告或粘贴聊天前先经过下列 `redact` 过滤；账号名/家目录另行替换为 `<acct-N>`/`<home>`，原始完整输出只留在本地受控目录，不直接贴出。

```bash
redact() {
  sed -E \
    -e 's/^([[:space:]]*)(Environment)=.*/\1\2=<redacted>/' \
    -e 's/^([[:space:]]*)(User|Group)=.*/\1\2=<redacted>/' \
    -e 's/^([[:space:]]*)(allowusers|allowgroups|denyusers|denygroups)[[:space:]].*/\1\2 <redacted>/I' \
    -e 's/(--?(password|passwd|pwd|token|secret|api[_-]?key)[= ]+)[^[:space:]]+/\1<redacted>/g' \
    -e 's/(^|[[:space:]])(password|passwd|pwd|token|secret|api[_-]?key)=[^[:space:]]+/\1\2=<redacted>/g' \
    -e 's|(Bearer[[:space:]]+)[A-Za-z0-9._~+/-]+=*|\1<redacted>|g' \
    -e 's#(https?://)[^/@[:space:]]+@#\1<redacted>@#g'
}
```

---

## D1 身份与系统基线

```bash
uname -a; cat /etc/os-release; hostnamectl 2>/dev/null; uptime
whoami; id; sudo -n true 2>/dev/null && echo "sudo=可用(免密)" || echo "sudo=需密码或不可用"
date; timedatectl 2>/dev/null | head -6
cat /proc/sys/kernel/osrelease; getconf LONG_BIT
last reboot | head -5
```

基线三问：**是谁**（角色：物理机/云主机/容器宿主/跳板）、**跑了多久**（`uptime` 与 `last reboot` 对得上吗）、**你是谁**（root/sudo/普通用户，决定后面哪些维度是盲区）。

容器里跑要先分辨：`systemd-detect-virt` 返回 `docker`/`lxc`/`kvm` 时，D2/D6/D8 的结论口径完全不同（在容器里看到的 `/proc`、`dmesg` 是宿主的裁剪视图）。

## D2 systemd 单元与服务

```bash
systemctl --failed --no-pager
systemctl list-units --type=service --state=running --no-pager | head -40
systemctl list-units --type=service --all --no-pager | awk '$3=="loaded" && $4=="inactive"' | head -20
systemctl list-timers --all --no-pager | head -20
# 单个单元的真相：来源文件、真实 ExecStart、运行账号、最近状态（先执行上方 redact）
systemctl cat UNIT.service 2>/dev/null | head -40 | redact
systemctl show UNIT.service -p FragmentPath -p ExecStart -p User -p Group -p Restart -p ActiveEnterTimestamp -p NRestarts | redact
systemctl status UNIT.service --no-pager -l | head -20 | redact
```

判读：`failed` 单元是明确发现（中/高看影响面）；`enabled` 但 `inactive` 的服务是「本该在跑却没跑」；`NRestarts` 很大 = 反复崩；`ExecStart` 指向 `/tmp`、`/home`、`/var/tmp` 属来源可疑，先取证（`FragmentPath`、mtime、属主、包归属）再定性。

## D3 进程与资源

```bash
ps -eo pid,ppid,user,etimes,pcpu,pmem,rss,stat,cmd --sort=-pcpu | head -20
ps -eo pid,ppid,user,etimes,pcpu,pmem,rss,stat,cmd --sort=-rss | head -15
ps -eLf | wc -l; ps -eo stat | sort | uniq -c | sort -rn | head
# 可疑进程的真相：可执行文件、cwd、打开的文件、父进程
readlink -f /proc/PID/exe; readlink -f /proc/PID/cwd; tr '\0' ' ' < /proc/PID/cmdline; echo
cat /proc/PID/status | egrep 'Name|State|PPid|Uid|Gid|Threads|VmRSS'
ps -o pid,ppid,cmd -p $(awk '{print $4}' /proc/PID/stat)
vmstat 1 3; cat /proc/loadavg; nproc
```

`stat` 里的 `D`（不可中断睡眠）大量出现 = IO 或存储问题信号；`Z`（僵尸）要看父进程是否回收。`/proc/PID/exe` 显示 `(deleted)` 表示二进制被替换过——高价值线索。

## D4 套接字与对外暴露面

「有监听」≠「外面能连」，五步交叉验证：

```bash
# 1) 谁绑通配地址——这才是候选暴露面
ss -lntup | awk 'NR==1 || $4 ~ /^(0\.0\.0\.0|\*|\[::\]):/'
# 2) 监听者的进程身份（无 root 时进程列可能是空）
ss -lntup; ss -lntp
# 3) 本机防火墙有没有收敛（见 D12）
# 4) 已建立连接按对端聚合
ss -tnp state established | awk 'NR>1{print $5}' | cut -d: -f1 | sort | uniq -c | sort -rn | head -10
# 5) 从本机网卡地址自测，区分「仅 loopback」与「对外可达」
ip -4 -br a | awk '{print $3}' | cut -d/ -f1 | grep -v '^127\.'
```

`0.0.0.0:*` / `[::]:*` 上出现 22/139/445/3389/5900/6379/3306/9200 等，先查 D12 有没有来源限制；没有 = 高。`ss` 的进程列空着是权限问题，记盲区，别当成「没有进程」。

## D5 文件系统、inode 与挂载

```bash
df -hT; df -i
lsblk -o NAME,SIZE,FSTYPE,TYPE,MOUNTPOINT,ROTA
findmnt -rn -o TARGET,SOURCE,FSTYPE,OPTIONS | head -30
# 只读挂载 / 异常挂载选项（会引发「为什么写不进去」）
findmnt -rn -o TARGET,OPTIONS | grep -E 'ro,|noexec|nosuid' | head -20
cat /proc/mounts | wc -l
```

阈值写数字：`Free% = Avail/Size`、`inode 使用率 = IUse%/IFree%`。**磁盘还有空间但 inode 满了**是经典坑（`df -h` 正常、`df -i` 100%）。分区 `ro` 挂载通常意味着发生过 IO 错误被内核降级，属高。

限深看谁在吃盘（必须带 `-d` 与 `-x`）：

```bash
du -xhd1 / 2>/dev/null | sort -rh | head -12
du -xhd1 /var 2>/dev/null | sort -rh | head -12
journalctl --disk-usage 2>/dev/null
```

## D6 内存、swap 与 OOM

```bash
free -m; cat /proc/meminfo | egrep 'MemTotal|MemAvailable|SwapTotal|SwapFree|Dirty|Writeback|Committed_AS'
vmstat 1 3
cat /proc/pressure/memory 2>/dev/null   # PSI：some/full 的 avg10 更接近真实体感
sysctl vm.swappiness vm.overcommit_memory 2>/dev/null
# OOM 证据（dmesg 有上限，journalctl 有 --since）
dmesg -T | grep -iE 'out of memory|oom-kill|killed process' | tail -20
journalctl -k --since '-24h' --no-pager | grep -iE 'oom-kill|killed process' | tail -20
grep -c '' /proc/*/oom_score 2>/dev/null | sort -t: -k2 -rn | head -3
```

`MemAvailable` 比 `MemFree` 更能说明可用内存；`SwapFree` 持续下降 + `pswpin/pswpout` 增长 = 真在换页，不是「看着有 swap 就没事」；OOM killer 一次事件就能解释「服务莫名消失」。

## D7 内核、panic 与崩溃证据

```bash
dmesg -T | tail -200
dmesg -T | grep -iE 'panic|BUG:|Oops|call trace|hung task|soft lockup|hard lockup|general protection|segfault' | tail -40
journalctl -k -b -1 -n 60 --no-pager | tail -60     # 上一次启动的内核日志（限最近 60 行）
journalctl --list-boots --no-pager | head -10
ls -l /var/crash 2>/dev/null; ls -l /var/spool/abrt 2>/dev/null | head
systemctl status kdump 2>/dev/null | head -5; cat /proc/sys/kernel/panic 2>/dev/null
cat /proc/sys/kernel/panic_on_oops
grep -iE 'mce|machine check|EDAC' /var/log/messages /var/log/syslog 2>/dev/null | tail -10
```

`--list-boots` 里出现「不连续」的 boot（中间的 boot id 缺失）就是非正常重启的直接证据。有 `panic` 但没 `kdump` 配置 = 拿不到 vmcore，属「观察 + 建议配 kdump」。`/var/crash` 里有 vmcore 时，文件名带内核版本与时间，是定因主证据（解析需要 `crash` 工具，属 L1 分析）。

## D8 内核模块与驱动面

```bash
lsmod | head -40; lsmod | wc -l
lsmod | awk 'NR>1{print $1}' | while read m; do modinfo "$m" 2>/dev/null | awk -v M="$m" '/^filename|^license|^vermagic|^sig_id/{print M" "$0}'; done | head -60
ls /etc/modprobe.d/ 2>/dev/null; grep -rhE '^(blacklist|options|install)' /etc/modprobe.d/ 2>/dev/null | head -20
dkms status 2>/dev/null
uname -r; ls /lib/modules/$(uname -r)/updates 2>/dev/null | head
# 第三方/树外模块（非发行版签名或不在 /lib/modules/<ver>/kernel 下）
lsmod | awk 'NR>1{print $1}' | while read m; do p=$(modinfo -n "$m" 2>/dev/null); case "$p" in */lib/modules/*/kernel/*) ;; "") ;; *) echo "OUT-OF-TREE: $m -> $p";; esac; done
```

树外模块（`nvidia`、`vboxdrv`、`v4l2loopback`、`zfs`、模拟器/虚拟化驱动）与崩溃栈相关时，先记版本与签名，改 `blacklist` 属 L4 范围（改内核加载行为），不要在取证里做。

## D9 日志与审计

```bash
journalctl -p err -S '-24h' --no-pager | tail -100
journalctl -p err -S '-24h' --no-pager | awk '{print $5,$6}' | sort | uniq -c | sort -rn | head -10
journalctl -u UNIT.service --since '-24h' --no-pager | tail -60
ls -l /var/log/ | head -20; du -xh --max-depth=1 /var/log 2>/dev/null | head -20
grep -h 'Failed password' /var/log/auth.log /var/log/secure 2>/dev/null | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head -10
lastb 2>/dev/null | head -10; last -n 15
systemctl status auditd 2>/dev/null | head -5; auditctl -s 2>/dev/null
```

`journalctl` 一律带 `--since` 或 `-n` 上限与 `tail -n`：不带就是扫全量 journal，属伪只读。`Failed password` 按来源 IP 聚合才知道是爆破还是手误。`auditd` 未运行 = 审计盲区，写进盲区而非结论。

## D10 cron、timers 与 at

```bash
systemctl list-timers --all --no-pager | head -20
crontab -l 2>/dev/null; ls -l /etc/crontab /etc/cron.d/ /etc/cron.{hourly,daily,weekly,monthly}/ 2>/dev/null
cat /etc/crontab 2>/dev/null | grep -v '^#' | grep -v '^$'
for u in $(cut -d: -f1 /etc/passwd); do c=$(crontab -l -u "$u" 2>/dev/null); [ -n "$c" ] && { echo "== $u"; echo "$c"; }; done
atq 2>/dev/null; ls -l /var/spool/at 2>/dev/null | head
grep -rlE 'curl|wget|base64|/dev/tcp' /etc/cron.d /etc/cron.daily /var/spool/cron 2>/dev/null | head
```

`grep -rl` 必须限定目录（`/etc/cron.*`、`/var/spool/cron`），不许 `/` 全盘。cron 里出现 `curl|bash`、base64、`/dev/tcp` 属高价值线索：记路径与原文片段，别执行它。

## D11 网络、DNS、代理与时间同步

```bash
ip -br a; ip -br r; ip -6 -br a
cat /etc/resolv.conf; resolvectl status 2>/dev/null | head -20
getent hosts NAME; dig +short NAME A 2>/dev/null || nslookup NAME 2>/dev/null | head
env | grep -iE '^(http|https|no)_proxy=' ; cat /etc/environment 2>/dev/null | grep -i proxy
ss -s; cat /proc/net/dev | head -8
timedatectl 2>/dev/null; chronyc tracking 2>/dev/null | head -8; systemctl is-active chronyd systemd-timesyncd ntp 2>/dev/null
```

时间偏差 >5 分钟会连带 Kerberos、TLS、日志对齐一起出问题。`resolv.conf` 指向 `127.0.0.53` 是 systemd-resolved 的本地存根，不等于 DNS 正常——必须用 `resolvectl` 看到上游。

## D12 防火墙与规则收敛

```bash
nft list ruleset 2>/dev/null | head -60
iptables-save 2>/dev/null | head -40; ip6tables-save 2>/dev/null | head -20
ufw status verbose 2>/dev/null; firewall-cmd --state 2>/dev/null && firewall-cmd --list-all 2>/dev/null
systemctl is-enabled firewalld ufw nftables iptables 2>/dev/null
# 有没有「默认放行」：policy ACCEPT 且没有 DROP/REJECT 规则 = 全靠上游兜底
iptables -S 2>/dev/null | head -20; nft list chain inet filter input 2>/dev/null
```

判读：`policy ACCEPT` + 无显式 `drop` = 主机层无收敛，暴露面完全取决上游安全组/NAT（记「观察」并写清上游未知）。`ufw`/`firewalld`/`nftables` 同时存在且互相覆盖是常见配置漂移，记清单，别改。

## D13 包管理、补丁与内核版本

```bash
cat /etc/os-release | egrep '^(NAME|VERSION)'
# Debian/Ubuntu
apt-get -s upgrade 2>/dev/null | tail -5; ls /var/run/reboot-required 2>/dev/null && cat /var/run/reboot-required.pkgs 2>/dev/null | head
# RHEL 系（--cacheonly 不刷新元数据，保持 L0 只读）
dnf --cacheonly -q check-update 2>/dev/null | tail -10; needs-restarting -r 2>/dev/null; dnf --cacheonly -q history list 2>/dev/null | head -8
rpm -qa --last 2>/dev/null | head -10
dpkg -l | awk '/^ii/{print $2,$3}' | head -5
# 第三方源与内核
ls /etc/apt/sources.list.d/ 2>/dev/null; ls /etc/yum.repos.d/ 2>/dev/null
rpm -qa kernel 2>/dev/null | sort -V | tail -3; dpkg -l 'linux-image-*' 2>/dev/null | awk '/^ii/{print $2,$3}' | tail -3
uname -r
```

`apt-get -s upgrade` 带 `-s` 才是只读；不带就是真装。`reboot-required` 存在 = 补丁半装（内核/库已更新、进程仍在旧版本），能解释「刚打完补丁反而异常」。跑的内核版本比已装的最新内核旧很多，属低-中，记账。`dnf --cacheonly` 无缓存、无权限或工具缺失时写「未检查/无权限/工具缺失」，不自动刷新；DNF/RPM 与 ZYPP/RPM 的锁、仓库、更新和补丁明细深挖交 `ops-linux-package-manager`。

## D14 账号、权限与强制访问控制

```bash
# 先执行上方 redact；账号名与家目录使用稳定占位符
awk -F: '$3>=1000 && $3<65534 {print "acct-"$3, $3, ($6 ~ /^\/home\// ? "/home/<acct>" : $6), $7}' /etc/passwd | head -21
# 密码状态只做计数：passwd -S 第 2 列（PS=已设、LK=锁定、NP=无密码）；不直接读 /etc/shadow
getent passwd | awk -F: '$3>=1000 && $3<65534 {print $1}' | head -n 20 | while IFS= read -r u; do passwd -S "$u" 2>/dev/null; done | awk '{c[$2]++} END{for(k in c) print "status=" k, "count=" c[k]}'
for g in sudo wheel; do getent group "$g" 2>/dev/null | awk -F: '{n=($4==""?0:split($4,a,",")); print $1 " member_count=" n}'; done
visudo -c 2>/dev/null | head -3; ls -l /etc/sudoers.d/ 2>/dev/null
sshd -T 2>/dev/null | egrep '^(permitrootlogin|passwordauthentication|pubkeyauthentication|port|allowusers|allowgroups)' | redact
ls -l ~/.ssh 2>/dev/null | head -20
find /home -maxdepth 3 -name authorized_keys -mtime -30 2>/dev/null | sed -E 's#^/home/[^/]+/#/home/<acct>/#; s#^/root/#<home>/#' | head
# SUID / 世界可写（限深限目录，不许 / 全盘）
find /usr /bin /sbin -maxdepth 4 -xdev -perm -4000 -type f 2>/dev/null | head -30
find /etc /var/www -maxdepth 4 -xdev -perm -o+w -type f 2>/dev/null | head -20
getenforce 2>/dev/null; aa-status 2>/dev/null | head -5; sestatus 2>/dev/null | head -5
```

`PermitRootLogin yes` + `PasswordAuthentication yes` + SSH 暴露在公网 = 高（爆破面）；`find` 一律带 `-maxdepth`、`-xdev` 与限定目录，`/` 全盘 `find -perm` 属伪只读。SELinux/AppArmor 处于 `disabled`/未加载 = 主机层少一道约束（观察）。D14 账号以 `acct-<uid>` 表示，密码状态只输出计数，不直接读取 `/etc/shadow`；无输出按无权限/工具缺失记录，不写正常。

---

## P1 主题深挖交接（入口层只给线索，不复制主责能力）

- 性能/负载、CPU/内存/swap、I/O wait、PSI、OOM、cgroup 资源限额 → `ops-linux-perf-triage`
- 软件包状态/仓库/锁/依赖/更新与补丁明细（含 DNF/RPM、ZYPP/RPM）→ `ops-linux-package-manager`
- 进程身份/父子链、线程、cgroup→systemd unit 映射、信号控制风险 → `ops-linux-process-manager`
- 账户/sudoers、SSH、登录记录、防火墙策略、SELinux/AppArmor、补丁基线 → `ops-linux-security-audit`
- 网络连通性/防火墙修复、服务生命周期、磁盘容量/清理、存储健康、容器运行时、定时任务、备份恢复仍按既有分工转交 `ops-linux-net-rescue` / `ops-linux-service-manager` / `ops-linux-disk-clean` / `ops-linux-storage-manager` / `ops-linux-container-triage` / `ops-linux-scheduler` / `ops-linux-backup-recovery`。

---

## 判定阈值与分级（结论必须落到这张表上）

| 级别 | 触发条件（任一命中） | 处置口径 |
|---|---|---|
| 阻断 | 数据已丢或正在丢；对外暴露 + 无鉴别（如 Redis/Mongo 无密码且 0.0.0.0）；根分区或 `/var` 余量 <5% 或 inode 100%；关键单元 failed 且无冗余 | 立即处置，允许打断用户 |
| 高 | 24h 内发生过 OOM kill / panic / 非正常重启（boot 不连续）；盘余量 5–10%；SSH 对公网开放 root 密码登录；`0.0.0.0` 上 22/3306/6379/9200 且主机层无收敛；分区被挂成 `ro` | 当天定位，给最小验证命令 |
| 中 | 24h 内同来源错误 ≥3 次；`NRestarts` 持续增长；盘余量 10–15%；`reboot-required` 未重启；某单元 enabled 但 inactive | 排期修，带回滚 |
| 低 | 单次启动期错误；页面文件/swap 偏小；运行内核落后已装内核 ≥2 个版本；umask/属主松散但无外露 | 记账，下次窗口处理 |
| 观察 | 只有相关性；主机层 `policy ACCEPT` 全靠上游兜底；容器内看到的宿主裁剪视图；SELinux/AppArmor 未启用 | 只记录 + 给复现条件，不做变更 |

阈值必须带数字：`余量 = Avail/Size`、`inode = IUse%`、`24h 事件数 = 计数/窗口`。报告里不许出现「偏低」「较多」。

## 盲区与假设

- 非 root 时先声明，再给替代读法：`ss -p` 无进程名 → 用 `lsof -i -P -n`（若无）或记 PID 从 `/proc` 反查；`/var/log/secure` 读不到 → 用 `journalctl -u sshd`；D14 的 `passwd -S` 读不到时写「无权限/工具缺失」，不直接读取 `/etc/shadow`。
- 容器内：`dmesg`/`/proc/meminfo`/`systemctl` 往往是宿主裁剪视图，结论要标注「容器视角」，不得直接当宿主结论。
- 每条推断写反证条件：「若 X 成立，则 Y 命令应输出 Z；不是 Z 就作废」。
- 「未验证」写清：没查什么、为什么没查、补查的最小命令。

## 每日只读取证定时任务（L0）

调度实体由模型运行时经 `schedule_create` 创建（`@deepseek-ai/dsh-tool-schedule` 无 `static Config`，不要在 patch 里给它写 config）。

| 项 | 值 |
|---|---|
| 频率 | 每天 1 次，`FREQ=DAILY`；建议本地 08:30 |
| 级别 | L0 只读，免授权 |
| 落盘 | `host_info-<TAG>-<YYYY-MM-DD>.md` |
| 超时预期 | 5–10 分钟；超 15 分钟按「跑偏」中止 |
| target | `this_session` |

```
schedule_create(
  title: "每日 L0 只读取证",
  rrule: "DTSTART;TZID=Asia/Shanghai:20261210T083000\nRRULE:FREQ=DAILY",
  target: "this_session",
  prompt: """
对 TARGET_HOST（Linux）做每日 L0 只读取证，全程只读，不改任何系统状态。
按 ops-linux-host-triage 的 D1–D14 挑与现象相关的维度，每条命令必须带上限：
  D1 基线 / D2 systemctl --failed / D4 ss -lntup 与 D12 防火墙策略 / D5 df -hT 与 df -i /
  D6 OOM（dmesg|grep oom-kill、journalctl -k --since -24h）/ D7 boot 连续性与 panic / D9 24h 错误 Top。
禁止：find /、grep -rn /、无 --since 的 journalctl、du 全盘、cat 任何密钥或 shadow。
读不到的项目写进「盲区与假设」，不猜。
产出 host_info-<TAG>-<YYYY-MM-DD>.md：结论 → 分级（引用阈值表某行）→ 关键证据表 → 盲区 → 建议（只提不改）。
最后只回一行：分级结论 + 文件路径。
"""
)
```

首次启用核对四条（缺一条就停）：① `schedule_list` 的 `scheduledAt` = 明天同一时刻；② `schedule_view` 的 prompt 完整；③ 手动跑一遍同段 prompt，确认 15 分钟内落盘且无写操作；④ 次日查 `lastDelivery` 与文件名。停用 `schedule_edit action=delete`，暂停 `active=false`。

## 证据落盘

单文件 `host_info-<TAG>-<YYYY-MM-DD>.md`：① 主机与时间（含时区、是否容器）② 每条命令 + 脱敏后的关键输出（原始输出只存本地受控 raw 目录）③ 分级发现（引用上表某行）④ 盲区 ⑤ 下一步。命令必须可整段复制重跑。

>200 行的输出：正文只留判定行 + 总条数，全量另存 `reports/raw-<TAG>-<YYYY-MM-DD>/<序号>.txt`。

### 归档（.docx / .pdf）

归档工具 `tools/archive-host-info.ps1` 依赖 Windows 侧 Word/浏览器，**在 Linux 主机上不适用**：Linux 侧交付就是 md 本身（如需 PDF，用 `pandoc`/`wkhtmltopdf` 须先确认已安装，未安装就照实写「无 PDF」）。跨平台远程审阅时，把 md 取回 Windows 一侧再归档，命名 `<TAG>-<YYYY-MM-DD>.docx`，源 md 必须保留。

## 收尾

按「主机 → 采集时间 → 命令 → 关键输出」四列整理，判断要回答三问：现象是什么、证据在哪一行、下一步用哪条命令区分假设。

---

## C 类只读入口映射（specialized）

本技能在治理规范中登记为 **C 类混合映射 / specialized**。D1–D14 的编号、主体结构、命令、判读口径、阈值、盲区、每日任务、证据落盘和 Linux 既有 `redact` 机制保持原样；不改写为 `standard-12`，不新增 G0–G8 或空章节。本技能主体为只读取证；写入、处置和配置变更不在本技能执行，原有的 L0 只读边界与三道闸门口径不变。

- **动作等级与发现分级**：原文「判定阈值与分级」的 `阻断 / 高 / 中 / 低 / 观察` 是**发现严重度与处理建议优先级**，不是动作风险 `L0–L4`；`L0` 只表示本技能只读取证的动作风险。两套命名空间不得混用。原文 D7 将 `crash` 工具对 vmcore 的解析称为 L1 分析；该分析不因本映射变成 L0，本轮映射也不执行这一分析。
- **平台与脱敏**：保留 Linux 既有 `redact` 机制及其有效安全能力（D2/D14 等输出在写入报告或粘贴聊天前脱敏；账号名/家目录使用 `<acct-N>`/`<home>`；原始完整输出仅留存受控本地目录）；不引入 Windows 脱敏实现，也不把 Linux `redact` 强加给 Windows 技能。保留容器视角、非 systemd、RHEL/Fedora/SUSE 等未覆盖边界，不把历史“部分通过/受限通过”改写为全量 PASS。

### C.1 检查记录结构

- 每个实际执行的检查项或子项必须有且仅有一个主状态：`正常`、`异常`、`不确定`、`未检查`、`无权限`、`不适用`、`工具缺失`、`超时或部分完成`。
- 可附多个原因标签；`发现事实` 独立保留和计数；`验证覆盖` 独立记录。`未验证` 是验证覆盖标记，不是第九种状态。
- 只有全部适用子项完整执行且均无异常，才可将检查项或 D 维汇总为正常；任何适用子项存在异常、阻断、未完成或未检查，不得汇总为正常；已确认的异常事实不得因阻断、超时、部分完成或组汇总而删除。
- `未检查` = 适用检查尚未执行；`不确定` = 已执行但证据不足以判定；`未验证` = 验证覆盖不足的标记；`不适用` 必须有前提或环境证据支持，不能作为失败、无权限、工具缺失或异常的兜底。
- 权限不足、工具缺失使用对应主状态；单一原子检查同时存在多种阻断原因时，沿用已验收治理规范的默认 `无权限 > 工具缺失`。其他阻断优先级不自行新增。
- 异常与超时/中断同时发生时的唯一主状态优先级仍是项目负责人未决事项；本节不自行制定该优先级，不将该组合写成正常，并保留已确认异常事实与中断/超时原因。

### C.2 D1–D14 入口映射

下表只摘要原文已有的检查主题、判读线索和交接；不新增阈值、不重编号、不改变命令。表中“原文判读/线索”沿用原 D 节和“判定阈值与分级”，完整判读始终以原文命令与证据为准；每个 D 维及其检查项按 C.1 落唯一主状态，不按 D 编号预设正常或异常；未列出的关系不推断，也不写成“无依赖”。

| D 维 | 检查主题 | 原文已有判读/线索（沿用原文） | 应落盘的最低证据字段 | 现有文本交接 |
|---|---|---|---|---|
| D1 | 身份与系统基线 | 原文无独立数值阈值；按“基线三问”（是谁、运行多久、你是谁）辨别；`systemd-detect-virt` 的 `docker`/`lxc` 结果属容器环境线索，`kvm` 结果属虚拟化环境线索，不得把 KVM 归入容器 | `uname -a`、`/etc/os-release`、`hostnamectl`、`uptime`、`whoami`/`id`、`sudo -n` 可用性、`date`/`timedatectl`、内核版本、`getconf LONG_BIT`、`last reboot`、`systemd-detect-virt`（记录原始结果并区分 Docker/LXC 与 KVM 类别） | 主题级：容器环境（Docker/LXC）按实际证据可交接 `ops-linux-container-triage`（原文 264 行）；KVM 虚拟化环境仅作为环境线索保留，不因识别到 KVM 自动转交容器技能，相关专项交接待核实 |
| D2 | systemd 单元与服务 | `failed` 单元（原文“明确发现”，按影响面看中/高）；`enabled` 但 `inactive`（原文“本该在跑却没跑”）；`NRestarts` 较大（原文“反复崩”）；`ExecStart` 指向 `/tmp`、`/home`、`/var/tmp` 属来源可疑线索，先取证再定性 | `systemctl --failed`、运行/未激活服务、timer、单 unit 的 `FragmentPath`、`ExecStart`、`User`、`Group`、`Restart`、`ActiveEnterTimestamp`、`NRestarts`、`cat/show/status`（经 `redact`） | 主题级：服务生命周期→`ops-linux-service-manager`（原文 264 行） |
| D3 | 进程与资源 | 大量 `D` 状态为 IO/存储问题信号；`Z`（僵尸）看父进程是否回收；`(deleted)` 为高价值线索；高 CPU/RSS 为原文排序关注项 | `ps` Top CPU/RSS、线程数、状态分布、`vmstat 1 3`、`/proc/loadavg`、`nproc`；可疑 PID 的 `exe`、`cwd`、`cmdline`、`status`、`PPid` | 主题级：性能→`ops-linux-perf-triage`；进程→`ops-linux-process-manager`（原文 260、262 行） |
| D4 | 套接字与对外暴露面 | 通配地址上的 22/139/445/3389/5900/6379/3306/9200 等，叠加 D12 无来源限制为原文“高”；`ss -p` 进程列空是权限盲区，不是“无进程” | 通配监听过滤、全部监听套接字、已建立连接对端聚合、本机地址、与 D12 的交叉证据；可用时的进程身份 | 主题级：网络连通性/防火墙修复→`ops-linux-net-rescue`（原文 264 行） |
| D5 | 文件系统、inode 与挂载 | `Avail/Size`、`IUse%/IFree%` 口径；inode 100% 是原文经典坑；阈值表根分区或 `/var` 余量 <5% 或 inode 100% 属阻断、盘余量 5–10% 与 `ro` 挂载属高 | `df -hT`、`df -i`、`lsblk`、`findmnt`（目标/源/文件系统/选项）、`/proc/mounts` 计数、限深 `du -xhd1` | 主题级：磁盘容量/清理→`ops-linux-disk-clean`；存储健康→`ops-linux-storage-manager`（原文 264 行） |
| D6 | 内存、swap 与 OOM | `MemAvailable` 而非仅 `MemFree`；`SwapFree` 持续下降且 `pswpin/pswpout` 增长=真换页；OOM killer 事件可解释服务消失；阈值表 24h OOM kill 属高 | `free -m`、`/proc/meminfo` 关键字段、`vmstat 1 3`、`/proc/pressure/memory`、`vm.swappiness`/`overcommit_memory`、有界 OOM 日志 | 主题级：性能/内存/OOM→`ops-linux-perf-triage`（原文 260 行） |
| D7 | 内核、panic 与崩溃证据 | `--list-boots` 不连续是原文非正常重启直接证据；`panic` 无 `kdump` 属“观察+建议配 kdump”；`vmcore` 是主证据；阈值表 24h panic/非正常重启属高 | `dmesg` 尾部与 panic/Oops 过滤、当前/上一 boot 的有限 `journalctl -k`、`--list-boots`、`/var/crash`/`/var/spool/abrt`、`kdump`/panic 参数、`mce`/`EDAC` 日志 | 原文未列；是否有专项交接待核实 |
| D8 | 内核模块与驱动面 | 树外/非发行版路径模块与崩溃栈相关时先记版本与签名（原文线索）；改 `blacklist` 属 L4，不在取证内 | `lsmod` 清单/计数、`modinfo` 的 `filename`/`license`/`vermagic`/`sig_id`、`/etc/modprobe.d` 条目、`dkms status`、内核版本、树外模块路径 | 原文未列；是否有专项交接待核实 |
| D9 | 日志与审计 | `Failed password` 按来源 IP 聚合用于区分爆破/手误；`auditd` 未运行是审计盲区，不是结论；阈值表 24h 同来源错误 ≥3 次属中 | 24h journal 错误、按来源/单元聚合、目标 unit 日志、`/var/log` 概览、限深 `du`、失败登录聚合、`lastb`/`last`、`auditd`/`auditctl` | 主题级：登录/安全审计→`ops-linux-security-audit`（原文 263 行） |
| D10 | cron、timers 与 at | cron 中出现 curl 接 bash、base64、`/dev/tcp` 为原文高价值线索；只记路径与原文片段，不执行 | timer 列表、当前/系统 crontab、`/etc/cron.*`、`atq`、`/var/spool/at`、限定目录的 grep 命中 | 主题级：定时任务→`ops-linux-scheduler`（原文 264 行） |
| D11 | 网络、DNS、代理与时间同步 | 时间偏差 >5 分钟会连带认证/TLS/日志问题；`127.0.0.53` 是本地存根，不等于 DNS 正常，必须看上游 | `ip -br` 地址/路由/IPv6、`resolv.conf`、`resolvectl`、`getent`/`dig`/`nslookup`、代理环境/系统设置、`ss -s`、`/proc/net/dev`、`timedatectl`、`chronyc`、NTP 服务状态 | 主题级：网络连通性→`ops-linux-net-rescue`（原文 264 行） |
| D12 | 防火墙与规则收敛 | `policy ACCEPT` 且无显式 drop 等于主机层无收敛（原文记“观察”，上游未知）；多种防火墙工具并存且互相覆盖属配置漂移，只记清单不改 | `nft list ruleset`、`iptables-save`/`ip6tables-save`、`ufw status verbose`、`firewall-cmd`、启用状态、policy 与显式 drop/reject 证据 | 主题级：防火墙策略→`ops-linux-security-audit`；防火墙修复→`ops-linux-net-rescue`（原文 263–264 行） |
| D13 | 包管理、补丁与内核版本 | `reboot-required` 存在是补丁半装；运行内核较旧；原文阈值：未重启属中、运行内核落后已装 ≥2 版本属低；`dnf --cacheonly` 无缓存/无权限/缺工具不自动刷新 | `/etc/os-release`、`apt-get -s upgrade` 尾部、`reboot-required` 文件、`dnf --cacheonly`、`rpm`/`dpkg` 抽样、apt/dnf 源目录、已装内核与 `uname -r` | D13 原文明确：DNF/RPM 与 ZYPP/RPM 的锁/仓库/更新/补丁明细→`ops-linux-package-manager`（原文 234 行）；主题级：补丁基线→`ops-linux-security-audit`（263 行） |
| D14 | 账号、权限与强制访问控制 | `PermitRootLogin yes` + `PasswordAuthentication yes` + SSH 公网暴露为原文高；SELinux/AppArmor `disabled`/未加载为观察；密码状态只输出计数，不读 `/etc/shadow`；无输出记无权限/工具缺失，不写正常 | 账户占位符与 UID、`passwd -S` 分类计数、sudo/wheel 成员计数、`visudo -c`、sudoers.d 列表、`sshd -T`（经 `redact`）、限深 `authorized_keys`、SUID/世界可写扫描、SELinux/AppArmor 状态 | 主题级：账户/SSH/安全→`ops-linux-security-audit`（原文 263 行） |

表内“主题级”关系来自原文第 258–265 行的 P1/P2 主题交接，**是文本转交、路由或引用，不是运行时模块调用，也不是逐 D 维的一对一硬绑定**；未在原文或可核实技能正文中出现的关系不推断。与 `ops-linux-quick-triage` 的交接以 Quick 正文为准（Quick→Host：不替代 14 维，疑点转本技能，分级沿用本技能阈值）；本技能不反向声明为 Host→Quick 依赖。未列出的关系仍待完整反向引用核查，不能写成“无依赖”。

### C.3 证据与验证覆盖

- 每条证据至少记录来源主机、用户、命令或数据源、时间、平台/版本、退出状态、截断/脱敏情况和原始证据位置；每个 D 维/子项记录主状态、原因标签、发现事实和验证覆盖。
- 当前验证边界（治理登记）：本技能有独立矩阵 `docs/linux-host-triage-test-matrix.md`。历史动态证据为 **2026-12-26** Ubuntu 24.04.3 LTS Server（内核 `6.8.0-155-generic`，systemd 255.4）上的 root 与 uid 1000 只读实测；版本基线 `0.2.0-alpha.3`，首轮代码基线 `5be590f355ff7ba6c7ebee1a28987513df729dbd`，修复回归基于 `89b767e6e66c88af06a22dfe6da92a3bc9adb291` + 专项修复2；实际快照 `pre-stage4-sec-container-20261223T1235`（预设 `pre-linux-host-triage-01..04` 不存在，已记录快照偏差）。阶段 1 历史口径为“已执行 / 受限通过”；矩阵当前为**部分通过**：T07–T10、T15–T17 共 7 项通过，T01、T02–T06、T11–T14、T18 共 11 项部分通过，0 项失败；未全量 PASS。4 项命令边界/脱敏缺陷已于 2026-12-26 修复并进行聚焦回归（T08/T10/T15/T16 复测通过，T17 边界复核通过）；T01 端到端未重跑，仍为部分通过。
- 本轮代码映射不新增或重放动态测试，不改变上述矩阵状态；历史证据不得写成当前重测结果。未覆盖边界包括：failed/inactive/restart unit 夹具、D/Z/`(deleted)`/高 CPU-RSS 进程夹具、测试监听端口、loop/inode 压力、OOM/panic 夹具、测试 cron/timer、测试账户/sshd 配置、防火墙 drop/reject 规则、DNS/代理/时间偏差夹具；无 docker/podman，容器视角未验证；RHEL/Fedora/SUSE、真实非 systemd、其他 systemd 发行版、Windows 与生产数据不在本批通过范围。
- 输出中区分 `本轮证据` 与 `历史证据`；不得把历史证据写成当前重测，不得把未执行、未检查、未验证或盲区写成正常。
