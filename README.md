# wan6mon

专用于监控 ISP 的 DHCPv6 服务器分配 IPv6 公网地址是否失败。

ISP 强制换 IP 之后，若 DHCPv6 长时间失效、不分配 IPv6 地址，该工具会重置 WAN 接口，以便重新获取 IPv6 公网地址。

## 流程描述

常驻在后台运行，监控 WAN 的 IP 与全局 IPv6；一旦发现 IPv6 消失，就自动同时运行以下流程：

```
tcpdump -i pppoe0 -vv 'udp port 546 or udp port 547'
#       收完 5 个报文仍未获得 IPv6 回应 -> 重新 configctl，一直重复
 #      见到有 IPv6 前缀分配 -> 完成
configctl interface reconfigure wan
```

### 流程步骤与程序内部的对应关系

| 流程操作 | 程序内部 |
| --- | --- |
| 开两个 Shell 窗口 或 SSH 会话 | 一个常驻进程，libpcap 抓包 + fork/exec 执行命令，共用一个 poll 事件循环 |
| `tcpdump ... 'udp port 546 or udp port 547'` | `pcap_create()/pcap_compile()/pcap_activate()` + 非阻塞读，读取并解析 DHCPv6 报文(RFC 8415) |
| tcpdump 因 `The interface disappeared` 退出后手动重新运行 | 抓包句柄报错或接口消失 → 自动等待接口恢复 → 重新开启抓包继续解析DHCPv6报文 |
| `configctl interface reconfigure wan` | 以独立进程组（即`fork()+exec("/bin/sh -c ...")`）运行相同的命令，附带超时监控，超时后 SIGTERM/SIGKILL，输出写进日志 |
| 5 个报文无回应就运行上述`configctl`命令 | 按 xid 统计 DHCPv6 事务：某个 **带 IA_PD** 的事务发出 5 次之后仍未得到回应 → 再次执行命令（`max_solicits_no_response`） |
| 抓到目标 IPv6 分配报文时退出流程 | 收到 REPLY 且里面有可用 IA_PD 前缀或 IA_NA 地址 → 确认地址已分配到目标网卡接口 → 完成 |
| 手动重复监控 | 整次恢复超时后按 30s→60s→120s…（上限 600s）退避重试，进程不退出 |

### 核心设计逻辑

1. **公网 IPv6 判定标准** <br />
关注“网卡接口是否存在全局单播 IPv6 地址”，而非“WAN 口是否获得 IPv6 地址”。<br />如果 ISP 返回的是 `IA_NA ... (status-code NoAddrsAvail)` 与 `IA_PD ... Success`，即表示仅分配前缀而不分配路由器单播地址。此时 WAN 口通常仅保留链路本地地址（`fe80::`），IPv6 是否可用只能通过前缀是否已下发至 LAN 网口来判断。将 `v6_scope` 默认设为 `any` 即体现这一逻辑；同时默认将 `require_v6_default_route` 设为 `false`，因为此类线路通常不会下发 IPv6 默认路由。

2.  **接收 DHCPv6 Response 时仅统计前缀申请事务**<br />
  由于在收到 `REPLY` 之后仍有可能存在 `xid=` 的 `Solicit` 报文（载荷 60 字节，仅包含 `IA_NA` 而不包含 `IA_PD`）。在这种 ISP 线路当中，这类请求永远不会得到响应。若仅按报文数量简单计数，将导致程序频繁触发 WAN 重拨。因此，`wan6mon` 按 `xid` 维护事务表，仅在事务满足 `wants_pd && !responded` 时触发 `configctl`。

## 如何使用

### 基础参数说明

```sh
# [1] 查看识别出的 WAN 接口、地址、路由与公网 IPv6 状态（支持非 root 用户运行）
sudo ./wan6mon --status

# [2] 仅输出状态码，供脚本调用：正常完成返回 0，异常返回 1
sudo ./wan6mon --check

# [3] 试验 (dry-run) 模式：执行实际抓包与状态判定，但不调用 configctl（建议优先运行）
sudo ./wan6mon -f -d -n

# [4] 执行完整恢复流程一次后退出（等效于手动执行前述 4 个步骤）
sudo ./wan6mon -f -d -t

# [5] 离线回放分析：载入历史抓包文件进入分析引擎，验证判定逻辑是否可复现
sudo ./wan6mon -r /var/db/wan6mon/captures/wan6mon-20260401-132111-pppoe0.pcap -d
```

### 编译

 FreeBSD 13+/OPNsense 自带 libpcap，系统本身已有 `pcap.h` 和 `libpcap.so`，
使用系统自带编译器即可编译。`tools/detect-pcap.sh` 已附加相关参数 `-I/usr/local/include -L/usr/local/lib`。若 libpcap 来自于 pkg，同样能正确识别。

```sh
make              # 生成当前目录下的 ./wan6mon
make install      # 安装到 /usr/local/sbin，并安装示例配置与 rc.d 脚本
sudo make install
```

`make` 只用基础 make 语法（同时兼容 BSD make 与 GNU make），不依赖 cmake/meson。


### 安装服务
----------

```sh
sudo make install
sudo cp /usr/local/etc/wan6mon.conf.sample /usr/local/etc/wan6mon.conf
sudo ee /usr/local/etc/wan6mon.conf        # 建议事先确认 v6_scope / LAN_interfaces
sudo sysrc wan6mon_enable=YES
sudo service wan6mon start
sudo service wan6mon status
```

日志（默认 facility `daemon`，OPNsense 上在 状态 → 系统日志 → 后端 选 daemon，
或者 `tail /var/log/messages`）：

```
wan6mon 1.0.0 started: pid 41234, wan=auto v6_scope=any ...
WAN pppoe0 carrier is DOWN
WAN IPv4 changed: 113.66.1.2 -> 113.88.9.7
waiting 30s for DHCPv6-PD on the new session
IPv6 looks broken: no global IPv6 address on any interface (...) (confirming for 15s)
recovery started (reason: no global IPv6 address ..., wan=pppoe0, filter='udp port 546 or udp port 547')
listening on pppoe0 (link-type NULL (BSD loopback), filter 'udp port 546 or udp port 547')
WAN has no working IPv6: 5 unanswered solicit packets (xid=988249) - the DHCPv6 server is not answering \
  -> running: configctl interface reconfigure wan (round 1)
capture stopped: The interface disappeared - this is where the manual procedure re-runs tcpdump
listening on pppoe0 (link-type NULL (BSD loopback), filter 'udp port 546 or udp port 547')
DHCPv6 server answered with an assignment: prefix 240e:3bd:214:5da0::/60 (REPLY xid=25c9, round 2) \
  - no further reconfigure needed
recovery finished: rounds=2 packets=17 client=11 server=6 advertise=1 reply=2 assignment=1 drops=0
IPv6 should be working now - resuming monitoring in 10s
```

`-d`（debug）会额外把每一个 DHCPv6 报文打印一行，效果接近 `tcpdump -vv`：

```
client SOLICIT xid=988249 client->server elapsed=0ms IA_PD IA_NA | fe80::2e2:69ff:fe3b:fe2f -> ff02::1:2
server ADVERTISE xid=d5194b server->client IA_PD IA_NA ia_na=NoAddrsAvail prefix[240e:3bd:214:5da0::/60 pltime:172800 vltime:259200] | fe80::200:5eff:fe00:1c0 -> fe80::2e2:69ff:fe3b:fe2f
```

## 详细说明

### 信号处理

| 信号 | 作用 |
| --- | --- |
| `SIGTERM` / `SIGINT` | 执行正常退出流程，包括删除 PID 文件、写入状态文件等操作。此过程不会终止正在运行的 configctl 进程。 |
| `SIGHUP` | 重重新打开 `log_file` 指定的日志文件，适用于配合 `newsyslog` 进行日志轮转（如 `copytruncate` 或 `copy` 模式）。可通过 `service wan6mon reload` 触发。 |
| `SIGUSR1` | 立即将当前运行状态以 info 级别写入日志。 |
| `SIGUSR2` | 立即强制触发一次恢复流程，不受 `grace` 和 `backoff` 机制限制，适用于手动测试和恢复流程验证。 |

```sh
sudo kill -USR1 $(cat /var/run/wan6mon.pid)   # 输出当前运行状态
sudo kill -USR2 $(cat /var/run/wan6mon.pid)  # 强制触发一次恢复流程
```

配置文件仅在服务启动时读取一次。配置修改后，须运行 `service wan6mon restart` 重启服务，使变更生效。


### 判断流程

```
           ┌────────────── 每 v6_check_interval 秒 ──────────────┐
           │  getifaddrs() + sysctl(net.route) 取一次快照        │
           └───────────────────────┬────────────────────────────┘
                                   ▼
        WAN 接口是否存在？ ──否──►  等待恢复（最多 iface_wait_timeout）
           │是
           ▼
   WAN IPv4 是否改变？ ──是──► 记录 + notify + 进入 post_change_grace 静默期
           │
           ▼
   有全局 IPv6？(v6_scope)  ──是──► 符合预期，清零计时，继续监控
           │否
           ▼
   连续缺失达到 v6_stability_seconds 指定秒数？ ──否──► 继续观察
           │是
           ▼
   ┌────────────────────── 恢复流程（Recovery 状态机）──────────────────┐
   │ wait-iface  等 WAN 接口且状态为 UP，开启 pcap（过滤 546/547）       │
   │ capture     执行 reconfigure_cmd → 读取报文，按 xid 建事务表        │
   │   ├ 有 IA_PD 的事务发出 5 次后仍无回应      → 再次执行命令           │
   │   ├ N 秒后 dhclient 端仍未见到回应报文      → 再次执行命令           │
   │   ├ 一轮超过 round_timeout 仍未 REPLY      → 再次执行命令           │
   │   ├ 抓包句柄报错（接口消失）                → 返回 wait-iface       │
   │   └ 收到 REPLY 带前缀/地址                 → verify                │
   │ verify      最多再等 verify_timeout 秒并检查地址是否出现在网卡接口上 │
   └─────────────────────────────┬─────────────────────────────────────┘
                                 ▼
              有公网 IPv6 ？──是──► 记录成功，回到监控
                   └─否──► 本轮失败 → 退避 30s..600s → 重复以上流程
```



### 配置项

配置项支持通过配置文件、`--set key=value` 或命令行参数传入（命令行参数优先级最高）。完整的带注释配置模板请参阅 `wan6mon.conf.sample`，以下仅列出常用配置项：

| 配置键 | 默认值 | 说明 |
| --- | --- | --- |
| `wan_interface` | `auto` | 目标 WAN 接口；设为 `auto` 时自动取 IPv4 默认路由所在接口 |
| `v6_scope` | `any` | 检查全局 IPv6 的接口范围（`any` / `lan` / `wan`） |
| `lan_interfaces` | 空 | 当 `v6_scope=lan` 时指定的 LAN 接口列表 |
| `require_global_v6` | `true` | 是否要求存在全局单播 IPv6 地址 |
| `require_v4_default_route` | `true` | 是否同时要求存在 IPv4 默认路由（纯 IPv6 线路可设为 `false`） |
| `require_v6_default_route` | `false` | 是否要求存在 IPv6 默认路由（仅使用 Prefix Delegation 的线路建议保持 `false`） |
| `v6_check_interval` | `10` | 健康检查间隔（秒） |
| `v6_stability_seconds` | `15` | 连续检测到异常后触发恢复的持续时间阈值（秒） |
| `post_change_grace` | `30` | 重拨或地址变更后，等待 DHCPv6-PD 自动恢复的宽限期（秒） |
| `reconfigure_cmd` | `configctl interface reconfigure wan` | 首轮恢复执行的命令；支持用 `;` 分隔多条按序执行，设为 `none` 表示不执行 |
| `retry_cmd` | 同 `reconfigure_cmd` | 第 2 轮及后续轮次使用的恢复命令 |
| `configctl_timeout` | `180` | 单条外部命令的执行超时时间（秒） |
| `pcap_filter` | `udp port 546 or udp port 547` | 数据包捕获过滤表达式 |
| `max_solicits_no_response` | `5` | 连续收到无响应 Solicit 报文触发下一轮恢复的阈值 |
| `no_client_traffic_timeout` | `45` | 长时间未观测到客户端报文时再次触发恢复的超时阈值（秒）；设为 `0` 表示关闭 |
| `round_timeout` | `75` | 单轮恢复流程的超时上限（秒） |
| `recovery_timeout` | `900` | 单次完整恢复流程的总超时上限（秒） |
| `max_rounds` | `0` | 单次恢复流程允许执行命令的最大轮数（`0` 表示不限制） |
| `verify_timeout` | `90` | 收到 REPLY 后等待地址生效的超时上限（秒） |
| `iface_wait_timeout` | `180` | 等待 WAN 接口重新就绪的超时上限（秒） |
| `cycle_backoff_start` / `_max` | `30` / `600` | 整次恢复失败后的退避等待初始值与最大值（秒） |
| `pcap_save_dir` | `none` | 指定目录后，每次恢复流程均会保存一份 `.pcap` 抓包文件，并按 `pcap_save_keep` 自动保留最新若干份 |
| `notify_command` | 空 | 状态变更时触发的回调脚本或命令（详见下文） |
| `state_file` | `/var/db/wan6mon/state` | 运行状态持久化文件路径，用于重启后识别未完成的恢复流程 |
| `log_file` | 空 | 额外输出的日志文件路径；发送 `SIGHUP` 信号可重新打开日志文件 |
| `facility` | `daemon` | syslog 日志设施（facility）名称 |
| `debug` | `false` | 是否为每条 DHCPv6 报文输出调试日志 |

### 状态回调（`notify_command`）

当监控状态或网络事件发生变化时，程序会通过 `/bin/sh -c` 调用 `notify_command`，并将完整上下文写入环境变量，便于接入告警通知（如 Telegram、企业微信/Webhook）或执行自定义清理动作（例如 `route flush -6`）：

```text
WAN6MON_EVENT    IPV6_LOST / IPV6_OK / IPV4_CHANGED / WAN_UP / WAN_DOWN /
                 RECOVERY_START / RECOVERY_OK / RECOVERY_FAIL / DHCPV6_ASSIGNMENT
WAN6MON_WAN      当前 WAN 接口名称（例如 pppoe0）
WAN6MON_IPV4     当前 IPv4 地址（例如 113.88.9.7）
WAN6MON_IPV6     接口与全局 IPv6 地址映射（例如 igc1=240e:3bd:214:5da0::1/64）
WAN6MON_STATE    当前状态机状态（例如 monitoring、recovering(capture)、backoff(12s)）
WAN6MON_HEALTHY  健康状态标识（yes 或 no）
WAN6MON_DETAIL   事件详情（异常原因、分配到的前缀、命令执行结果等）
WAN6MON_ROUND    当前恢复轮次（仅在 RECOVERY_* 事件中提供）
WAN6MON_CAPTURE  本轮生成的抓包文件路径（启用 pcap_save_dir 时提供）

```

上述测试用例在开发阶段曾定位到一个实际协议解析缺陷：IA Prefix 选项中的字段排列顺序为 `preferred-lifetime`、`valid-lifetime`、`prefix-length`、`prefix`（参见 RFC 8415 图 36），而非部分实现直觉假设的前缀在前。

### 故障排查

* **查看当前运行状态**：读取 `/var/db/wan6mon/state`（包含 `state=monitoring|recovering(...)|backoff(...)`、历史 IPv4/IPv6 信息及恢复计数），或向进程发送 `SIGUSR1`（如 `kill -USR1 $(cat /var/run/wan6mon.pid)`）以在日志中输出当前状态快照。
* **排查频繁重拨**：通常意味着当前“健康”判定条件过于严苛。建议先通过 `--status` 确认全局 IPv6 实际落在哪个接口，再结合实际组网调整 `v6_scope = lan` 与 `lan_interfaces`、适当增大 `v6_stability_seconds`，或在纯 IPv6 环境下关闭 `require_v4_default_route`。
* **干跑与只读观察**：使用 `-n` / `--dry-run` 可让恢复命令仅记录日志而不实际执行；设置 `--set reconfigure_cmd=none` 可在不触发任何外部命令的前提下仅通过抓包观察状态判定。
* **核对服务端响应**：启用 `pcap_save_dir = /var/db/wan6mon/captures` 后，每次恢复流程都会留存 `.pcap` 文件，可使用 `tcpdump -nn -vv -r <文件>` 或 Wireshark 检查，也可通过 `./wan6mon -r <文件> -d` 重放抓包以复现判断流程。
* **常见权限与接口错误**：
* `pcap_activate(...): You don't have permission`：通常因未使用 `root` 权限运行或 `/dev/bpf` 设备权限受限导致。
* `can't attach ... no such device`：指定或自动推断的 WAN 接口名称不存在，建议显式配置 `wan_interface = <实际接口名>`。



### 已知限制

* **运行权限要求**：完整监控与恢复流程需要以 `root` 权限运行（以访问 `/dev/bpf*` 及执行 `configctl`）；`--status`、`--check` 与 `-r` 等只读或离线分析模式可在非 `root` 权限下运行。
* **地址判定依赖**：默认健康检查侧重于接口上是否存在全局单播 IPv6 地址。若网络中同时依赖 SLAAC/RA 且不希望由 `wan6mon` 接管 IPv6 状态，可将 `require_global_v6` 设为 `false` 并启用 `require_v6_default_route`。
* **实验性选项 `ignore_deprecated_v6**`：由于 FreeBSD 用户态头文件未直接暴露 `IFA_F_DEPRECATED` 标志位，当前实现按 `sys/net/if_var.h` 中的 `0x1000` 取值；在不同系统版本上使用前建议结合 `--status` 输出进行核对。
* **重拨影响**：执行 WAN 重拨会导致瞬时断流。`wan6mon` 仅在确认 IPv6 连续缺失后触发恢复，并通过 grace 与 stability 两级机制降低误判风险；如需更保守的策略，可将 `v6_stability_seconds` 调至 `60` 秒。
* **协议覆盖范围**：当前仅监控 DHCPv6 交互，不处理 DHCPv4、6rd 或 464XLAT。

###  源码结构

```text
src/strutil.h       字符串处理、拆分与格式化辅助工具
src/log.[ch]        syslog、stderr 与可选文件日志输出管理
src/config.[ch]     键值配置解析与取值范围校验
src/netinfo.[ch]    基于 getifaddrs() 获取接口地址，基于 sysctl(net.route) 读取路由表（不依赖 netstat）
src/dhcpv6.[ch]     RFC 8415 DHCPv6 报文与选项解析，支持多种 DLT 链路层封装剥离
src/capture.[ch]    libpcap 封装：非阻塞模式、poll 轮询、接口异常重开及 pcap_dump 归档与轮转
src/asyncproc.[ch]  异步执行外部命令：进程组管理、超时控制与逐行日志输出
src/recovery.[ch]   恢复状态机（事务表、连续无响应计数规则、轮次控制、退避与抓包文件管理）
src/monitor.[ch]    常驻监控循环：健康状态判定、IPv4 变更检测、链路载波与信号处理、状态落盘
src/main.cpp        命令行参数解析、守护进程化及一次性子命令（--status/--check/--test/--read）
tools/detect-pcap.sh  libpcap 路径与可用性探测脚本
files/wan6mon.rc    FreeBSD rc.d 服务启动脚本模板

```

# Credits

绝大部份工作由 AI 完成。

人工干预仅做了两件事：
- rc script简单编辑修复
- README 措辞调整、整理
