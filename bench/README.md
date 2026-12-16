# AFLNet bench

支持全部 13 个 ProFuzzBench 目标的镜像重建、容器内 AFLNet 单实例/多实例（`-M`/`-S`）隔离运行和去重语料的 gcov 回放。两阶段均成功才返回 0，所有运行结果默认输出到 `target/bench/` 目录。

独立的 `dedup` 子命令对已结束实验的语料执行 AFLNet 接纳与校准筛选，详见下方“离线选种”。

在项目根目录运行（宿主机需 Python 3.11+、Docker CLI 和可用的 Docker daemon）：

```bash
python3 aflnet_bench.py rebuild live555
python3 aflnet_bench.py rebuild live555 --tag candidate
python3 aflnet_bench.py bench live555 65 --tag candidate --instances 3
python3 aflnet_bench.py bench live555 65 --tag candidate --instances 1

# 列出适配器、只读检查全部本地配置/资源/源码摘要
python3 aflnet_bench.py list
python3 aflnet_bench.py preflight all

# 单目标示例；target 可替换为下表任意名称
python3 aflnet_bench.py rebuild lightftp --tag candidate
python3 aflnet_bench.py bench lightftp 60 --tag candidate --instances 3

# 默认并行构建全部 13 个目标；用 --jobs 限制并发，--jobs 1 串行构建
python3 aflnet_bench.py rebuild all --tag candidate
python3 aflnet_bench.py rebuild all --tag candidate --jobs 2

# 串行执行全部目标的实验；逐目标保留 PASS/FAIL/BLOCKED
python3 aflnet_bench.py bench all 60 --tag candidate --instances 3
```

镜像名为 `aflnet-<target>:<tag>`，默认 `latest`。若同名镜像存在，先执行不带 force 的删除；删除失败立即停止。构建可使用 Docker 缓存，初次安装依赖需要网络，不自动下载目标源码。批量结果为 `target/bench/all/日期-时间/batch.json`，任一目标失败或阻塞，整批返回非零；`preflight` 的 READY 仅表示静态输入齐全。

`rebuild all` 为每个目标保留独立日志，单个目标失败后继续构建其余目标；批量报告随完成进度原子更新，并按目标名排序。Ctrl+C 会取消排队任务、终止本轮命令的进程组、保留报告并返回 130。`--jobs` 仅用于 `rebuild all`，必须是正整数。

| target | ProFuzzBench subject | 协议/端口 | 额外资源或状态 |
| --- | --- | --- | --- |
| live555 | RTSP/Live555 | TCP RTSP/8554 | 媒体 |
| bftpd | FTP/BFTPD | TCP FTP/21 | 账号、文件目录 |
| lightftp | FTP/LightFTP | TCP FTP/2200 | 配置、证书、文件目录 |
| proftpd | FTP/ProFTPD | TCP FTP/21 | 账号、scoreboard |
| pureftpd | FTP/PureFTPD | TCP FTP/21 | 账号、文件目录 |
| exim | SMTP/Exim | TCP SMTP/25 | 配置、spool |
| openssh | SSH/OpenSSH | TCP SSH/22 | 固定测试主机密钥、OpenSSL 1.0.2 |
| openssl | TLS/OpenSSL | TCP TLS/4433 | 证书、密钥 |
| forked-daapd | DAAP/forked-daapd | TCP HTTP/3689 | 数据库、媒体、D-Bus、Avahi、FFmpeg 4.4.4 |
| dcmtk | DICOM/Dcmtk | TCP DICOM/5158 | 字典、存储目录 |
| dnsmasq | DNS/Dnsmasq | UDP DNS/5353 | 本地固定解析配置 |
| tinydtls | DTLS/TinyDTLS | UDP DTLS12/20220 | 握手语料 |
| kamailio | SIP/Kamailio | UDP SIP/5060 | pjsua/5068、CLI/34254、音频 |

## 合并实例状态图

```bash
python3 aflnet_bench.py union-ipsm <spec>/<proto>
```

命令离线读取单实例的 `runtime/out/ipsm.dot` 或多实例的 `runtime/out/fuzzerN/ipsm.dot`，无需 Docker、Graphviz 或回放。按带符号的数字 ID 合并节点，按有向端点对合并边，保留自环和图中已有的初始状态 0。节点与边各自采用蓝色优先规则，只要任一实例在初始阶段记录过就标蓝，其余标红。联合图中的连续路径可能跨越多个实例。

实例数优先取自 `request.json`，其次取自 `result.json`。仅有图目录时根据布局和最大实例编号推断，此时无法识别末尾缺失的实例。只支持 AFLNet 输出的数字节点、红蓝属性和有向边格式。

命令按数字排序并原子替换 `<spec>/<proto>/union_ipsm.dot`，打印有效实例数、节点数和边数。全部图有效返回 0。缺失或损坏时列出相应路径，合并有效图并返回 1。没有有效图时返回 1 并保留已有输出。元数据或输出错误返回 2。

## 实例模式与隔离

`[bench].launch_interval_seconds` 控制实例错峰启动间隔（秒，非负数，省略或设为 `0` 表示不额外等待）。forked-daapd 当前配置为 `5`：前一实例完成准备并交接命令后，下一实例至少等待该间隔才开始命名空间和 sidecar 初始化，以减轻同步冷启动峰值。首个实例不等待，单实例运行不增加延迟。

间隔计入启动阶段，不扣减全部实例就绪后的实验时长。`startup_timeout_seconds` 需要覆盖至少 `(instances - 1) × launch_interval_seconds` 的等待，以及实例准备和校准时间；例如 64 实例、5 秒间隔仅等待就需 315 秒，超过当前 180 秒启动超时。错峰不改变目标的连接等待或执行超时，也不保证消除高负载下的启动失败。配置与 launcher 位于镜像内，修改后需重建对应镜像。

- 默认 `instances = 3`，支持 `--instances 1..128`：
  - `instances == 1`：启动单个 `afl-fuzz`（自动附加 `-o <runtime>/out -d`），队列来自 `out/replayable-queue/*`。
  - `instances >= 2`：并行启动 `N` 个 `afl-fuzz`（共享 `-o <runtime>/out`，全部实例 `0..N-1` 均使用 `-S fuzzer<slot>` 跳过确定性变异并双向同步队列，遵循 AFLNet 中 `-d` 与 `-S` 互斥的约束），队列取全部 `out/fuzzer*/replayable-queue/*` 的 SHA256 去重并集。
- 每个真实 `afl-fuzz` 实例均运行在独立的网络命名空间（非 `live555` 目标同时创建独立挂载命名空间，将实例私有状态绑定至 `/opt/aflnet-state` 并隔离 `/run`、`/tmp`）。

## 单元测试

```bash
python3 -m unittest discover -s bench/tests -v
```

验证全部目标的 Docker 上下文规则（需要 Docker 和非 root 客户端；使用临时 scratch 构建，不运行目标程序）：

```bash
AFLNET_TEST_DOCKER_CONTEXT=1 python3 -m unittest bench.tests.test_docker_context -v
```

各目标的 `Dockerfile.dockerignore` 显式列出根目录的 C 源码和头文件。添加此类文件时需同步这些清单；避免使用 `!*.c`、`!*.h`，它们会使 Docker 遍历已排除的结果目录，遇到不可读输出时导致构建失败。

## AFLNet 离线选种

命令接受完整实验内容目录及可选参数：

```bash
python3 aflnet_bench.py dedup <directory> [--resume] [--output DIR] [--tag TAG] [--workers N]

python3 aflnet_bench.py dedup target/bench/live555/<run-id>
python3 aflnet_bench.py dedup target/bench/live555/<run-id> --workers 8
python3 aflnet_bench.py dedup target/bench/live555/<run-id> --resume
# 目录可以是任意名称、任意位置的完整实验副本，支持文件硬链接
python3 aflnet_bench.py dedup /data/copied-experiment --output target/selection/live555
# 原镜像不在当前主机时，使用指定 tag 的本地镜像创建回放容器
python3 aflnet_bench.py dedup /data/copied-bftpd --tag zsq
```

`directory` 必须包含 `request.json`、`result.json`、`catalog/manifest.json` 和 `catalog/sequences/`。实验必须已结束，状态允许为 FAIL。目录名称和所在层级不参与实验识别，目标和运行配置均来自其中的元数据，不读取当前 `bench/<target>/config.toml` 覆盖历史设置。

`--resume` 显式恢复已有兼容分析，仅继续未完成观测。`--output` 指定输出根目录，默认 `<directory>/catalog`，其下创建 `unique_interesting_seed/` 和 `interesting_seed_analysis/`。基础超时始终来自原实验 `-t`，无需额外参数或 TOML 字段。

工具始终创建独立回放容器，不依赖原实验容器存在。优先使用 `result.json` 记录的原镜像 ID；原镜像不存在时，使用本地 `aflnet-<target>:<tag>`，`--tag` 默认 `latest`，与 `bench` 的镜像命名一致。解析 tag 后固定其具体镜像 ID，后续探测和回放均使用该 ID；本地也没有对应 tag 时，报错并给出 `rebuild <target> --tag <tag>` 命令。Docker 连接故障、已有原镜像的校验失败不会触发替换。

选中的镜像必须具备匹配的目标及二进制路径、与自身构建元数据一致的 fuzz 二进制和受支持的 AFLNet 反馈语义。原镜像还需匹配 run 记录的源码及二进制校验和；替换镜像允许源码和二进制校验和不同，其结果属于在替换镜像上的重新观测。报告记录 `original_image_id`、实际 `image_id`、`image_source`（`original`/`fallback`）、替换标签及实际镜像的源码、二进制校验和；原 run 元数据保持原样。

工具不会自动拉取或重建镜像。首次启动工作容器时，用所选镜像自带的 C 编译器给其重放代码增加发送统计及源端口绑定，目标二进制不变。重放使用原 AFLNet 的 `-l` 源端口与 `-W/-w` 网络等待参数。仅支持普通插桩队列，拒绝 `-n/-C/-Q`。同时校验镜像的保存、校准、计数分类、哈希实现及校准常量。

执行预算默认取原 `-t`，以毫秒计算：初始校准和候选首次判定使用原值；已接纳候选的校准使用 `max(t + 50, floor(t × 125 / 100))`。目标启动后的等待、`-D` 延迟、消息发送及目标退出共用该预算；容器启动和故障清理仍有独立期限。`5000+` 的 `+` 保留为初始超时跳过策略，未带 `+` 的初始超时停止分析；初始崩溃只有原环境含 `AFL_SKIP_CRASHES` 才跳过，无插桩反馈停止分析。全部初始种子被跳过也停止。恢复工具断点不会触发 AFLNet 恢复实验时的额外超时放宽。

按实际字节内容 SHA-256 合并副本，先用全部初始种子的有效判定反馈建立基线。候选按 `(queue ID, 实例编号, SHA-256)` 排序；多来源取最小排序键，无合法队列来源或未登记的文件按 SHA-256 追加，并标注顺序降级。此顺序不代表跨实例的历史发现顺序。

初始种子直接进入 `calibrate_case()` 对应流程；候选先做一次判定，按原 AFL `classify_counts()` 和 `has_new_bits()` 语义保留返回值 `1`（新增计数档位）和 `2`（新增反馈位置）。返回 `0` 的候选不校准。候选在校准前已接纳，校准失败不撤销接纳，也不回滚此前反馈。

校准默认 8 次，原环境存在 `AFL_FAST_CAL`（包括空字符串）时为 3 次。严格使用原 `hash32()` 的 32 位 checksum：当反馈 checksum 与队列记录不同才调用 `has_new_bits()`，更新全 catalog 共享的 `virgin_bits`；队列 checksum 保留首次有效值，不随每次变化改写。波动反馈相对首次反馈比较，更新全局共享 `var_bytes`；首次发现尚未标记的波动位置才把本次校准延长至 40 次。已知波动位置仍参与新增反馈判定，不作掩码或稳定性交集过滤。每次故障立即终止该种子的校准。观测只保存校准需要的 checksum、新增反馈及新波动位置，完整 bitmap 保留用于审计。

输出包含内容可验证的初始种子和选中候选，按 SHA-256 保留一份；已处理初始种子即使回放失败也复制，并保留失败及基线不完整标记。文件名 `+cov`、gcov 分支及完整 bitmap 哈希均不作为保留判据。

候选超时、崩溃和工具采集失败单独报告并继续后续种子。正常非零退出码不直接视为崩溃；协议拒绝或主动断连不自动排除有效反馈，报告实际发送消息数、字节数及交互结果。候选首次判定的全零 bitmap 按无新增反馈处理；校准首轮全零按 AFL 的无插桩故障处理。缺失输入或基础设施故障不伪装为 AFL 故障或无新增反馈，保留可用部分并明确标记不完整；它们没有可复刻的 AFL 正常执行状态。

分析内部串行复用一个工作容器，每次使用新目标进程、清零反馈、独立的可变状态及临时目录。目标进程的镜像文件和分析目录只读，避免污染下一次回放或分析状态。无法确认清理完成时丢弃该次判定反馈并重建容器；重建仍不能就绪则保存断点并停止。

- `catalog/unique_interesting_seed/`：只保存初始种子和选中候选的 `<sha256>.raw` 原始副本。
- `catalog/interesting_seed_analysis/report.json`：执行分类、候选判定、校准各轮新增反馈、checksum、次数、波动位置和故障；初始种子的 `primary` 为 `null`，反馈记录在 `calibration.observations`。
- 分析目录的 `evidence/`：`primary` 或 `calibration-N` 观测的压缩分类 bitmap、校验和、实际执行预算、发送统计和日志。
- 分析目录的 `checkpoint.json`：已提交判定及校准状态；恢复时从证据逐步重建并核对共享 `virgin_bits`、`var_bytes` 及活动校准状态。`control/`、`docker.log` 保存工作进程配置和启动日志。

报告的 `selected` 仅统计筛选出的候选，`initial_copied` 统计已复制的初始种子，`output_total` 为输出文件总数；每条记录的 `output_included` 表明是否进入输出。仅有初始种子而没有新增候选时，输出仍包含初始种子。

默认拒绝覆盖已有输出。续跑必须传相同设置，输入、目录路径、原镜像记录、实际回放镜像 ID、配置、时限、工具代码和规则必须一致；tag 改指其他镜像或实际镜像选择改变时拒绝续跑。只继续未完成观测，已提交判定和校准轮次不重新回放，已完成失败不自动重试。当前规则为版本 4，原只诊断的版本 2/3 及 gcov checkpoint 均不兼容；用 `--output` 保留旧分析并另开一份。原始种子、request/result、manifest 和原覆盖产物保持原样，硬链接副本也只读取输入。

返回码：`0` 正常完成（选中集合可以为空）；`1` 判定或校准失败、基线不完整或处理中断故障；`2` 输入、镜像、兼容性或续跑条件阻塞；`130` 用户中断并保存进度。验收目标是相同反馈序列下，普通队列保留及校准的判定和状态更新与原 C 实现一致；不复刻变异、调度及运行时长统计。离线观测不能恢复历史反馈序列，不保证保留原单实例的全部候选，也不证明完整执行路径唯一。

命令行统一由 `aflnet_bench.py` 提供。内部实现分为四部分：`interesting_seeds.py` 负责输入、顺序、宿主控制、报告与断点；`seed_feedback.py` 集中保存 AFL 计数分类、新增反馈、校准状态和源码兼容性校验；`seed_worker.py` 负责容器内隔离执行与反馈采集；`seed_replay.c` 复用原重放代码并记录交互信息。完成观测的缓存统一由宿主控制器读取。重构或目录迁移都会改变指纹；包含旧分析的实验副本可通过 `--output` 指定新的输出根目录。
