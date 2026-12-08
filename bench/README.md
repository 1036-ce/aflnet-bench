# AFLNet bench

支持全部 13 个 ProFuzzBench 目标的镜像重建、容器内 AFLNet 单实例/多实例（`-M`/`-S`）隔离运行和去重语料的 gcov 回放。两阶段均成功才返回 0，所有运行结果默认输出到 `target/bench/` 目录。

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

## 实例模式与隔离

- 默认 `instances = 3`，支持 `--instances 1..128`：
  - `instances == 1`：启动单个 `afl-fuzz`（自动附加 `-o <runtime>/out -d`），队列来自 `out/replayable-queue/*`。
  - `instances >= 2`：并行启动 `N` 个 `afl-fuzz`（共享 `-o <runtime>/out`，slot 0 使用 `-M fuzzer0`，slot `1..N-1` 使用 `-S fuzzer<slot>`，遵循 AFLNet 中 `-d` 与 `-M`/`-S` 互斥的约束），队列取全部 `out/fuzzer*/replayable-queue/*` 的 SHA256 去重并集。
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
