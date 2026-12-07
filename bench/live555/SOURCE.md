# Live555 源码与资源来源

本文件固定第一版使用的来源。源码、补丁、语料、字典和媒体已导入，fuzzing/gcov 双构建及目标冒烟验证已完成；Docker 构建和 bench 运行/回放入口已接入，使用方式见 `bench/README.md`，实际验收结果以每轮报告为准。

## 原始源码

- 上游：<https://github.com/rgaufman/live555.git>
- 固定提交：`ceeb4f462709695b145852de309d8cd25e2dca01`。
- 库版本：`2018.08.28`，取自该提交的 `liveMedia/include/liveMedia_version.hh`。
- Git tree：`3d9dce2f34049abd40d5e7a34aa854fed6cb4f4a`，包含 500 个文件。
- `git archive <固定提交>` 的原始 tar 为 3491840 字节，SHA256 为 `d3f22c65e0fc0268b937dfd717773a5225fb685f08d7c4d537062a1ee7a65abf`。
- 导入时保留 `COPYING`、`COPYING.LESSER` 和各文件版权声明；库源码声明 LGPL-3.0-or-later。

`src/` 从本机相邻 `../live555` 仓库的固定提交导出，486 个普通文件的内容和 14 个许可证符号链接均已与提交核对。没有复制该仓库工作区中的旧补丁和构建产物，也没有修改该仓库。

## 语料、字典和媒体

- 初始语料来自 `profuzzbench/subjects/RTSP/Live555/in-rtsp/`，共 7 份，与 `tutorials/live555/in-rtsp/` 逐字节一致。
- 格式核对参考 `profuzzbench/subjects/RTSP/Live555/in-rtsp-replay/`：7 份样本、29 条消息；移除各消息的 4 字节小端长度头后，与对应普通语料完全一致。
- 字典来自 `profuzzbench/subjects/RTSP/Live555/rtsp.dict`，SHA256 为 `635367688bf9cff8f1c9241f105c9a3dcc12a51cd002799f794c9b782e67a8fe`。
- 媒体来自 `tutorials/live555/sample_media_sources/`，共 7 个文件，对应 AAC、AC3、MKV、MP3、MPG、WAV 和 WebM 请求。
- 按文件名排序，以 `SHA256  文件名\n` 拼接清单后，初始语料清单 SHA256 为 `4d7a8c2c8e8c8cf87d975aef50348906a7976775cbf47969390ee50f229695a8`，媒体清单 SHA256 为 `570654c341bf7b137e464a9d2cc54f4b0e78267138faecf86d137a12eb972e5b`。

## 补丁参考与验证边界

- fuzzing 参考补丁：`profuzzbench/subjects/RTSP/Live555/fuzzing.patch`，SHA256 为 `03b82e36c19ef4b1139e8bd973d81687a72ffd4404ba346c83fba13900156e08`；已在干净源码上通过 `patch --dry-run --batch --fuzz=0 -p1`。
- gcov 参考补丁：`profuzzbench/subjects/RTSP/Live555/gcov.patch`，SHA256 为 `169cc9b78a880028a857a0f8c7b59aea34aa7a7bc7d432a2e89bec23931ad019`。
- 两份参考补丁的 RTSP 行为不同。`patches/common.patch` 统一协议行为修改；其中会话 ID 已修正为首个 8888、随后递增，避免固定 ID 在已有会话存在时反复碰撞而阻塞。编译参数由 `scripts/build.py` 传给 make，不修改原始源码目录。
- `patches/coverage-stop.patch` 仅用于 gcov 构建：SIGUSR1 设置退出标志，调度器检查标志后正常退出，使 `.gcda` 落盘；没有在信号处理函数内直接调用 exit。
- 容器中以 `SYS_ADMIN`、`NET_ADMIN` 验证了两个网络命名空间内的 Live555 可同时监听 8554，返回 AAC 流的 `200 OK`，并读取相同文件路径。实验使用现有本地旧二进制和现有镜像，只证明隔离方案基础可行，不属于当前源码 CMSS E2E 或种子同步验收。
- 初始预检记录见 `target/bench-preflight/2026-12-02-14-24-14/preflight.json`。
- 本轮从当前 CMSS 源码重新构建了 Release、LLVM 插桩工具，插桩自检和 `test-fuzz` 均通过。双构建报告见 `target/bench-preflight/2026-12-02-14-31-24/targets/build.json`。
- `scripts/check_builds.py` 验证了两种目标的 8 步 RTSP 返回码一致、不同请求产生不同 AFL 位图，以及 gcov 正常落盘和报告生成；结果见同轮 `checks/result.json`，HTML 为 `checks/index.html`。这是目标冒烟检查，不是全语料回放或 CMSS 多实例验收。
- 双构建阶段的旧入口失败记录保留在阶段报告中。随后已修复独立本地 E2E，并通过当前源码三实例 60 秒验证，报告为 `target/e2e/run-2026-12-02-15-13-17-667281/result.json`；这不替代 Docker bench 和完整 gcov 回放验收。
- 本次会话 ID 修复仅以正常双会话和 GCC/gcov 验证，报告为 `target/gcov-debug/2026-12-02-session-fix/checks/result.json`。按用户最新限制，未执行安全测试相关任务，未重放旧变异语料或执行 make e2e，不能将本次结果视为完整 bench 验收。
