# dcmtk 来源

迁移自本地 `profuzzbench/subjects/DICOM/Dcmtk`。本次只完成适配，未构建、运行或验收。

固定源码、依赖版本、归档 SHA256、字节数与许可证文件路径见 [sources.json](sources.json)。`src/*.tar.gz` 是本地原始源码输入，Git 来源均由固定提交导出；BFTPD 5.7 从本地原始发行目录重新打包。保留归档内的许可证及版权声明。Dockerfile 不下载目标源码。

初始语料及字典直接复制自该 subject；原始配置及资源保存在 `assets/`。LightFTP 的配置/证书来自 `tutorials/lightftp/`；DAAP 媒体使用 `bench/live555/assets/test.mp3`。全部输入由镜像构建清单逐文件记录摘要。

`patches/*common.patch` 同时用于 fuzz/gcov；编译参数由公共构建器控制，不套用旧 gcov 补丁。两种构建均链接 `bench/common/target_runtime.c`，在目标 main 前重置私有状态并切换目标工作目录；FTP chroot 统一交给容器及实例命名空间隔离。coverage 额外接收 SIGRTMIN+4，通过管道通知普通线程退出并写出 gcov，普通 fuzz 构建不启用此线程。

实例保留相同的 TCP 端口 5158，原始及同步语料无需端口改写；可写文件放入独立挂载的 `/opt/cmss-state`。生效配置和路径转换保存为实例目录中的配置文件及 `asset-transforms.json`。依赖、权限或服务启动失败必须使本轮失败，不能用历史结果代替。

运行方式与成功标准见 [bench README](../README.md)。缺失源码时按固定 revision 重新取得原始文件并核对归档摘要；不能把构建过的目录或其他提交作为替代。

gcov 汇总使用 `dcmdata/libsrc` 作为 `--gcov-object-directory`，解析生成的 lexer 中相对的 `vrscanl.c` / `vrscanl.l` 路径；统计根目录仍是完整目标源码。构建阶段清除 CMake 编译器识别探针的 `.gcno`，这些探针不属于 DCMTK；不忽略 gcovr 错误，也不排除 lexer 文件。
