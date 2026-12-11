# ACL1 继承描述符

ACL1 是给离线文件权限工具嵌入的自有格式。主体是调用方定义的标签，对象是包内的逻辑索引。组件只处理描述符及其输出文件，宿主权限不参与裁决。ACL1 与 Windows 安全描述符没有格式兼容关系。

## 命令行

需要 Python 3.11 或更新版本的标准库，以及支持 `flock`、原子替换和目录同步的本地文件系统。

```sh
python3 -B -m acl_inheritance_descriptors encode rules.jsonl -o rules.acl
python3 -B -m acl_inheritance_descriptors decode rules.acl -o decoded.jsonl
python3 -B -m acl_inheritance_descriptors verify rules.acl
python3 -B -m acl_inheritance_descriptors derive rules.acl 1
python3 -B -m acl_inheritance_descriptors decide rules.acl 1 3 0
```

每条命令的输入都可以写成 `-`，从标准输入读取到 EOF。文件输入须为稳定的普通文件。`OBJECT`、`MASK` 和令牌主体 ID 用最多五位的无符号 ASCII 十进制表示。`encode`、`decode` 和 `verify` 在成功时报告主体数和对象数，`derive` 和 `decide` 各输出一行 JSON。失败返回非零状态并在 stderr 给出错误类别。输入诊断使用零基字节偏移，引用图错误另附对象 ID。CLI 为整个调用设置 90 秒期限，包括等候 stdin 的 EOF。

写命令在调用方控制的本地输出目录内使用合作式排他锁。`.acl1-` 开头的名称保留给锁和暂存文件。同一目标的调用使用同一个持久锁文件，锁忙时立即返回。目标必须为空缺或普通文件，符号链接和与已打开输入同 inode 的目标会被拒绝。取得锁后清理同目标的残留文件，独占创建暂存，写完同步暂存，再原子替换目标并同步父目录。替换前旧内容或缺席状态保持，替换后目录同步失败报告 `publication_unconfirmed`。崩溃后用稳定输入重新执行，调用方和目录内的其他写入者须遵守合作锁约定。CRC 用于检错，发送方身份及内容真实性由调用方保证。

## 库接口

`Bundle(subjects, objects)` 和 `Object(parent, shield, aces)` 使用元组表示集合及单条 ACE，构造包时校验模型。`encode(bundle, sink)` 写入二进制流并处理短写。调用方须丢弃写入失败的部分输出。`Decoder.feed(data)` 可任意分块，`finish()` 只在结构、图、CRC 和 EOF 都确认后交付不可变 `Bundle`。首次错误或成功结束后实例终止，调用 `reset()` 后可以开始下一包。`derive(bundle, object_id)` 和 `decide(bundle, object_id, mask, subjects)` 使用同一包模型；调用方负责提供稳定输入及其 I/O 超时。

完整的 [ACL1 格式契约](FORMAT.md) 包含 JSONL、二进制布局、继承和诊断规则。

## 离线验证

```sh
python3 -B -m unittest discover -s tests
python3 -B tools/verify_baseline.py --report-dir /tmp/acl1-report
```

基线在临时源码副本完成编译检查和测试，再用两名直接派生工作进程完成一轮预热与三轮正式测量。每轮处理相同的 12 包。并发区间、退出状态、原始 RSS、输入与查询摘要、完整测试输出和最终报告均可复核。报告最后一行是 `systems-baseline-v1` JSON。正式轮吞吐取各轮包每秒的中位数，RSS 取六个正式工作进程生命周期的最大单值。
