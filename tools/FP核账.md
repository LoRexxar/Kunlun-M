# FP 离线核账与判定回迁

## 按批次核账

在仓库根目录运行 `python tools/fp_compare.py snapshot.json batch.json`。两个文件分别是冻结旧快照和新任务白名单，均为 JSON 数组。按输入顺序输出两个文件的 SHA-256。保存原始输入及其摘要以便复算，禁止从当前标签重新构造旧集。

快照示例

```json
[{"id":7,"scan_project_id":2,"cvi_id":"42","vulfile_path":"src/a/b:10","source_code":"example","disposition":"规则级验证"}]
```

批次示例（仅示意字段，实际摘要须由导出方提供）

```json
[{"id":10,"status":"success",
  "export":{"raw_rows":1,"unique":1,"in_db":1,"only_db":0,"only_export":0,
            "file_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "rows":[{"id":9,"scan_project_id":2,"cvi_id":"42","vulfile_path":"src/a/b:10","source_code":"example"}]},
 {"id":11,"status":"timeout"}]
```

- 任务状态由批次日志明确给出，允许 success、timeout、failed、incomplete。清单只放本批任务，不从目标路径推断成员关系。快照 ID 和任务 ID 各自唯一。
- export 来自离线核验记录，包含原始行数、任务内完整身份去重数、库内数量、两侧独有数量及原文件摘要。工具检查这些字段的一致性，不能鉴别材料真伪或代替原文件双向核验。没有导出时省略 export。只有汇总时省略 rows。明细须带核验后的库行 ID。零结果也需要可核验的空导出和空数组。
- 身份按正整数项目 ID、字符串规则、完整位置（含行号）、完整代码原文精确匹配。可用 sha256 替换 source_code，取完整 UTF-8 原文的小写十六进制 SHA-256。严禁以截断文本、模式指纹、相对末段或标签替代。保留原 ID、原处置、匹配任务及行 ID。重复候选、同 ID 异身份分列冲突。
- 需要核对未命中时，在快照行提供 version（文件内容 SHA-256），在对应任务的 coverage 数组中逐项提供相同四项身份、version 和布尔值 processed=true。仅允许从同版文件、相应规则实际处理该位置的记录生成。任务成功且导出与明细齐备才采用这些记录。遇到返回码成功、目录存在、文件缺失、超时或缺证，均不能推定已覆盖。
- 仍见和覆盖内未见仅描述可采信的本批证据。旧规则级处置、已有标签、迁移都不能代替人工复核。工具不销账、不计算消除率。

## 判定回迁

仅对隔离副本操作。示例预览命令为 `python tools/verdict_migrate.py --db copy.sqlite --task-id 10 --source-task-id 8 --snapshot snapshot.json --dry-run`。去掉 --dry-run 才会写入。目的任务必填，来源和目的参数各可重复且集合互斥。保留 --target-like 作为附加过滤条件。数据库必须已存在。

- 同 ID 回放要求提供上述冻结身份，且当前投影为空或 stale。先取事件 ID 最大的一条，再核状态、项目、规则、模式指纹、操作者与时间。末事件失效、缺证或冲突时不得跳过它寻找早期判定。旧事件缺少项目或模式指纹时留待核实。
- 仅当目的行为空、无事件且未出现在旧快照中，才允许从显式指定的较早任务回退。要求目标路径及四项身份完全相同、候选唯一、有效末事件与非空投影一致。未提供来源任务时禁用跨行回退。调用者应提供完整相关来源清单。人工判定及其他非空状态（上述 stale 回放除外）保留。
- 预览和写入共用选择逻辑。写入在同一事务更新投影并追加 migration 事件，保留真实原状态（空值记为空串）、项目、来源行和事件编号。再次运行跳过已填结果。

在根目录执行 `python -B -m unittest discover -s tests -p test_fp_reconcile.py`。测试仅使用合成数据和内存 SQLite。
