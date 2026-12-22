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
- export 来自离线核验记录，包含原始行数、任务内完整身份去重数、库内数量、两侧独有数量及原文件摘要。工具检查这些字段的一致性，不能鉴别材料真伪或代替原文件双向核验。没有导出时省略 export。核验行数仅汇总成功且核验一致的任务，超时、失败或运行中的部分导出只保留导出状态。只有汇总时省略 rows。明细须带核验后的库行 ID。零结果也需要可核验的空导出和空数组。
- 身份按正整数项目 ID、字符串规则、完整位置（以最后一个冒号分隔非空路径和正整数行号，保留盘符和路径中的冒号）、完整代码原文精确匹配。可用 sha256 替换 source_code，取完整 UTF-8 原文的小写十六进制 SHA-256。严禁以截断文本、模式指纹、相对末段或标签替代。保留原 ID、原处置、匹配任务及行 ID。重复候选、同 ID 异身份分列冲突。
- 需要核对未命中时，在快照行提供 version（文件内容 SHA-256），在对应任务的 coverage 数组中逐项提供相同四项身份、version 和布尔值 processed=true。仅允许从同版文件、相应规则实际处理该位置的记录生成。任务成功且导出与明细齐备才采用这些记录。遇到返回码成功、目录存在、文件缺失、超时或缺证，均不能推定已覆盖。
- 仍见和覆盖内未见仅描述可采信的本批证据。旧规则级处置、已有标签、迁移都不能代替人工复核。工具不销账、不计算消除率。

### 多批次与分片

命令不变。使用分组时，每个任务都要补齐以下字段，任务 ID 在整个输入内唯一。重试使用各自的任务 ID。

```json
{"batch":"甲","project":"2","unit":"左","expected_units":["左","右"]}
```

前三项为非空字符串，清单为完整、非空、无重复的非空字符串数组，顺序不限。快照按 scan_project_id 的十进制字符串归组，若用项目名须在对应快照行显式提供相同的 project。分组标签不改变冻结身份。缺少对应快照时不能证明完整处理。

输出按「批次 → 批次名 → 项目 → 项目名」查看任务、核验行数、逐项、问题和完整标志。每批都要对照冻结快照列出的所有项目。整项未列入时补列缺失项目，标记批次不完整。快照和清单都未收录的项目仍无法识别。分片重复、缺失、清单外或清单不一致均阻止项目完整。每片都须成功且有独立有效明细，每条冻结身份都须有同版处理证明且无身份冲突。缺证时保留可信的仍见和覆盖任务，禁止推断未见。不同项目、批次不拼接。

分组任务需提供与任务 ID 相同的正整数 export.task_id。省略时报「归属缺证」，不认定过期，不采信该导出的行数、命中或覆盖。明确不匹配时报「归属不符」。旧格式允许省略，保持平铺输出，无法判断漏片或识别未注明归属的旧导出。任一任务失败或缺明细时也不报覆盖内未见。

rows 可给出全部 raw_rows 行，也可给出双向核验后按库内身份去重的 unique 行。两种形式都要求完整身份数等于 unique，库行 ID 与身份一一对应。相同 ID 和身份的原始重复行只产生一个匹配。例如原始三行中有两行完全重复，提供三行原始明细或两行去重明细都核计原始三行、唯一两条。若两条明细均为同一身份则缺少另一身份，整份明细不计。空数组配合有效零行导出才计为零，缺少计数不能按零处理。

### 任务执行与质量统计

CI 报告按任务归属取活跃结果及对应说明，多个说明保留在 analyses。默认仅计入 is_unconfirm 明确为假的行。启用包含未确认选项时保留所有状态。历史链只证明归属，缺说明或确认依据时不能借用其他任务的值。

新批次建议在每个任务上增加以下字段。它们与原有的逐项 coverage 数组并存。

```json
{"expected_shards":["php"],"code":1001,
 "result":{"language":"php","coverage":{"complete":true,"shards":[
   {"language":"php","complete":true,"error":null,"coverage":{"complete":true,"graph_required":false,"analysis_state":"not_required"}}
 ]}}}
```

- result 来自该任务的汇总回执。应独立冻结 expected_shards。缺计划时使用 result.language 的逗号分隔清单，无法发现计划和回执同时遗漏的语言。旧输入没有 result 和 expected_shards 时继续采用原判据，无法追溯分片内部完成度。
- 新格式还要求 export.task_id、明细和逐项处理证明的 language。若提供 scan_task_id 则必须归属该任务。整体或分片失败、超时、语言缺失、重复、执行不完整时，不据此判定未见。只保留归属和明细已核验、明确属于成功语言分片的正向记录。无需图且明确 not_required 的执行可以完成，仍须提供逐项处理证明。
- 同行出现以 occurrence 区分，快照、导出、覆盖一致使用 `["line","完整行文本",2,0]`，最后两项为同行数量和从零开始的顺序。兼容旧三元位置、独立整数和字符串。未定位的 unresolved 证据不能跨任务匹配。无法从旧导出恢复位置时保留缺证，不能按顺序猜测。
- 核账汇总中的有证据仍见、完整覆盖未见、不可比按旧 ID 计数。缺覆盖证据单独标示没有对应处理证明的行，与仍见可能重叠。批次不完整时保留其他完整项目的局部结论，不得据此声称整批改善。快照显式标记 expected_present 为真且覆盖内未见的行另列为应保留对照消失，需复核漏报。
- 新增按无身份冲突的任务与结果 ID 对计数。verification_status 为空字符串或 pending 且无人工记录时才计为未判。tp、fp 或明确的 manual_verdict、verified_by、verified_at 归入已有判定记录。字段缺失、unknown 或重复明细判定不一致归入判定缺证。标签不能代替执行证据。

### 本地合成回归

在仓库根目录用 PowerShell 执行。依赖本机归档环境。每次创建独立临时目录，保留在 .cache 下。第一组覆盖分片顺序、空分片、异常、预算和缓存，使用模拟 CLI 和临时合成文件。第二组用内存数据库检查任务、身份、说明、标签与核账。命令不读取生产库，不调用 ci_scan 或外部项目。

```powershell
$python = '.cache/fp-archive-1220/env/Scripts/python.exe'
$check = @'
import sys, types, tempfile
from pathlib import Path
root = Path.cwd()
(root / ".cache").mkdir(exist_ok=True)
work = Path(tempfile.mkdtemp(prefix="quality-", dir=root / ".cache"))
print(work)
cfg = types.ModuleType("Kunlun_M.settings")
cfg.__file__ = str(work / "Kunlun_M/settings_ci.py")
exec(compile((root / "Kunlun_M/settings_ci.py").read_bytes(), cfg.__file__, "exec"), vars(cfg))
cfg.DATABASES["default"]["NAME"] = ":memory:"
cfg.RULES_PATH = str(root / "rules")
cfg.TEMPLATES[0]["DIRS"] = [str(root / "templates")]
cfg.STATICFILES_DIRS = [str(root / "static")]
Path(cfg.PLUGIN_PATH).mkdir(parents=True, exist_ok=True)
sys.modules["Kunlun_M.settings"] = cfg
from django.conf import settings
settings.configure(**{k:v for k,v in vars(cfg).items() if k.isupper()})
import django
django.setup()
if sys.argv[1] == "A":
    import pytest
    raise SystemExit(pytest.main(["-q", "-p", "no:cacheprovider", "--tb=short", "--basetemp="+str(work/"tmp"),
        "tests/test_cli_exit.py", "tests/test_scan_coverage.py", "tests/test_php_graph_cache.py",
        "tests/test_php_local_property_labels.py::test_property_receipt_cache"]))
from django.test.runner import DiscoverRunner
names = ["tests.test_task_attempts", "tests.test_result_analysis", "tests.test_result_chains",
         "tests.test_no_cache_labels", "tests.test_fp_reconcile", "tests.test_quality_evidence"]
raise SystemExit(bool(DiscoverRunner(verbosity=1).run_tests(names)))
'@
$check | & $python -B -X utf8 - A
if ($LASTEXITCODE -ne 0) { throw '分片和缓存回归失败' }
$check | & $python -B -X utf8 - BCD
if ($LASTEXITCODE -ne 0) { throw '任务和统计回归失败' }
```

本地通过只说明合成条件符合预期。实际误报、正确对照变化与覆盖比例仍须在新批次按冻结项目、版本、任务、导出和处理证明重新核对。

## 判定回迁

仅对隔离副本操作。示例预览命令为 `python tools/verdict_migrate.py --db copy.sqlite --task-id 10 --source-task-id 8 --snapshot snapshot.json --dry-run`。去掉 --dry-run 才会写入。目的任务必填，来源和目的参数各可重复且集合互斥。旧命令单用 --target-like 将被拒绝，升级时必须显式传入 --task-id，--target-like 只作附加过滤。数据库必须已存在。

- 来源与目标任务都须项目一致，is_finished 为 1、exit_code 为 0，创建和结束时间完整且有序。先判断候选是否唯一，再核验资格。不能从同一身份的多个来源中丢弃失败项后认定唯一。旧库缺少所需字段或有效时间时不可按旧命令回填。
- 事件按追加编号取末条。undo 一律视为撤销，即使状态字段填有 FP 或 TP。migration 和 inherit-rescan 不作为独立来源继续传播。判定必须早于目标任务创建，跨行来源任务须已在此前结束，判定不得早于来源任务创建。按 Django 配置将无时区的库内时间视作 UTC。
- 同 ID 回放要求提供上述冻结身份，且当前投影为空或 stale。先取事件 ID 最大的一条，再核状态、项目、规则、模式指纹、操作者与时间。末事件失效、缺证或冲突时不得跳过它寻找早期判定。旧事件缺少项目或模式指纹时留待核实。
- 仅当目的行为空、无事件且未出现在旧快照中，才允许从显式指定的较早任务回退。要求目标路径及四项身份完全相同、候选唯一、有效末事件与非空投影一致。未提供来源任务时禁用跨行回退。调用者应提供完整相关来源清单。人工判定及其他非空状态（上述 stale 回放除外）保留。
- 新版库跨行回迁还要求来源和目的行 language 非空且相同，vul_hash 是相同的 32 位小写十六进制完整身份值。显示文字可能截断，不能单独作为依据。两列都不存在的旧库沿用旧资格，只缺一列、字段为空或值异常时不允许跨行回迁。先核候选唯一性，不能通过忽略冲突行凑出唯一来源。
- 快照若显式提供 language 或 vul_hash，必须与对应库行核对。保留缺少这两个字段的旧快照同 ID 回放。旧表未保存的身份信息无法通过显示文字还原，建议在原始冻结材料中保留完整身份。工具只核对保存值，不从截断文字重算身份。
- 预览和写入共用选择逻辑。写入在同一事务更新投影并追加 migration 事件，保留真实原状态（空值记为空串）、项目、来源行和事件编号。同 ID 不把行当前绑定的目标任务当作原任务。投影保留原事件操作者和时间，新事件以迁移工具为操作者，按 UTC 记录写入时间。再次运行跳过已填结果。

## 判例展示

界面按事件编号倒序读取 FP、TP 和撤销事件。同一行最近撤销之前的事件仅留在账本。迁移与重扫继承不参与模式、模块、规则计数或争议明细。独立复核可贡献多次，其他来源统称历史判定。规则档分别展示多数方数量与总量。模式和模块的反方明细取同一组有效票中最近三条。原始账本、全量统计和其他调用方的判定策略保持原样。历史事件构成不能用来推算误报率。

在根目录执行 `python -B -m unittest discover -s tests -p test_fp_reconcile.py`。测试仅使用合成数据和内存 SQLite。
