# FP 根因复盘（active 结果集，2026-12-14）

数据源：`db/kunlun.db`（只读），`index_scanresulttask` 中 `is_active=1 and verification_status='fp'`。

## 1. 全景

| 指标 | 数值 |
|---|---|
| active 结果 | 16,056 |
| fp | 12,361（77.0%） |
| tp | 3,685（23.0%） |
| fp 判定来源 | 本次审计 8,942 / 历史无备注 2,220 / 其它自动化 1,199 |

fp 并不均匀分布：前 6 条规则贡献 8,683 条（70%）。

**重复扫描占了存量的一半以上。** 同一份源码被不同任务/不同 checkout 前缀重复扫描，产生大量同质行：按 (规则 + 文件名 + 行号) 归并后，12,361 条 fp 只剩 **5,488 条唯一发现**（重复行 6,873，56%）；tp 同样 3,685 → 2,067。评估规则质量、算 FP 率都必须用唯一集，否则结论会被重复计数放大。


## 2. 五大生成机制（合计 88.4%）

| 机制 | 条数 | 占比 | 生成点 | 本质 |
|---|---|---|---|---|
| 未解析调用透传 | 3,797 | 30.7% | `core/graph/graph_analyzer.py:8280/8329` | 被调函数不可解析时，任一实参带污点即判定返回值带污点，中间层（`format`/`escape`/`toMap`/封装函数）把污点原样带过 |
| 超全局下标/成员链 | 3,571 | 28.9% | `core/core_engine/php/source_discovery.py` | `$_REQUEST['x']` 的下标/属性链整体标记为源，sink 端不复核该值是否只进入了配置/ID/已转义输出 |
| 跨文件属性存储 | 1,018 | 8.2% | `core/scanner.py:3221`、`graph_analyzer.py:4975` | `$this->prop = $_POST[...]` 跨文件回填，读侧不看赋值时是否已净化 |
| 仅汇点存在即报 | 1,014 | 8.2% | `core/scanner.py:3410` | 库调用参数非常量、静态污点不可证时直接判可控（presence fallback） |
| 接收者透传 | 786 | 6.4% | `graph_analyzer.py` receiver walk | `$obj->method()` 把接收者整体当污点，服务上下文对象（`context`/`delegator`）全部带毒 |

其余：源函数（DB 结果集/框架）496 条、框架依赖 80 条，合计 4.6%。

### 2.1 未解析调用透传（最大单一来源）

`graph_analyzer.py:8270-8290` 里，callee 解析失败时走 "arg traces to source ⇒ return tainted" 的兜底。
副作用是**净化型中间层也透传**：`$safe = xss_clean($tainted)`、`$m = UtilMisc.toMap($ctx)`、`$s = format_value($v)` 之后，返回值仍被判可控，链尾 sink 照报。

典型：praisonai `docs_generator.py:907 write_text(data=...)`、OFBiz `UtilMisc.java:646`、`DataResourceWorker.java:807`。

### 2.2 超全局下标/成员链

`$_REQUEST['x']` → 数组下标 → 对象属性 → 跨函数返回，整条链保留"源"标记；到 sink 时只检查 sink 参数是否可达源，不检查实际语句是否已转义/仅用于键名。
1000（XSS）的 1,872 条、1017（路径）的 623 条、1005（SQLi）的 174 条都由此产生——这类里绝大多数我逐条读码确认是 `attr()`/`text()`/`htmlspecialchars()` 包装或纯配置键。

### 2.3 跨文件属性存储

`scanner.py:3221` 的 cross-file property store 把"属性被赋过污点"作为跨文件污点证据，读侧 `$this->prop` 直接继承，不再复核写侧上下文（很多写侧是 `$this->prop = (int)$_POST['id']`）。

### 2.4 仅汇点存在即报

`scanner.py:3410` 的 presence fallback：`sink(...非恒定参数...)` 且库边界内无法静态证明时，直接产出 `is_controllable=True`。
- 9703：198/209 条 fp 是 `existsSync/readFileSync/readFile/mkdirSync/unlinkSync` 的 presence 报告，路径实为 `path.join(config.root, ...)`。
- 7004：626 条 `request_token` presence（该 sink 已由 Fix 204 从规则删除，属存量）。

### 2.5 接收者透传（Java 为主）

`$ctx.getX()` / `context.get(...)` 的接收者被当污点源，导致 OFBiz 的 service context、Magento 的 request 对象整类带毒；6073 的 434 条、6004 的 150 条属此类。

## 3. 规则级特例

| 规则 | fp | 特例与根因 |
|---|---|---|
| 1000 XSS | 4,111 | 超全局链 1,872 + 未解析透传 1,186；转义函数（`attr()`/`text()`/`htmlspecialchars`）未建模 |
| 1017 路径 | 1,840 | 未解析透传 666 + 超全局链 623；`$g['tmp_path']`、`$g['varetc_path']` 等配置常量被当污点 |
| 7004 SSRF | 1,063 | `request_token` 裸名 626（Fix 204 已修规则）；`aiohttp.ClientSession`/`httpx.Client` presence 77 条（URL 来自配置） |
| 7005 文件操作 | 947 | `method_sinks` 裸名 `write_text/read_text/unlink/mkdir/iterdir`，与 pathlib/os 同名，业务方法全部命中 |
| 6073 SSTI | 766 | 扫到框架自身模板引擎（`FlexibleStringExpander`、widget XML 定义），非用户输入 |
| 1006 SQLi | 448 | 未解析透传 230 + DB 结果集当源 98；`$where` 由 helper 组装 |
| 7002 SQL 注入 | 425 | 裸名 `execute`（已有 `presence_filter='aql'` 缓解），alembic/迁移脚本、ORM 调用仍误报 |
| 6004 路径 | 403 | 接收者透传 150 + 未解析透传 137；OFBiz 上传/内容目录来自配置 |
| 9703 路径 | 209 | presence-only，路径来自 config |

## 4. 修复路线（按收益/风险排序）

**P0 规则侧（不改引擎，风险最低）**
1. `CVI_7005`：`method_sinks` 由裸名改为限定名（`pathlib.Path.write_text` 等）——预计 -700 条。
2. `CVI_9703`：presence 报告要求 source 证据，或加 `presence_filter`（仅 `req.*`/`ctx.*` 路径）——预计 -198。
3. `CVI_7002`：`presence_filter` 扩充，排除 `alembic`/`migrations`/`session.execute`——预计 -150。

**P1 引擎侧（需回归门）**
4. 未解析调用透传增加"净化返回"判定：callee 返回常量或命中内置净化表时断链——影响面 3,797。
5. 超全局下标/成员链在 sink 端复核：链上出现转义/整型化/配置键赋值即断——影响面 3,571。
6. 跨文件属性存储读侧复核写侧上下文——影响面 1,018。

**P2 语义与展示**
7. presence-of-sink 单独归类为"未证实"（不进 fp/tp 统计）——影响 1,014。
8. 框架/库目录扫描排除（OFBiz framework、SuiteCRM vendor）——影响 ~850。

## 5. 复现方式

```bash
python3 tools/fp_rootcause.py            # 机制 + 规则交叉表
python3 tools/fp_rootcause.py --rule 1000
python3 tools/fp_rootcause.py --json
```

工具只读打开库（`mode=ro`），按 `result_type` 前缀归类到引擎机制，不需要 `taint_chain` 全表扫描。

## 引擎修复进展（2026-12-15 更新）

| Fix | 内容 | 夹具验证 | anchor osticket A/B |
|---|---|---|---|
| 212 | Magento 框架识别 + webapi.xml 入口源 | ci 12/9/0 | — |
| 213 | presence_sinks 声明式白名单（9703 仅 copyBinaryFile） | 3 例 A/B | exact |
| 214 | 7004 presence 不给客户端构造器 | 77 行家族 | exact |
| 216 | 属性存储回退"取元素读"形状闸（`[$k]->prop`，图归一化丢下标只能看源码文本） | FP 形状消除、同对象流保留 | exact（该语料为普通对象读，不走此形状） |
| 217 | 子树扫描布尔语境剪枝（`$_POST && $user ? 'ok':'bad'` 存常量型 FP） | 布尔 FP 消除、真支数据流保留 | exact（该语料不含此形状） |
| 215 | G3 stub 链接收紧 | A/B 零变化→**已回滚** | exact（证明假链接不走该子句） |

实测结论：osticket 的 721 条 = 未解析调用透传 303 + `text` 属性普通对象读 284 + 其它 135。
Fix 215 的 A/B（721 exact）证明跨文件属性假链的链接路径是 `_receiver_typed_store_link`
或同文件继承分支，不是 G3 单向引用子句；284 条 `text` 家族是**跨对象普通读**
（`$this->text` 写 → `$obj->text` 读），形状闸覆盖不到，需要实例身份分析（写读者
对象同一性）才能收窄，属下一个引擎改动。`Format::htmlchars` 包装实测本就断链
（夹具 /tmp/xc1），不是该家族的成因。

## 2026-12-16 实例身份分析证伪（`text` 跨对象普通读切片）与方向纠偏

对上述「实例身份分析收窄」假设做了链路级取证（task 10334 图 workspace/10334，
探针镜像 scanner 全阶段：php SourceRegistry + enrich_taint + build_function_summaries），
**结论：该假设对 `text` 家族不成立——链是真实数据流，任何收窄都会误杀经典存储
XSS 形状，按 `text-translation-osticket` 同判例归 wontfix，不做引擎切割。**

实证（wrapper-trace + dfg BFS 逐跳复刻，全部图上真实边）：

1. 报告链（apikey.inc.php:25 `echo $title`）：`__('...')` → `_gettext`/`translate`
   → `$p->text` 读（translation.php:942，plain var `$p = static::lookup(...)`）
   → **cross-file property store hop** → `$this->text = static::encodeComplex($this->text)`
   写（translation.php:1019，`save()` 自复写）→ `_trace_dfg_direct(encodeComplex)` = code 1。
2. 该 pass-c 的完整 dfg 路径（BFS 逐跳）：`encodeComplex@1019` ← `$this->text` 读@1019
   ← 自写@1019 ← `$encoded`@1002（Fix 123 return DFG）← `$encoded .= "\x03{$key}\x03{$text}"`
   @1000 ← foreach `$data` ← `encodeComplex` 形参 `$data`@997 ← **调用点绑定** `$ht`@1031
   （`create($ht)` 形参）← ajax.i18n.php:84 `CustomDataTranslation::create(array(...))`
   数组字面量 ← **`'text' => $phrase`（:86，RAW 值）** ← `foreach ($_POST as $lang => $phrase)`
   (:69) ← `$_POST`。全链 field 一致（`'text'` 键 → `$ht['text']` → `$this->text`），无下标误配。
3. 语义核实（源码实锤）：`updateTranslations` 的**更新分支**写入是
   `trim(Format::sanitize($phrase))`（"Avoid XSS injection"），但**新建分支
   `create(array('text' => $phrase, ...))` 是裸值**——即 staff 翻译编辑 POST →
   记录 → `translate()` 回显，是真实的二阶存储流（staff-only 特权域输入→同域 UI 输出，
   与 `text-translation-osticket` wontfix 判例同一语义）。
4. 与受保护 TP 夹具的关系：夹具 `$this->x=$_POST → echo $obj->x` 与本家族结构相同
   （类内属性写 + plain-var 属性读 + 真实裸超全局值）。按写读者实例做同一性切割，
   在本家族与夹具之间**不存在可判定的结构差异**（`$p` 来自 ORM fetch、`$obj` 来自
   `new`——切割 ORM fetch 读又会误杀「$_POST 写 DB 他请求回显」判例）。故证伪。
5. 附带纠正 2026-12-11 审计的行级归因：`apikey.inc.php:25` 等行 notes 把入口归因为
   `$lang` foreach 键（数组键写入）——键路径存在但**值路径（create 的 `'text' => $phrase`）
   同样是裸 $_POST**，家族定性不因此改变（都是特权域流），但归因记录以本节为准。

### 各家族去向（2026-12-16 对账）

- **cross-file-property-store**：`text`/`name`/`_body`/`_choices`/`recipients` 等
  osticket 翻译/邮件模板属性切片 = 上述真实流（wontfix）；pfSense `qenabled`
  切片已被 Fix 218 消除（2026-12-16 复测 pfsense 产出 0 行，DB 为存量判定行）。
  家族整体不再做「跨对象切割」，判 wontfix。
- **unresolved-call-passthrough**：osticket 247 行影子切片同上 wontfix；其余
  （OFBiz `UtilMisc.toMap` 等净化型中间层透传，docs §2.1）仍按 P1#4（净化返回判定）方向。
- **superglobal-member-chain / pfsense-printf-errmsg**：主力切片 = pfSense
  `$_REQUEST` 下标链（pfsense.csv 748 行中 408 行）。逐跳取证（status_dhcpv6_leases:235
  `echo $data['mystate']`，13 跳）：链经 `$pools` ← array_munge `$new` ← `$leases`
  ← `$slease` ← `$slease['dnsreg'] = kea_earlydnsreg_enabled(...)` 的**返回流**——
  单字段（`dnsreg`）返回值污点**染污整个 `$slease` 容器**再被无关字段（`mystate`）
  回显继承 = **容器字段粒度问题**（字段敏感缺失）；且链尾 source 归因
  （"via subscript member chain"）疑似按泛化键名（`if`/`zone`）反推
  `$_REQUEST['if']` 同名下标（**推演**，下轮指纹确认）。下轮目标=容器字段粒度收窄
  或键名反推断链，守卫：field 一致路径（create `'text'` 流、`_answers['subject']`
  存储型 XSS）必须照报。

## 2026-12-16 Fix 224（b/c/e）收官：调用返回值继承实参位 = 下标链 FP 根因引擎修复

**根因语义**：resolved-pt 调用的返回值此前聚合全部 dfg 入边（含实参边），
`config_get_path("dhcpd/{$_REQUEST['if']}/descr", ...)` 这类「受控 KEY 位查询」
的返回值（= key 处的容器数据）继承 key 实参污点 → 整容器染污 → 无关字段回显
全数误报（pfSense 408 行主切片）。修 = 三处：

1. `function_summary._trace_return_value`：动态聚合只看「属于本函数且非实参」
   的 dfg 入边（实参位由 callee 摘要 pt 精确覆盖；Fix 124c 返回值绑定边来自
   callee 体内节点，用 caller param_idx 追踪会跨函数同名碰撞误绑）。
2. graph_analyzer 224b：resolved-pt call 负证明 fallback——返回值只依赖 pt 位。
3. 224e 三条跨调用点泄漏通道（夹具 :21 FP 逐条实锤后修复）：
   ① dep-chaser 52k 的 dep 在函数节点解析导致 Rule 0 合并全部调用方实参
      → `_ctxdep24e` 在派生调用点解析；
   ② kept 实参子 pb 重启 path 截断后嵌套解析到调用方形参 → `_build_callsite_frame`
      从完整 path 推导外层调用点、压入 Fix 83 式绑定帧（cache_key 折入防串扰）；
   ③ 弱 tracer（`_trace_dfg_direct`）裸跨形参合并多调用点实际参数
      → `strict_params` 歧义闸（形参归属 >1 调用点即停分支；只在 def-chain
      调用点启用，`__()` 枢纽链单属主形参穿越与 property-store 路由保留）。

**验收**（全部真实工具输出）：
- 夹具 task 10356：FP-1 `:21` 静默 + TP-1..5 `:24/:30/:34/:38/:41` 恰 5 行照报；
- text 翻译家族（class.auth.php `$service` ×6 行 ×4 配置）24/24 `code=1
  cross-file property store 'text'`（167j/10157 路由不受 strict 闸影响）；
- ci_scan 12 检出/预期 9/missing 0；
- anchor osticket task 10354：+17/-35，5 条固定 TP 全保。

**-35 丢行逐条定性 = 全 fp**（老链均为「调用返回继承实参/容器」型伪链）：

| 组 | 行 | 源码实锤依据 |
|---|---|---|
| tasks.inc.php 387,396,401,402,403,406,407,408,412,416（10） | `$T[...]` 查询行回显 | `echo $T['id']`/`ticket__ticket_id`/`$number`/`$threadcount` 等=自增/序号/计数；`$title` 经 `Format::truncate($title_field->display(...))`（display=Format::htmlchars）；`$flag`∈{locked,overdue} 字面量；`Format::datetime($T[$date_col])` 输出恒为日期格式。老链 source=`$_GET['p']`（`$tasks=$pageNav->paginate($tasks)` 容器继承，:236 `is_numeric` 闸） |
| tickets.tmpl.php 147,152,158,160,161,162,168,175,179,184,198（11） | 同上 `$T[...]` | 同上；另 `strtolower($T['source'])` 有 `array_key_exists($vars['source'], Ticket::getSources())` 枚举校验（class.ticket.php:3709）；`$subject` 经 display() 转义；`Format::htmlchars($dept/$assigned/$T['user__name'])` |
| ticket-print.tmpl.php:267（staff）/ :204（client） | `echo Format::truncate($entry->title,100)` | truncate 不转义，但 thread_entry.title 写入时 `Format::strip_emoticons(Format::sanitize($vars['title'], true))`（safe_html+striptags，class.thread.php:1671）→ 标签注入不可能 = sanitizer 截断 |
| ticket-view.inc.php:1056,1176 / ticket-open.inc.php:410,479 / class.forms.php:5200 | `echo ThreadEntryBody::clean($_POST ? $info[...] : $draft)` textarea | `clean()`=Text 分支 `Format::htmlchars(html_balance(...))` 全转义、Html 分支 safe_html 允许表 → `</textarea>` 突破被消除 |
| department.inc.php:87 | `value="...echo $info['name']"` | 该文件 :27 `$info = Format::htmlchars(($errors && $_POST) ? $_POST : $info, true)` 渲染前统一转义 |
| queue-column.tmpl.php:65 | `sprintf('<option...>', $class::$icon, $class, $desc)` | `$class` 来自 `QueueColumnAnnotation::getAnnotations('Ticket')` 注册表类名、`$desc=$class::getDescription()` 静态文本，零用户输入。**历史 tp 判定为污染错标**（notes 指向合成靶标 `vuln.php:4`，与本行无关——判定漂移） |
| ticket-tasks.inc.php:142 | `echo Format::truncate($task->dept->getName(),40)` | 部门名=管理员配置内容，非攻击者可控 |
| queue-tickets.tmpl.php:262 / mark-as.tmpl.php:39 / release.tmpl.php:71 | `$T['ticket_id']` 数值 / `print $form->getField('comments')->render()` | 后者老链=`cross-file property store 'text'`（text 翻译家族，wontfix 判例：特权域二阶流） |

**+17 新增逐条定性 = 全 fp**：CVI_1017 ×16（laminas Maildir.php:522/543/610/683/894
fwrite/unlink 内部 tempnam 临时文件；pear Mail/mimePart.php:386 fopen+432..590 fwrite
= `encodePartToFile`/`getEncodedDataFromFile` 把邮件部件写入调用方句柄，路径来自
osticket 附件哈希存储，非请求可控）+ CVI_1009 class.util.php:81（`array_map($key,...)`
回调注入——`ListObject::sort($key)` 全部调用点为定值闭包
`function($a){...}`（class.queue.php:1210/1327/2817、team.inc.php:235 等））。

**收尾顺序**：`anchor_baseline --regen`（重写基线 684 行）→ `verdict_migrate`
自愈回迁 → 基线 json 与引擎改动同批 commit。

## 2026-12-16（14:00-15:30 轮）pfsense 实测差分收口：4 丢行终审 + 25 新增逐条 + precise-inheritance 抽验翻案

**pfsense 实测削减终值（task 10359 vs 去重基线 737 键，src/ 前缀归一化）**：737→686 键，
丢 76（74fp + 2 真 tp 能力缺口行）/ 增 25（24fp + 1tp）= **净 -50fp**。
verdict_migrate 回迁 623 + 全库 active 未判定=0；tp 3976→3947 恰为 29 条有据翻案零丢失；行总数前后一致 17554。

### 4 条丢行终审（旧 tp 落在丢行里）

| 行 | 终审 | 源码实锤依据 |
|---|---|---|
| interfaces.inc:5545 (1002) | **fp 翻案** ×2 行 | `file_get_contents($wancfg['adv_dhcp6_config_file_override_path'])`——路径=接口配置字段（DHCP6 覆盖功能的设计输入），内容仅入 dhcp6c 配置不回显；引擎链 `superglobal $_REQUEST via subscript member chain`=键名反推伪链（224 目标族）。km_cron_loop campaign tp 无行级依据（同批已被 audit-20261211 纠错多行），与 3 条源码级 fp 判定一致 |
| voucher.inc:502 (1017) | **fp 翻案** ×1 行 | `fwrite($fd,"$voucher,$value\n")`：$voucher=HMAC 校验预生成券码（受限字符集）、$value=服务端生成；路径=vardb_path+配置树键名 $cpzone（全语料 grep 证伪「请求派生」）+工具输出 $roll。旧 tp notes 写的是 :451（不同物理行） |
| status_ipsec_sad.php:47 (1017) | **tp 维持**（notes 纠漂移）×4 行 | `fwrite($fd,"delete {$_POST['src']}...")` 写入 `popen("/sbin/setkey -c","w")` 命令流零转义=setkey 指令注入（SAD/SPD 篡改）。判 tp=请求直控进命令解释器流（auth.inc:777/GRR 同判例）。**引擎现状属预期非 224 误杀**：Fix 218 后内容实参不构成路径污点（CVI_1017 路径主张本不成立），popen 管道流注入=已记录能力缺口（A3 夹具） |
| uploadconfig.php:48 (1017) | **tp 维持**（notes 纠漂移）×4 行 | `fwrite($fd,$_POST['config'])`→config_install()+reboot——请求直控全系统配置安装。判 tp=请求直控进系统级原语（diag_edit:78 同判例；「不以 installer 语义判 FP」铁律）。能力缺口同上（config_install 非 sink 建模） |

原 notes 漂移形态实锤：status_ipsec_sad/uploadconfig 两键的 tp notes 字面描述的是
diag_edit.php:78（另一文件）——批量判定拷贝污染；voucher tp notes 描述 :451；判定方向可对但依据错，按「修正依据=正常产出」重写。

### +25 新增逐条（Fix 224e 伪 sanitizer 唤醒型增量 = 24fp + 1tp）

| 组 | 判 | 依据 |
|---|---|---|
| filterparser.php:45 | fp | CLI stdin 日志格式化器（`tail filter.log \| filterparser.php`），stdout 非 Web 上下文 |
| ipsec_keepalive.php:71/84/89/93 ×4 | fp | CLI debug echo（g_get('debug') 门内），$conid=config P2 条目；全文无 $_POST（「annotated source $_POST」归因不成立） |
| captiveportal/index.php:114/121 | fp | $bg_src/$logo_src=get_captive_portal_bg/logo()（config 元素名/常量默认值） |
| captiveportal/index.php:129 | fp | $redirurl 双闸：is_URL(...,true) http/https scheme 白名单（util.inc:3770）+ :126 htmlspecialchars——javascript: URI 与属性逃逸均不可达 |
| captiveportal/index.php:133/134/135 | fp | :133 $logouturl 本地构造（伪链 ikev2_retransmit_jitter）；:134 $sessionid=会话库服务端生成；:135 $cpzone=strtolower($_REQUEST['zone']) 但 :58 空配置 return 闸 + config_get_path 字面键匹配（无 .. 归一化，键=XML 元素名安全字符集）→ 注入不可达 |
| captiveportal/index.php:97 (1007) | fp | include 路径固定前后缀 + $cpzone 同 :58 闸（.. 段不可能作为配置键存在）→ LFI 不可达 |
| captiveportal/index.php:151/177 (1013) | fp | Location 目标 host=ourhostname 服务端构造/相对 URL 查询参数位；PHP header CRLF 防护；urlencode 覆盖 |
| openvpn_connect_async.php:49 | fp | 全文无 $_POST（grep 0）；$output=openvpn_get_active_servers()（escapeshellarg 包裹会话标识）；唯一调用方 openvpn.connect_async.sh（CLI 管道） |
| firewall_aliases.php:59/263 | fp | $tab 经 :41 `preg_replace("/\W/","")` 白名单字符集闸 |
| status_openvpn.php:81 | fp | 三重校验闸（is_numeric(vpnid)+username 字符集 preg+is_port）+ 输出 base64_encode 中和 |
| system_routes_edit.php:137 (1002) | fp | $id 双闸 is_numericint（:44 id / :46 dup）→ 路径无遍历（'dup' 键名反推伪链） |
| dyn_dns_status.widget.php:110 (1002) | fp | $filename=conf_path+dyndns config 字段（hostname escapeshellarg） |
| services_dhcpv6_edit.php:224 (1013) | fp | $if 进相对 URL 查询参数位，PHP header CRLF 防护，无开放重定向 |
| vpn_ipsec_phase1.php:1485 | fp | $pconfig['encryption'] 唯一赋值 :110=config 树（非请求）；$keylen 有 is_numericint 闸 |
| ipsec.widget.php:378 | fp | $activetab=$user_settings[...]['default_tab']（用户 widget 设置 config 值；'default_tab' 键名反推伪链） |
| interfaces.inc:3789 (6087) | fp | 无线 sysctl 脚本写入器全变量核查：:3487-3499 均字面量、:3542/:3547/:3552/:3557 均 escapeshellarg——注入不可能。前版 tp 系 221 轮「同 35221 家族」类比继承未做行级转义核查（注：:3801/:3814 家族行同理存疑，移交 precise-inheritance 簇抽验） |
| diag_command.php:48 (1016) | **tp** | `move_uploaded_file($_FILES['ulfile']['tmp_name'], tmp_path."/".$_FILES['ulfile']['name'])`——目标文件名=裸客户端可控（../ 遍历→任意文件写/webshell）。同 diag_edit:78 判例；认证墙/页面自带 root shell 不作 fp 理由 |

### precise-inheritance 抽验翻案（36 行，误继承/判定漂移）

| 键 | 翻案 | 依据 |
|---|---|---|
| status_graph.php:265/266/345 ×15 行 | tp→fp 全键归一 | :68-78 白名单闸：$curif=$_POST['if'] 后逐一比对 $ifdescrs 键（wan/lan/optN/enc0/ovpn<s\|c><vpnid>/ipsecN 系统标识符），未命中 header+exit 硬返回；PHP8 == 无松散绕过。此前 tp 判词「取自请求参数未转义」只看 :67 直流未看闸 |
| voucher.inc:547/548 ×10 行 | 归一 fp | unlink 路径=固定目录+配置键名+工具输出 roll；两侧旧 notes 均漂移（tp 侧 :451 冒名+「$cpzone 请求派生」已证伪；fp 侧 auth.inc/IKEv2 冒名） |
| interfaces.inc:1367/1371 ×8 行 | tp→fp | `file_put_contents(tmp_path/{$gifif}_router...)`：系统 tmp 路径+is_ipaddrv4/v6 内容闸；tp 侧 notes=diag_edit.php:78 冒名 |
| auth.inc:1487 ×2 行 | tp→fp | @ldap_bind 认证绑定调用非 LDAP 过滤串；campaign 批量误标 |

**方法论沉淀**：①「丢行终审」的正确姿势=先看引擎链正身（伪链族 vs 直连 $_POST）再看行级源码——
链正身决定退出产出是否预期（224 伪链族=FP 削减战果；直连流消失=Fix 218 路径/内容分离的预期能力缺口），
行级源码决定 tp/fp（与链正身解耦）。②notes 判定漂移（批量拷贝冒名）三层形态已全部实锤：
跨文件冒名（diag_edit.php:78）、跨行冒名（:451/:5218）、跨语料冒名（vuln.php:4）——
判定方向可能碰巧正确但依据全错，按「修正依据=正常产出」重写。③家族类比继承（「同 X 家族」）
必须补行级证据再落账（interfaces.inc:3789 的 escapeshellarg 全覆盖即反例）。
