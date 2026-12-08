# -*- coding: utf-8 -*-
import json
import os

FRAMEWORK_NAME = 'OpenEMR'
DEPENDENCIES = {'composer': []}


def detect(project_dir, language='php'):
    """检测是否为 OpenEMR 项目（Fix 86, CVE-2026-126489）

    1) composer.json name == openemr/openemr（注意：OpenEMR 自身依赖
       symfony/* 组件，name 判定必须先于依赖判定，否则会被抢注为 symfony）
    2) 目录结构回退：library/sql.inc.php（DB 封装层）+ interface/
    """
    composer_json = os.path.join(project_dir, 'composer.json')
    if os.path.isfile(composer_json):
        try:
            with open(composer_json, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if data.get('name') == 'openemr/openemr':
                return True
        except (json.JSONDecodeError, OSError):
            pass
    return (os.path.isfile(os.path.join(project_dir, 'library', 'sql.inc.php'))
            and os.path.isdir(os.path.join(project_dir, 'interface')))


FILTER_FUNCTIONS = {}
# OpenEMR relies on _base.php standard library filter functions

# 二阶污点源：DB 读封装返回值（library/sql.inc.php @ v8_4_1 实测三读函数）。
# layout_options 等 admin 可编辑表经 sqlFetchArray/sqlQuery/sqlGetAssoc
# 读回后拼入 SQL（CVE-2026-126489 列名位注入）。
# Fix 144a (CVE-2026-124463): QueryUtils OO 读族（src/Common/Database/
# QueryUtils.php @ v8_2_0）同语义——返回值均为 DB 存量数据，fetchArrayFromResultSet
# 体内是 $resultSet->FetchRow()，与 sql.inc.php 全局函数无路径相通，需独立注册。
CONTROLLED_SOURCES = [
    'sqlFetchArray(',
    'sqlQuery(',
    'sqlGetAssoc(',
    'QueryUtils::fetchArrayFromResultSet(',
    'self::fetchArrayFromResultSet(',
    'QueryUtils::fetchRecords(',
    'QueryUtils::fetchRecordsNoLog(',
    'QueryUtils::fetchTableColumn(',
    'QueryUtils::fetchTableColumnAssoc(',
    'QueryUtils::fetchSingleValue(',
]

EXTRA_SINKS = [
    # Fix 106 (CVE-2026-126482): sqlQuery first arg (SQL text) accepts
    # only ONE bound param — SLEOB::slInvoiceNumber interpolated $pid
    # (uploaded 835 CLP01) into the query string.
    ("sqlQuery(", [1006]),
    ("sqlStatement(", [1006]),
    ("sqlStatementNoLog(", [1006]),
    ("sqlInsert(", [1006]),
    # Fix 111 (CVE-2026-126480): QueryUtils static wrapper family — same
    # semantics as the library/sql.inc.php wrappers (arg0 = query TEXT,
    # remaining args = bound params, not interpolable). Used by the Zend
    # modules (CcrTable::insertApprovedData builds "UPDATE patient_data
    # SET $fields" from request parameter NAMES).
    ("QueryUtils::sqlStatementThrowException(", [1006]),
    # Fix 115c (CVE-2026-126478): fetchRecords is the read-side sibling —
    # arg0 is the caller-built query text (arg1 bound params are safe).
    # Syndromicsurveillance module: form_icd_codes[] POST array imploded
    # into an unquoted numeric IN() clause, executed via fetchRecords.
    ("QueryUtils::fetchRecords(", [1006]),
    # Fix 113b (CVE-2026-126480 focused sweep): CDR-engine wrappers in
    # library/sql.inc.php (v8_4_1 :177/:313) are pure delegations to the
    # sqlStatement/sqlQuery family.  Before this, taint chains ended ON THE
    # WRAPPER BODY (sql.inc.php:185/:187/:321 rows) because callers of the
    # CdrEngine names were not sink lines.  Registering them moves the
    # verdict to each caller's own line (Fix 113 doctrine); their bodies
    # are demoted via _SQL_WRAPPER_FUNC_NAMES.
    ("sqlStatementCdrEngine(", [1006]),
    ("sqlQueryCdrEngine(", [1006]),
]

# Fix 108 (CVE-2026-126482): OpenEMR 官方输出转义助手（library/htmlspecialchars.inc.php
# v8_4_1 实测，全部为 htmlspecialchars/json_encode 包装）注册为 XSS repair。
# 只收编码函数，不收 xl()（裸翻译不转义）与渲染器（generate_display_field 等回显
# 型助手不属于公认编码函数）。
FILTER_FUNCTIONS = {
    # Fix 115d (CVE-2026-126478): escape_limit / CommonPlugin::escapeLimit
    # is `(int)` cast (library/formdata.inc.php:43 @ v8_2_0) — a genuine
    # numeric sanitizer for LIMIT fragments.  Registered for SQL-family
    # svids only.
    "escapeLimit": [1005, 1006],
    "escape_limit": [1005, 1006],
    "text": [1000, 10001, 10002],          # htmlspecialchars(ENT_NOQUOTES)
    "attr": [1000, 10001, 10002],          # htmlspecialchars(ENT_QUOTES)
    "attr_js": [1000, 10001, 10002],       # attr(json_encode(x))
    "js_escape": [1000, 10001, 10002],     # json_encode(x)
    "json_sanitize": [1000, 10001, 10002], # json 往返规范化（library/sanitize.inc.php）
    "xlt": [1000, 10001, 10002],           # text(xl(x))
    "xla": [1000, 10001, 10002],           # attr(xl(x))
    "xlj": [1000, 10001, 10002],           # js_escape(xl(x))
    # Fix 113c (CVE-2026-126480 focused sweep): OpenEMR SQL 防御函数族
    # （library/formdata.inc.php @ v8_4_1 实测）注册为 SQLi repair。
    # 只收【全上下文安全】的消毒器：schema/枚举白名单类。值位置编码器
    # add_escape_custom（mysqli_real_escape_string 包装）刻意不收——
    # ippf_issues/patient.inc 两个历史 TP 恰是它被误用在标识符/无引号
    # 位置（blanket 注册会杀真漏洞，CVE repro 门 2026-11-18 实证回归）；
    # 正确的值位置建模=上下文条件 repair（引号内才生效），属后续引擎
    # 资产。process_cols_escape（纯 explode 拆分）也不收。
    "escape_sql_column_name": [1006],      # DB 列名 schema 白名单 + 反引号包裹
    "escape_table_name": [1006],           # QueryUtils::escapeTableName（表名白名单）
    # Fix 144a/144c (CVE-2026-124463): OO 原名注册——escape_table_name 全局
    # 包装之外，QueryUtils 内部与第三方调用方直接走 self::/QueryUtils::
    # 静态形态（listTableFields 等）；体内 SHOW TABLES 白名单读
    # fetchArrayFromResultSet（Fix 144a 二阶源）曾把 def 摘要染成 source
    # 毒化全部调用方（task 7202 46 行 SQLi FP），144c 摘要通道接入本表
    # 后双保险。
    "escapeTableName": [1006],
    "QueryUtils.escapeTableName": [1006],
    "escape_identifier": [1006],           # 白名单/正则标识符消毒
    "escape_sort_order": [1006],           # asc/desc 白名单
    # clinical_rules.php:3091 — 内部自构引号上下文（'...') 内包 add_escape_custom，
    # intervalValue 收窄为 (int)，返回值对 1006 安全（防御 builder，非攻击面）
    "sql_interval_string": [1006],
}


# ---------------------------------------------------------------------------
# Same-vuln multi-advisory adjudication — OpenEMR "before 8.5.0" batch (2026-12-07)
# Secondary adjudication (precedents: CVE-2026-124450 3cbb5f0d / CVE-2026-124446
# 5e49f273 / 124457 20472ad8; the per-case expectation comments that used to live in
# ci_cases/run_cve_regressions.py were removed with that runner on 2026-12-07, so the
# block lives here next to the sink/repair registrations it re-proofs).
# Zero engine change, ci_cases expectations unchanged.
#
# Proof run: real v8_2_0 sparse tree (/tmp/cve-2026-124450/oe-sparse @ 6125a2f, 1384 php,
# composer.json marker at scan root) focused scan task 9868 @ HEAD 05157163 / lphply 2.2.13
# (PYTHONHASHSEED=0 --no-cache, 656 rows, parse coverage 1395/1403).  Every family row
# below re-appeared on task 9868 at HEAD; the already-closed sibling numbers are appended
# to the same rows (linked_cve comma append).
#
#   CVE-2026-126430  "SQL Injection via CCR revandapprove Field Names"
#     ≡ CVE-2026-126480 (Fix 111/113b).  CcrController::revandapproveAction -> raw POST to
#     CcrTable::insertApprovedData :299 foreach($data as $key=>$val) -> substr($key) column
#     name -> :365 "UPDATE patient_data SET $patient_data_fields WHERE pid=?" -> :366
#     QueryUtils::sqlStatementThrowException  [row 26091];  identical construction in the
#     Carecoordination module (CarecoordinationTable :1389 -> :1937 -> :1938)  [row 26089].
#   CVE-2026-126460  "Persistent SQL Injection via ERA File Reprocessing"
#     ≡ CVE-2026-126482 (Fix 106/108).  SLEOB::slInvoiceNumber :28 preg_split of the uploaded
#     X12 835 CLP01 -> $pid interpolated :41 sqlQuery("... pid = '$pid' AND encounter = ?")
#     [row 22567];  upload leg era_payments.php rename($tmp_name,$erafullname)  [row 22515 —
#     v8_2_0 line :170; the pre-8.2 tree carried it at :158 as move_uploaded_file].
#   CVE-2026-126463  "SQL Injection via billing parser, reports, Zend modules" (aggregate)
#     V1 = the 126460/126482 ERA CLP01 rows above;  V2 = NEW injection point
#     interface/reports/ippf_statistics.php :47 $_POST['form_facility'] -> :1456
#     "AND fe.facility_id = '$form_facility'" -> :1461 sqlStatement($query,$sqlBindArray)
#     [row 26189; sibling :1289 binds '?'];  V3 = CVE-2026-126478 (Fix 115c)
#     SyndromicsurveillanceTable form_icd_codes[] implode -> fetchRecords :147/:153
#     [rows 26092/26093];  V4/V5 = the 126430/126480 Ccr + Carecoordination rows above.
#   CVE-2026-126488  "SQL Injection via OnsiteDocument.Query _BitwiseAnd"
#     ≡ CVE-2026-124444 (Fix 157b-k/158a-b).  foreach(array_keys($_REQUEST)) assigns
#     RequestUtil::Get onto Criteria properties; Criteria::Prepare :269-271 _BitwiseAnd emits
#     $this->Escape($val) UNQUOTED -> QueryBuilder -> MySQLi.php:109 mysqli_query  [row 22702].
#   CVE-2026-126465  "SQL Injection via OnsiteActivityView _BitwiseAnd Criteria"
#     sibling controller of 126488: OnsiteActivityViewController::Query :67 same loop, same
#     Criteria::_BitwiseAnd leg, same sink MySQLi.php:109 (one row per sink/cvi, shared).
#     Isolated proof: mini /tmp/cve-2026-126463/mini126465 (OnsiteActivityViewController +
#     Phreeze only) flags MySQLi.php:109 cvi1006 (ci db row 22718) — no OnsiteDocument in graph.
#
# linked_cve after adjudication (readback mark126463.py DRY, VERIFY_OK):
#   126463 n=12 (9868: 22515 22567 26089 26091 26092 26093 26189 + old 15728 15729 15733 15870 15871)
#   126430 n=3 (26091 26089 + 15733)   126460 n=4 (22567 22515 + 15728 15729)
#   126488 n=3 / 126465 n=3 (22702 + 22678 22682)   126480 n=2  126482 n=4  126478 n=4  124444 n=3
#
# NOT covered by this batch (second-order, 0 rows on task 9868 → separate five-step targets,
# not adjudicated here):  CVE-2026-126431 (Carecoordination savedata -> fetchFormValues IN
# clause, EncounterccdadispatchTable :3645/:3689) and CVE-2026-126492 (ajax/addlistitem
# option_id -> dynamic_finder.php :458).  Both need a stored-identifier second-order source,
# which is a different primitive from the request->SQL-structure chains re-proven above.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Second-order adjudication — OpenEMR "before 8.5.0" batch, part 2 (2026-12-08)
# The two stored-identifier targets left open by the block above.  Zero engine change in
# Kunlun-M: both GT sinks are reached through the registered second-order source
# (`source function 'sqlFetchArray'` / `'fetchRecords'`, Fix 144a family); the only change
# that made them reachable was parser coverage (Lphply 2.2.14-2.2.16, KM requirements
# 8fc7ce7e / ee804d01 / d04a4b40) — the v8_2_0 sparse tree parses 1403/1403 with 0 errors.
#
# Proof run: real v8_2_0 sparse tree (/tmp/cve-2026-124450/oe-sparse @ 6125a2f, 1384 php before
# src/Events was added to the sparse set, composer.json marker at scan root) full scan task 9873
# @ HEAD d04a4b40 / lphply 2.2.16 (PYTHONHASHSEED=0 --no-cache, 668 rows, 00:07-02:13 CST);
# osticket anchor 719/719 exact (task 9874) on the same parser.
#
#   CVE-2026-126431  "second-order SQL injection via Carecoordination CCDA mapper" (GHSA-8rgh-38j4-6pxf 7.6)
#     SetupController::savedataAction $request->getPost('tosave') -> SetupTable::insertMaster/insertChild
#     stores the field identifier in ccda_field_mapping.ccda_field (bound) -> EncounterccdadispatchTable::
#     fetchFields :3538-3543 (select ... ccda_field_mapping) -> fetchFormValues type-1 :3641 `"select " .
#     $formTables_details[3]` -> :3645 QueryUtils::fetchRecords  [row 26309];  type-3 :3680 explode ->
#     implode(array_map(fn($v) => "'$v'", ...)) -> IN ({$fields_str}) -> :3689 fetchRecords  [row 26310].
#     Mini proof task 9870 (/tmp/cve-2026-126431/mini, lphply 2.2.15) rows 26301/26302.  Fix 8.5.0 allowlists
#     the field identifiers.  Same file, NOT the advisory vector: :3500 getAge($pid,$row['begdate']) ->
#     "DATEDIFF('$date',DOB)/365.25" [row 26308, tp of another second-order path, unlinked];
#     9 rows :2007/:2046/:2128/:2244/:3072/:4260/:4627/:4687/:4764 [26303-26307, 26311-26314] = fp
#     (`framework source member '$request.getQuery' (Fix 169e)` through $this->encounterFilterList ->
#     implode(",", array_map(intval(...), ...)) into $wherCon; list is int-cast at :4896/:138 — only
#     integers can reach the SQL structure position.  Precision debt: array_map(intval(...), $list)
#     first-class callable is not modelled as a sanitizer.)
#   CVE-2026-126492  "second-order SQL injection via addlistitem option_id" (GHSA-hrf6-qx6w-vgh9 7.1)
#     library/ajax/addlistitem.php :43 $option_id = trim($_GET['newitem_abbr']) -> :70-71 INSERT INTO
#     list_options (bound; list_id 'recent_patient_columns' via $_GET['listid']) -> dynamic_finder.php rp()
#     :397-401 sqlStatement/sqlFetchArray -> :425 $col_name = $v['option_id'] -> :452 $pd_sql .= $col_name
#     -> :455 " FROM patient_data WHERE pid = ?" -> :458 sqlQuery  [row 26072].  Fix 8.5.0:
#     src/Services/PatientFinder/PatientFinderColumnList::isValidColumnId() strict in_array against a
#     column registry (master's dynamic_finder.php no longer concatenates option_id).
#     Neighbour file dynamic_finder_ajax.php (CVE-2026-126443, CWE-862 missing ACL on sColumns — logic
#     closure, not a taint target): rows :233/:239/:260 [26073-26075] = fp — every direct use of a
#     $_GET['sColumns'] element passes escape_sql_column_name (FILTER_FUNCTIONS above); the flagged leg is
#     :205 PatientFinderFilterEvent(new BoundFilter(), $aColumns, ...) -> :207-208 getFilterClause(), and
#     BoundFilter::$filterClause stays "1" because no 'patientFinder.customFilter' listener exists in the
#     v8_2_0 tree (receiver passthrough inferred taint through the event object).
#
# linked_cve after adjudication (mark126431.py / mark126492.py --apply, READBACK):
#   126431 n=4 tp (9870: 26301 26302; 9873: 26309 26310)   126492 n=1 tp (9873: 26072)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Adjudication — CVE-2026-126428 "RCE via Stored ERA Upload and Background Services"
# (GHSA-r6wm-8m2j-c3q9, CVSS 7.7, CWE-434, OpenEMR < 8.5.0) — 2026-12-08
# Zero engine change.  Same upload leg as the 126460/126482 entry of the first block
# (era_payments.php rename($tmp_name,$erafullname) :170), re-proven at HEAD 8d3d1f7c:
#
#   interface/billing/era_payments.php :55 `$eraname = ''` -> :144 ParseERA::parseERA returns an
#   error string for a malformed 835 (the callback never runs, $eraname stays empty) -> :156
#   `$erafullname = "$eraDir/$eraname.edi"` -> :170 rename($tmp_name, $erafullname) stores the
#   raw upload as sites/default/documents/era/.edi — a plain file inside the project tree; PHP
#   ignores the extension.  :160-:161 `$pending_era_temp = "$eraDir/.pending_$eraname.edi";
#   rename(...)` is the "file already exists" branch of the same statement (the second upload
#   lands as .pending_.edi).  Both rows are the CWE-434 finding carried by the 1017 sink family
#   (uploaded tmp_name source, "file content is attacker-controlled"); CVI 1016 does not fire
#   because OpenEMR moves the upload with rename(), not move_uploaded_file.  Fix 8.5.0:
#   EraFilenameValidator::resolveWithinDirectory returns null for the empty name ->
#   "Invalid ERA file name" -> no rename.
#
#   RCE leg NOT modelled (beyond model, documented — not a rider engine change):
#   BackgroundServiceRunner::executeService :515 `$requireOnce = $service['require_once']`
#   <- getServices :355/:364 QueryUtils::fetchRecordsNoLog('SELECT * FROM background_services ...')
#   (a registered second-order source above) -> :518 SafeIncludeResolver::resolve($projectDir,
#   ltrim($requireOnce, '/')) -> :526 require_once($resolvedPath).  The sink IS a candidate
#   (KM_DBG_SINKS) and parameters_back returns code=1 for the :526 argument via the
#   fetchRecordsNoLog return (workspace/9901 pkz), but scanner._import_gate (Fix 73b/73c)
#   admits include/require constructs only for direct request origins (superglobal /
#   framework source with path evidence); a DB-registry include carries neither.  A
#   DB-registry include is a cross-process second injection that needs an external
#   database-write primitive (GHSA: "requires a write-capable SQL injection"; no in-app
#   request path writes background_services), and the vendor fix leaves the registry
#   include by design.  Admitting second-order DB origins at import sinks is a
#   language-level gate change (every `include $row[...]`), so it is a separate campaign.
#   0 rows on BackgroundServiceRunner.php in every proof scan.
#
# Proof (HEAD 8d3d1f7c / lphply 2.2.16, PYTHONHASHSEED=0 --no-cache, KM_DISABLE_AI_TRIAGE=1):
#   focused real-tree subset /tmp/cve-2026-126428/focus (28 php: v8_2_0 era_payments.php md5
#   b58ed9d9 + src/Billing + src/Common/Database + library/sql.inc.php + raw v8_2_0
#   BackgroundServiceRunner.php md5 859558c2, composer.json marker at root) task 9901:
#     29451 :170 tp, linked CVE-2026-126428 (GT — the advisory's storage statement)
#     29450 :161 tp, unlinked (sibling storage point; the reason cites the :47 file-scope
#           $_POST['pending_era_temp'] leg that :160 overrides before use = precision debt on
#           the reason, verdict correct)
#     29452 ParseERA.php:91 fp (parsing the upload is the intended read; the same line is tp on
#           the full tree through the 124457 sl_eob_process read arm, row 22565)
#     29453 SLEOB.php:41 tp (126460/126482 CLP01 chain, same as row 22567 on the full tree)
#     29454 QueryUtils.php:431 fp (querySingleRow wrapper-body duplicate of 29453; Fix 113
#           doctrine keeps the verdict on the caller line)
#   Isolated minis carry the same verdicts: task 9899/9900 (29448 :170 tp linked, 29447 :161 tp,
#   29449 ParseERA:91 fp) and task 9898 (29446 :161 tp).  Previous-campaign rows comma-appended:
#   22515 (full tree task 9873, :170) += CVE-2026-126428; 22514 (:161) tp.
#
# linked_cve after adjudication (mark126428.py --apply, READBACK): 126428 n=3 tp
#   (22515 full tree, 29451 focus 9901, 29448 mini 9900).
# ---------------------------------------------------------------------------
