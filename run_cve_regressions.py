#!/usr/bin/env python3
"""CVE mini-repro regression gate — structural fix item #3 (2026-11).

Six CVE campaigns kept rediscovering the same engine blind spots because
each fix's minimal repro lived in /tmp and vanished. This gate freezes
those repros under cve_regressions/ (repo root, deliberately OUTSIDE
ci_cases) with their EXPECTED findings and asserts them after every engine
change — an accident becomes an invariant.

Usage (from the Kunlun-M repo root, venv active):
    python3 run_cve_regressions.py

Each case declares: file → expected (rule, count) pairs. A scan of the
whole cve_regressions dir runs once; results are read back from the DB by
scan_task_id (CLI tail tables are cumulative and unusable for this).

Adding a case: copy the minimized repro here, scan once manually, record
the expected rows below, commit both. NEVER weaken an expectation to make
a failing engine pass — investigate instead.
"""
import os
import glob
from collections import defaultdict
from pathlib import Path
import subprocess
import sys

# 2026-12-07: the CVE repro suite lives at the repo root, NOT under ci_cases.
# ci_cases must stay the FIXED smoke target (a handful of fixture files that
# only change when the fixture contract changes); folding a growing corpus
# into it made the push gate grow by one corpus per CVE battle and turned a
# 4-second CI into ~11 minutes.  This suite is a separate, growing gate: run
# it for engine changes and before a CVE campaign closes, not from ci_scan.
REPO = os.path.dirname(os.path.abspath(__file__))
CASES_DIR = os.path.join(REPO, 'cve_regressions')

# 文件名对应最低命中数；指定相对路径时也可直接锁定应命中的行号。
EXPECTATIONS = {
    # Fix 55: top-level (file-scope) calls must produce cg edges so the
    # callee escapes the dead-code gate. Was 0 rows before Fix 55.
    'CVE-2026-121429_top_level_cg.php': {'1011': 1},
    # Fix 67: symfony 1.x form proxy — $form->bind($request->getParameter(...))
    # taints the form object; $form['x']->getValue() reads are sources.
    'CVE-2020-7246_sf1_form_unlink.php': {'1017': 1},
    # Fix 68: Java deserialization chain — request.getInputStream() → new
    # ObjectInputStream(...) → readObject(); and IIOP SkeletonStrategy
    # .readParams before auth (CVE-2026-15564, WildFly EjbCorbaServant).
    'CVE-2026-15564_iiop_readparams.java': {'6035': 1},
    # Fix 69: WP posts_where filter SQLi — $_REQUEST → WP_Query param →
    # $wp_query->get() source → $wpdb->esc_like() concat (CVE-2026-114189).
    'CVE-2026-114189_wp_posts_where.php': {'1006': 1},
    # Fix 70: sprintf SQL-literal-concat sentinel — craft.search term value
    # interpolated unescaped into '%s' (CVE-2026-115934 Craft CMS).
    'CVE-2026-115934_craft_sprintf_sql.php': {'1006': 1},
    # Fix 71: PDO generic DB layer — $_GET['id'] interpolated into
    # $dbh->query("... id=$id") (CVE-2026-93997 SourceCodester Drug
    # Recommendation System /Admin/edit_symptom.php). Safe contrast in the
    # same file (prepare+bound execute) must NOT fire.
    'CVE-2026-93997_pdo_query_sqli.php': {'1005': 1},
    # CVE-2026-36236 (SourceCodester Engineers Online Portal v1.0,
    # update_password.php): $_POST['new_password'] interpolated into a
    # double-quoted mysqli_query UPDATE — native superglobal→interp→sink
    # chain, no engine fix needed; regression guard for the native path.
    # Safe contrast (mysqli_prepare+bind) must NOT fire.
    'CVE-2026-36236_post_interp_sqli.php': {'1006': 1},
    # Fix 84 (CVE-2026-30530 SourceCodester Online Food Ordering System):
    # foreach($_POST) → $data column list → $this->query(INSERT/UPDATE) —
    # a METHOD-BODY generic-DB call on a SQLite3 subclass.  Fix 71e's
    # file-scope-only probe gate missed every in-function call; now the
    # probe binds when the args' bounded backward dfg walk reaches a
    # superglobal inside the function.  Entry-param wrapper contrast
    # (run_raw_sql84) must NOT fire.
    'CVE-2026-30530_sqlite3_method_sqli.php': {'1005': 1},
    # Fix 73: PHP include/require language-construct sinks (SuiteCRM,
    # CVE-2026-71550) — $_REQUEST['aow_action'] concat → require_once
    # dynamic file inclusion.  Both the custom/ and modules/ branches.
    'CVE-2026-71550_aow_require_once.php': {'1007': 2},
    # Fix 120 + CVE-2026-111215 (Netgate pfSense CE <=2.9.0 wireless parent
    # iface command injection): $_POST['if'] → $clone array write-back →
    # param → interface_get_wireless_base passthrough → {$baseif} interp →
    # exec.  The .inc library file also regression-guards Fix 120 (.inc
    # discovery: php set + PHP-open-tag content sniff).
    'CVE-2026-111215_interfaces.inc': {'1011': 1},
    # Fix 123/124/125 (CVE-2026-111217 pfSense CARP VHID command injection,
    # CVSS 8.6): $_POST[vhid] → saveVIP → config_set_path("virtualip/vip/0")
    # → config_get_path('virtualip/vip') → get_configured_vip_detail →
    # get_configured_vip → {$vhid} interp → exec.  Regression-guards the
    # config store→load bridge (Fix 123), corpus-wide return-value DFG
    # propagation (Fix 124a/b/c), the summary graph-evidence override
    # (Fix 125/125b: a safe/literal callee summary must not kill taint
    # entering the call op through bridge/binding dfg edges) and the
    # source-summary precedence over caller deps (Fix 125c).
    'CVE-2026-111217_carp_vhid_configbridge.php': {'1011': 1},
    # CVE-2026-111214 (pfSense SA-26_23, CVSS 8.6): QinQ parent-interface
    # command injection. $_POST['if'] stored unvalidated into the QinQ entry
    # (edit:136), surfaced as vlanif via vlan_interface(), interpolated into
    # ifconfig exec() directly at member-edit time (edit:212, 'via
    # subscript') and after config store->load on the delete path
    # (interfaces_qinq.php:70, 'via member chain'). Native detection on the
    # Fix 123/124 config bridge — zero engine change; task6720 rows
    # 16707/16708 are the full-corpus evidence.
    'CVE-2026-111214_qinq_parent_if.php': {'1011': 2},
    # Fix 141a/b/c (CVE-2026-111216 pfSense, CVSS 8.6): gateway Monitor-IP
    # OS command injection.  141a: $GLOBALS['k'] cross-function unification
    # (GatewaysCache write->read hop); 141b: nested-conditional terminator
    # must dominate the guard body (inner else-continue only kills one
    # path); 141c: whitelist-guard veto needs a soundness re-trace — the
    # !is_ipaddrv6($gwifip) guard whitelists only the sibling ['gwifip']
    # member, not the tainted ['monitor'] member riding the same array.
    # Chain: $_POST[monitor] -> save_gateway -> config tree -> GatewaysCache
    # -> setup_gateways_monitor -> start_dpinger -> mwexec string -> body
    # exec (util.inc:2880 shapes @347/@351; debug-echo @337).
    # Isolated in its own pfsense-gwmon/ subdir (Fix 122 discipline): the
    # byte-faithful helpers (config_get_path/array_get_path family) share
    # names with the 111214/111217 repros in php-generic/, and co-scanning
    # duplicate same-name defs flips the verdict layer (graph reachability
    # proven intact on workspace/7037; real PHP fatals on redeclare, so
    # the clash is a distillation artifact — isolation mirrors production).
    'CVE-2026-111216_gateway_monitor_globals.php': {'1000': 1, '1011': 2},
    # Fix 72: config-file source chain (Siemens meta-iot2050,
    # CVE-2026-109830) — json.load → getConfig summary → getter summary →
    # subprocess.call("... " + initMode, shell=True). Safe contrast
    # (argument-list reboot, no config input) must NOT fire.
    'board-bootup-conf.py': {'7000': 1},
    # Engine array-writeback fix (getSuggestion array item write-back):
    # taint must survive through array store → return → consumer.
    'CVE-2026-62007_array_writeback.php': {'1000': 1},
    # Fix 59: Slim route closures are framework dispatch entries (ast
    # in-edge), NOT dead code; $request->getQueryParams() is a source.
    # Blind before Fix 59 (dead-code gate + no slim framework config).
    'Fix59_slim_route_closure.php': {'1011': 1},
    # Fix 74: a repair verdict on ONE concat operand must not kill the
    # whole trace — dirname(__DIR__,2) judged repair, sprintf($iso) side
    # never visited.  $_SERVER['HTTP_ACCEPT_LANGUAGE'] → sprintf →
    # require (CVE-2026-41228, froxlor 2.3.5 Language.php RFI).
    'CVE-2026-41228_lang_accept_require.php': {'1007': 1},
    # Fix 75/76/76b/77 chain: php://input literal source → ApiParameter
    # ctor $this->prop store → getParam read bridge → new-site ctor arg →
    # file_put_contents path-literal-.php content traced (CVE-2026-41229,
    # froxlor API writes lib/userdata.inc.php).  3-file repro in
    # php-generic/ (helpers renamed to avoid bare-callee hijack).
    'CVE-2026-41229_froxlor_mysqlserver.php': {'1017': 1},
    # Fix 78 chain (CVE-2026-41478 Saltcorn sync.js): req.body →
    # ObjectPattern destructure → closure capture → for-of
    # ArrayPattern over Object.entries → helper call arg → param →
    # template literal → db.query.  Three GT sinks (L53/L80/L173).
    'sync.js': {'3104': 3},
    # Fix 139 (CVE-2026-128347 ExcelJS stream WorkbookWriter): req.body →
    # object-literal property value → wb.addImage({filename}) where
    # wb = new ExcelJS.stream.xlsx.WorkbookWriter() embeds the local file
    # at options.filename into xl/media (arbitrary file read, GHSA-
    # f9m8-8qmf-qq29).  Two engine parts: JS typed-receiver candidate
    # (wb.addImage → WorkbookWriter.addImage, traversal-REJECTING
    # non-streaming ExcelJS.Workbook never binds) + object-literal
    # ast[arg] children (every property value reaches the call).
    'stream_export.js': {'3101': 1},
    # Fix 79 (CVE-2026-32613 Spinnaker echo SpEL RCE): user-authored
    # pipeline expectedArtifacts (TYPE-qualified source
    # Pipeline.getExpectedArtifacts) → null-check weak re-assign →
    # enhanced-for loop var → ExpressionTransform.transformMap →
    # parser.parseExpression under unrestricted StandardEvaluationContext.
    'ExpressionTransform.java': {'6012': 1},
    # Fix 133 (CVE-2026-123551 OpenAM Liberty ID-FF unvalidated forward):
    # request.getParameter("RelayState") → lrURL → FSUtils.forwardRequest →
    # same-container check → newUrl.substring(index) receiver flow →
    # request.getRequestDispatcher(resource) internal forward that skips
    # REQUEST-only security filters. Three-part fix: 133a String.* typed
    # receiver passthrough + typed-lookup-before-fullname ordering,
    # 133b reaching-def receiver edge (was first-match decl node = dead end),
    # 133c file-scoped declared-type fallback index (use nodes carry no
    # java_type), 133d immutable-receiver guard on fluent back-flow (String
    # substring back-edge poisoned every later read of the receiver).
    # 6006: new URL(newUrl) SSRF arm; 6015: sendRedirect + forward sinks.
    'FSUtils.java': {'6006': 1, '6015': 2},
    # Fix 136 (CVE-2026-45049 OpenAM CDCServlet CDSSO open redirect):
    # request.getParameter/goto + token cookie → redirectURL (StringBuilder
    # append chain) → redirectURL.toString() arg at request.getRequest
    # Dispatcher(L644) / response.sendRedirect(L677).  A same-name
    # all-literal user toString() def (HijackToStringSource.java) used to
    # stamp 'safe' onto the language-less external 'toString' placeholder
    # hub via _propagate_same_name_summaries; the scanner's operator-arg
    # path (_deep_trace_args → _is_safe_function_call) vetoed both args
    # before PB ever ran — full-corpus scans read 0 CDC rows while a
    # 2-file mini (no same-name safe def) detected them natively
    # (pre-fix hijack repro: 1 row; post-fix: 3).  Fix 136 extends the
    # Fix 102a external-hub safe-veto to java (hub language inferred
    # from call sites).  6006: TokenRestrictionResolver agent-arg arm.
    'CDCServlet.java': {'6015': 2},
    'TokenRestrictionResolver.java': {'6006': 1},
    # Fix 135 (CVE-2026-90436 Apache Axis 1.x SOAP fault exceptionName):
    # inbound SOAP <Fault><detail><exceptionName> string reaches the Axis
    # deserialization Callback (org.apache.axis.encoding.Callback.setValue
    # — SAX hands the implementer parsed inbound-XML element content,
    # pre-authentication during service dispatch) → (String) cast →
    # faultClassName → ClassUtils.forName → Class.forName(name, true,
    # loader) static-init RCE; getConstructor(String).newInstance completes
    # the reflective-instantiation family.  135a Callback interface entry
    # params as java sources; 135b CVI_6018 qualified wrapper sink names
    # (ClassUtils.forName / Class.newInstance / Constructor.newInstance);
    # 135c java typed-receiver sink candidate resolution.
    # SOAPFaultDetailsBuilder.java: call-site row (setValue param → forName);
    # ClassUtils.java: wrapper-interior row (param → Class.forName body).
    'SOAPFaultDetailsBuilder.java': {'6018': 1},
    'ClassUtils.java': {'6018': 1},
    # Fix 137 (CVE-2026-83542 Apache OFBiz <24.09.08 unauth RCE, CVSS 9.8):
    # anonymous JSON request → context.putAll(request.getParameterMap())
    # → context.get("mainDecoratorLocation") (Fix 137b java Map put/putAll
    # write-back edges + Fix 137h container-READ propagation through the
    # bodyless Map.get hub) → ScreenFactory.renderReferencedScreen →
    # FlexibleLocation.resolveLocation → 137g interface dispatch
    # (LocationResolver crg implements fan-out) → ClasspathLocationResolver
    # stripLocationType → UtilURL.fromResource → fromFilename → new File
    # (CVI 6004) — the corpus-faithful sink line UtilURL.java:132.
    # 137a kills the JS-DOM-source false root on java `location`
    # identifiers; 137d reference-semantics arg write-back; 137f
    # receiver-relative this.X hub-hijack bypass (23 same-name
    # getLocation methods in ModelScreenWidget).  Case tree mirrors the
    # corpus directory layout (framework/ before org/ is load-bearing for
    # stub creation order — documented order-dependence debt).
    # UtilXml rows (6044×2 stream params, 6007 XXE) are type-source rows
    # frozen from the same scan (task 6907).
    'UtilURL.java': {'6004': 1},
    'UtilXml.java': {'6044': 2, '6007': 1},
    # Fix 153 (CVE-2026-82910/82912/82960/85627 Apache OFBiz 24.09 SSTI /
    # EL-injection family, one bulletin four CVEs): CVI_6073 gains the OFBiz
    # template-eval boundaries — FlexibleStringExpander.expandString (static
    # form, arg0 IS the FTL template), MacroScreenRenderer.executeMacro
    # (arg1 macroString), GroovyUtil.eval (arg0), FreeMarkerWorker.render
    # TemplateFromString/renderTemplate; instance-form ``fse.expandString(
    # context)`` is guarded out (arg0 is the context Map there, template
    # lives in the receiver).  Fix 153b adds DataResourceWorker.getDataResource
    # Text as a builtin source producer (second-order DB store read back and
    # evaluated as FTL, 85627).  Repro ofbiz2409/ = 14 byte-faithful
    # 24.09.07 files + synthetic OfbizSstiEntry wiring the four runtime
    # entries; proof task 7586 (30 rows):
    #   82912 GT EmailServices :540/:599/:616 — sendMailFromScreen expands
    #     bodyText/subject (request.getParameter via Send Per Email form,
    #     no permission check pre-PR1706) as FTL, fix removes the expand
    #     calls (PR1706/1713);
    #   82960 GT ModelFormField :937 useWhen -> GroovyUtil.eval + siblings
    #     :4857 (CheckField.shouldUse) / :4885 (shouldIgnore ignore-when) —
    #     widget use-when/ignore-when ${param} interpolated INTO the Groovy
    #     source, fix PR1789 removes the interpolation;
    #   82910 GT MacroScreenRenderer :356 renderLink linkUrl/text/param
    #     values appended unescaped between quotes into the FTL macro
    #     string, fix PR1711/1715 escapeFtlSingleQuoted + 19 TP-shape
    #     siblings (same executeMacro unquoted-append shape across the
    #     render* methods; :136 escapes the String branch but appends raw
    #     non-String values);
    #   85627 GT DataResourceWorker :911 renderDataResourceAsText evaluates
    #     the *_OBJECT DataResource text as FTL (updateLayoutImage stored,
    #     no perm check), fix PR1857 FTL_ALLOWED_SOURCE_TYPES allow-list.
    # Documented over-approximation (NOT linked, counted per the 69142
    # convention): FlexibleStringExpander.java :125/:143 static-delegation
    # rows + MacroScreenRenderer.java :143 getEnvironment renderTemplate
    # row fire on the arg1-context channel (template arg itself is a
    # constant) — the taint they carry is the 137c passthrough context,
    # harmless but same-sink-shape.  FSE basename is shared with the old
    # ofbiz/ Fix 137 case: merged count 4 = 2 (ofbiz/, measured task 7587,
    # UtilURL/UtilXml expectations there unaffected) + 2 (ofbiz2409/).
    'MacroScreenRenderer.java': {'6073': 21},
    'EmailServices.java': {'6073': 3},
    'ModelFormField.java': {'6073': 3},
    'DataResourceWorker.java': {'6073': 1},
    'FlexibleStringExpander.java': {'6073': 2 + 2},  # 2 ofbiz2409/ (Fix 153) + 2 ofbiz/ (Fix 137 case, same delegation lines)
    # Fix 154a-e (CVE-2026-120201 Jpom <2.11.13 JPOM-USER-TOKEN header
    # SQLi auth bypass, CVSS 9.3, fix v2.11.13 = isPasswordDigest 40-hex
    # pre-check in UserService.checkUser, issue #121): LoginInterceptor
    # getHeader(JPOM-USER-TOKEN) → UserService.checkUser setPassword
    # (Lombok @Data bodyless setter arg→receiver write-back 154a) →
    # super.queryByBean → this.dataBeanToEntity (154d explicit-this
    # class-chain lookup: defined in PARENT BaseDbCommonService, was
    # bound to an external stub) → Entity.putAll (154b: Entity/Dict
    # extend LinkedHashMap = map receivers) → this.query →
    # this.queryList (154e java overload candidates: was a no-op,
    # bound to queryList(String,Object...) instead of the inherited
    # queryList(Entity)) → hutool Db WHERE-condition consumers (154c
    # sink family) where the parser emits raw SQL ('password IS NOT
    # NULL' matches any row → super admin).  4 rows = the GT :271
    # db.find (queryList) + same-shape siblings :224 db.del / :240
    # db.count / :341 db.page — all consume the same tainted Entity
    # where (mini task 7616, all reason = request.getHeader source).
    'BaseDbCommonService.java': {'6001': 4},
    # Fix 138 (CVE-2026-44203 OpenAM 16.1.0 pre-auth reflected XSS,
    # CVSS 8.3, fix 078bd47 = ?html escapes in FormPostResponse.ftl +
    # page/checkSession.ftl only): OAuth2 authorize form_post response
    # mode → getFormPostRepresentation builds dataModel{redirectUri=
    # redirectReference.toString(), formValues=authorizationToken.
    # getToken()} → TemplateRepresentation.setDataModel (FTL renders
    # ${redirectUri}/${formValues[key]} unescaped HTML).  Fix 138
    # registers setDataModel (arg0 = model map) as a CVI 6082 sink in
    # java builtin_knowledge; map-member put propagation (Fix 137b)
    # carries the token/redirectUri taint into the sink.  Chain 2
    # (checkSession.ftl ${baseUrl} script src) lands on the same sink
    # at OAuth2Representation:116 via OpenIDConnectCheckSessionEndpoint
    # .getDataModel source-summary — covered by the corpus scan
    # (task 6927 row 19038); this repro pins the primary GT line 184
    # (task 6928 row 19040).  Known gap documented: explicit generic
    # type-witness calls (request.<String>getParameter) are swallowed
    # by ljavalang (DeviceCodeVerificationResource realm arm dark).
    'OAuth2Representation.java': {'6082': 1},
    # Fix 140 (CVE-2026-45794 OpenAM unsafe Java deserialization via
    # anonymous SNS push callback, CVSS 9.8, GHSA-pp89-732f-3g8q; fix
    # ca15cba9 = PUSH_PREDICATES allowlist): unauthenticated
    # SnsMessageResource.addRegistrationInfo serialises actionContent
    # straight into Token.setBlob; once the messageId expires from the
    # in-memory dispatcher, attemptFromCTS reads the token back
    # (CTSPersistentStore.read — second-order source, external-writable
    # store fetch boundary, typed-receiver qualified entry in the style
    # of Retrofit2SyncCall.execute Fix 79) → getBlob → JsonValueBuilder
    # .toJsonValue → asMap → entry.getKey() as class name →
    # Class.forName + JSONSerialisation (Jackson) deserialise (CVI
    # 6018).  Fix 140b: JsonValue.asMap / Token.getBlob receiver
    # passthrough + JsonValueBuilder.toJsonValue arg-0 passthrough
    # (QUALIFIED-only, library boundaries).  SnsNegative.java next to
    # this case is the negative control pair (const-origin blob; a
    # different declared type's read()) and MUST stay 0.
    # Frozen from task 6997 row 19053 (mini line 59 = GT line 221).
    'SnsMessageResource.java': {'6018': 1},
    # Fix 143 (CVE-2026-129448 Apache XML-RPC roller unauth deser):
    # XmlRpcServletServer.execute(pStream) network InputStream is the
    # source; two taint-proven sinks — SerializableParser.getResult
    # readObject on the base64-decoded <serializable> param bytes
    # (ByteArrayParser characters→Base64.Decoder→baos.write→
    # toByteArray receiver, CVI 6035; fix = PR171 drops the default
    # SerializableParser registration) and XmlRpcStreamServer.getRequest
    # xr.parse(InputSource(pStream)) XXE (CVI 6007).  Frozen from mini
    # task 7182 rows 20167/20166.
    'SerializableParser.java': {'6035': 1},
    'XmlRpcStreamServer.java': {'6007': 1},
    # Fix 85 (CVE-2026-44566 Open WebUI): FastAPI UploadFile type-hint
    # param is a framework source; file.filename → f-string template →
    # open(file_path, "wb+") arbitrary file write. Subdir python/ carries
    # its own requirements.txt so detect_framework resolves fastapi (not
    # the repo-root django one).
    'CVE-2026-44566_fastapi_upload.py': {'7005': 1},
    # Fix 118 (CVE-2026-42048 langflow <=1.8.4, GHSA-9whx-c884-c68q):
    # FastAPI Pydantic body-model route param is a framework source —
    # request.kb_names → pathlib truediv (kb_user_path / kb_name) →
    # KBStorageHelper.delete_storage(kb_path) → shutil.rmtree(kb_path)
    # arbitrary directory delete.  Depends alias current_user stays clean.
    'CVE-2026-42048_langflow_kb_bulk_delete.py': {'7005': 1},
    # CVE-2026-8481 (IBM Langflow OSS 1.0.0-1.10.0, GHSA-6jrp-2cpp-fpm4,
    # fix-side alias GHSA-2wcq-pvw2-xh7v, IBM bulletin 7278923, CVSS 9.9,
    # CWE-94): POST /api/v1/validate/code executes the submitted Python
    # code — Code.code (FastAPI Pydantic body-model route param, Fix 118
    # source) → validate_code(code.code) → ast.parse(code) → FunctionDef
    # node → compile(ast.Module(body=[node])) → exec(code_obj,
    # exec_globals); definition-time code execution (def f(x=__import__
    # ("os").system("..."))).  Native detection, zero engine change (GT
    # task 8160 row 23273, validate.py:67).  Fixed in v1.10.1: compile
    # only, exec path and _create_langflow_execution_context removed.
    # Frozen from repro dry-run task 8161 row 23277 (mini line 88).
    # Negative control: CVE-2026-8481_langflow_validate_code_fixed.py
    # (the 1.10.1 compile-only shape) is in FORBIDDEN and must stay 0.
    'CVE-2026-8481_langflow_validate_code_exec.py': {'7001': 1},
    # Fix 160a/b/c (CVE-2026-97677 Langflow 1.0.0–1.12.2, IBM bulletin
    # 7290694, fixed 1.12.3 fec71dca): FileContentRetrieverComponent's
    # persistent_dir StrInput is flow-author data (Fix 160a component-input
    # source overlay, langflow/ marker) — write arm base.mkdir:160/
    # text_dir.mkdir:162/df_dir.mkdir:164/txt_path.write_text:171/
    # df.to_parquet:181 + orphan-cleanup iterdir:189/:193, read arm
    # read_text:125/:130/:142 + pd.read_parquet:147 (crafted on-disk
    # index, json.loads source).  Sink vocabulary = Fix 160b pathlib/
    # pandas method_sinks + qualified forms; Fix 160c receiver-channel
    # const-veto exception for the pathlib object family (module-form
    # os.mkdir('/literal') keeps dying at receiver-PB no-taint skip —
    # verified).  Byte-faithful v1.12.2
    # src/lfx/src/lfx/components/files_ingestion/file_content_retriever.py
    # (md5 720e74f3fc5e3af6462a69e75d1f4b17); 11 rows = 4 read + 5 write
    # + 2 iterdir.  Atomic-write internals (open:207/replace:209/
    # unlink:211) correctly stay dark: mkstemp receiver is not tainted.
    'file_content_retriever.py': {'7005': 11},
    # Fix 165a/165b/165c/165d (CVE-2026-44181 Jupyter Enterprise Gateway
    # >=2.0.0rc2 <3.3.0, GHSA-f49j-v924-fx9w, CVSS 10.0, CWE-1336): POST
    # /api/kernels body env (every KERNEL_* key, merged by EG's
    # MainKernelHandler.post into kernel_manager.start_kernel(env=env))
    # is forwarded by the EXTERNAL jupyter_client as kwargs['env'] into
    # the process proxies' launch_process(**kwargs) — no CG edge from
    # scanned code can bind it (Fix 165a entry-param source, gated by the
    # enterprise_gateway/jupyter_server requirements.txt marker + extends
    # closure to RemoteKernelManager/RemoteProcessProxy).
    # KubernetesProcessProxy._determine_kernel_pod_name reads
    # kwargs['env']['KERNEL_POD_NAME'] and renders it with an unsandboxed
    # Jinja2 Environment.from_string(pod_name).render(**keywords) — SSTI →
    # RCE (k8s.py:236).  Fix 165b adds the .from_string( method-sink;
    # Fix 165c the ast[RECEIVER] edge for the chained
    # env.from_string(pod_name).render call shape; Fix 165d const-only
    # resolved_value so the mixed-concat kernel username never vetoes the
    # sink.  Fixed upstream in 3.3.0 (1e6b2f3549): regex-only
    # _safe_template_substitute, Jinja2 render removed.
    # Frozen from repro dry-run task 8312 row 23470 (k8s.py:236, 7006:1).
    # Negative control: CVE-2026-44181_jupyter_pod_name_ssti_fixed.py
    # (the 3.3.0 shape) is in FORBIDDEN and must stay 0.
    'k8s.py': {'7006': 1},
    # Fix 167a/b/c/d/e/g/h/i/j/k (CVE-2026-32871 FastMCP <3.2.0,
    # GHSA-vv7q-7jx5-f767, fix 40bdfb6b): the OpenAPI provider turns
    # every OpenAPI operation into an MCP tool whose OpenAPITool.run
    # ``arguments`` (client tool-call payload, framework boundary — no
    # CG edge can bind it; Fix 167a entry-param source, fastmcp/
    # requirements.txt marker) flow as flat_args → _unflatten_arguments
    # path_params → _build_url substitutes them RAW into the URL
    # template (`url_path.replace(placeholder, str(param_value))` — Fix
    # 167b replace arg-1 passthrough, Fix 167k str-cast not a repair) →
    # urljoin resolves ../ traversal → httpx.Request(url=...) sends it
    # (CVI 7004 SSRF).  Engine chain: 167f/j python self-receiver arg
    # alignment (positional binding was off-by-one), 167g/i
    # builtin_knowledge passthrough-index filter on unresolved-call
    # args (+ __method__ tail lookup), 167h receiver-channel walk +
    # repair algebra, 167c quote/quote_plus/shlex.quote safe-table,
    # 167d presence-veto when a sanitizer provably killed the flow,
    # 167e httpx URL-position sinks (params/headers kwargs are
    # httpx-encoded, not URL surface).  Byte-faithful pre-3.2.0
    # src/fastmcp/utilities/openapi/director.py (md5 3b12819d…)+ server/
    # providers/openapi/components.py; 1 row = httpx.Request:71.
    # Negative control: CVE-2026-32871_fastmcp_build_url_fixed.py (the
    # 3.2.0 quote-encoded shape, source armed by the same marker) is in
    # FORBIDDEN and must stay 0.
    'director.py': {'7004': 1},
    # Fix 117a/b/c/e/f/g/m (CVE-2026-110279 IBM ContextForge MCP Gateway):
    # request.headers → {k.lower(): v for k,v in headers.items()} dict-comp
    # → passthrough_headers["Authorization"]=v subscript write-back → await
    # invoke_tool → httpx.AsyncClient(headers=...) outbound credential
    # override.  Engine chain: comprehension+receiver-passthrough summaries,
    # subscript write-back DFG, await flow, CVI_7016 sink.
    'CVE-2026-110279_mcp_passthrough_headers.py': {'7016': 1},
    # CVE-2026-45568 (zrok 0.4.47–2.0.2, GHSA-jh67-hwqw-m5r7, fix 7c1dc3ec
    # = v2.0.3, CVSS 9.9): the Python SDK ProxyShare Flask app factory
    # registers `@app.route('/<path:path>')` and the nested handler does
    # `url = urllib.parse.urljoin(self.target, path)` →
    # `requests.request(method=..., url=url, ...)`.  An absolute URL in the
    # request path makes urljoin drop the configured target host, so the
    # proxy fetches an attacker-chosen URL (CVI 7004 SSRF).  Native chain:
    # Fix 91 Flask route path-param source + Fix 134 session sinks — the
    # GT needed no engine change.  Byte-faithful v2.0.2
    # sdk/python/src/zrok2/proxy.py (md5 0ccf0284bd36d140d62397786eb8fad2)
    # + examples/proxy/requirements.txt marker.  Frozen from repro dry-run
    # task 9056 (proxy.py:157, 7004:1).
    'zrok/proxy.py': {'7004': {157}},
    # Fix 134 (CVE-2026-64849 MLflow <3.15.0, GHSA-7gwp-5pfp-969j): stored
    # second-order webhook SSRF.  store.get_webhook row read is a source
    # (mlflow app overlay, Fix 114a doctrine); webhook.url flows through
    # params to session.post(...) whose receiver type comes from BOTH the
    # annotated param (requests.Session) and the constructor reaching-def
    # (requests.Session()) — typed-receiver sink 'requests.Session.post'
    # (CVI_7004); raise-only _validate_webhook_url must not sanitize.
    'CVE-2026-64849_mlflow_webhook_ssrf.py': {'7004': 1},
    # Fix 142a/b/c/d/e/f (CVE-2026-104126 JumpServer <=4.10.16): stored
    # second-order Ansible inventory config injection.  DB row fields
    # (asset.address / account.secret / gateway.username …) are sources
    # via the jumpserver app overlay (requirements.txt marker); they flow
    # through asset_to_host's host.update({...}) dict mutation (Fix 142f
    # container write-back), hosts.append/extend, generate's nested
    # data['all']['hosts'][name] = host (Fix 142d) and
    # f.write(json.dumps(data)) — the interpreter-consumed config write
    # is the CVI_7017 TAINT-GATED sink (Fix 142b/e); json.dumps must NOT
    # be a repair function (Fix 142c).
    'CVE-2026-104126_jumpserver_inventory_config_injection.py': {'7017': 1},
    # Fix 91 (CVE-2026-33078 roxy-wi <8.2.6.4): Flask route path params
    # are HTTP sources — @bp.route('/section/haproxy/<server_ip>/save')
    # binds URL vars to view params with no request.* anywhere; the param
    # flows into '%s'-formatted SQL at cursor.execute().  Subdir flask/
    # carries its own requirements.txt so detect_framework resolves flask.
    # Fix 92 safe contrasts in the same file (route-tainted args into
    # UNRESOLVED peewee-style ORM builders .select().where().execute())
    # must NOT fire.
    'CVE-2026-33078_flask_path_sqli.py': {'7002': 1},
    # Fix 93c/94/96a-e/99 (CVE-2026-29080 rucio <=35.8.4 FilterEngine
    # SQLi): Flask route → request.args.get('filters') → ast.literal_eval
    # → FilterEngine.__init__ (constructor arg binding) → for-loop tuple
    # target → list .append write-back → self._filters cross-method read →
    # str.format(all-args passthrough) → sqlalchemy text() interpolation.
    # Every hop of this chain was a silent taint island before the fixes.
    'CVE-2026-29080_rucio_filter_engine_sqli.py': {'7002': 1},
    # Fix 86 (CVE-2026-126489 OpenEMR second-order SQLi): admin-written
    # layout_options.field_id read back via sqlFetchArray (openemr
    # framework source) → spliced into REPLACE ... SET column-name
    # position → sqlStatement sink. Caller file matters: without it the
    # uncalled function is dead-code-gated. Safe contrast (constant SQL)
    # in the same file must NOT fire.
    'ippf_issues.inc.php': {'1006': 1},
    # 此样本只执行两次 sqlStatement，分别位于守卫前后。根目录与子目录
    # 会扫描相同语句，旧的累计行数不能证明这两处都已命中。
    'openemr/ippf_statistics_126483.php': {'1006': {38, 47}},
    # Fix 106 (CVE-2026-126482 OpenEMR ERA upload chain): uploaded-file
    # tmp_name → rename() to web-accessible path (1017 file-write primitive
    # at era_payments.php:158), and the ERA file content → preg_split →
    # $pid interpolated into sqlQuery (1006 SQLi at SLEOB.php:39 — the CVE
    # core sink; parseERA string-const callback dispatch reaches the body).
    # Frozen from task 6282 (subdir scan, framework marker resolves; root
    # mixed-dir scan under-detects SLEOB — the documented subdir trap).
    'era_payments.php': {'1017': 1},
    'SLEOB.php': {'1006': 1},
    # CVE-2026-124457 (OpenEMR <8.3.0 interface/billing/sl_eob_process.php
    # eraname path traversal, GHSA-m6q6-5j87-3cmp, native detection zero
    # engine change — era_payments/SLEOB above + FaxUploadStaging lines
    # already carried the 1017 sink family): $_REQUEST['eraname'] (sl_eob
    # :738) interpolated into $nameprefix "$eraDir/$eraname" (:753) splits
    # into both primitives — READ: $eraFilePath = $nameprefix.'.edi' (:754)
    # -> ParseERA::parseERAForCheck (:850) / ParseERA::parseERA (:851)
    # static-call arg0 -> param $filename -> fopen($filename,'r') at
    # ParseERA.php:488/:91; WRITE: "$nameprefix$namesuffix.html" (:762)
    # -> fopen($fnreport,'w') (:763) + fwrite($fhreport, ...) (:911) —
    # attacker writes the ERA report anywhere and parses any .edi echoed
    # into it.  Frozen from sparse-checkout v8_2_0 focused scan task 7905
    # (rows 22553/22554 write + 22566 read GT, 22565 read sibling; the
    # isolated 2-file mini task 7907 proves all 4 chains from eraname,
    # :91 being a multi-source sink shared with the era_payments upload
    # chain above).  sl_eob_process.php is byte-faithful v8_2_0
    # (md5 f63476f1); ParseERA.php is the pre-existing shared repro copy
    # (sink line numbers coincide 91/488).
    'sl_eob_process.php': {'1017': 2},
    'ParseERA.php': {'1017': 2},
    # Fix 157b-k (CVE-2026-124444, OpenEMR <8.4.0 portal OnsiteDocument
    # query API SQLi, GHSA-hx8r-g8gw-6g2j, VulnCheck CNA): mass assignment
    # lets request parameters set bitwise criteria filters (Id_BitwiseAnd
    # et al.) whose values land unquoted in the SQL WHERE clause.  Chain:
    # $_REQUEST array-keys (RequestUtil::GetFromQuery :491 foreach key
    # $fieldname) -> OnsiteDocumentCriteria::SetOrder / Filters property
    # store (:344/:345 GetOrder) -> QueryBuilder::GetSQL :255/:259 ->
    # Phreezer::GetSQL :465/:470 -> new DataSet(...) PHP 8 PROMOTED ctor
    # param `private $_sql` (:58) -> _sql read :133 -> DataAdapter::Select
    # :209/:215 -> MySQLi::Query :107 -> mysqli_query :109 (CVI_1006 GT).
    # Engine fixes: lphply 2.2.12 grammar 157a/157c (dynamic class-name
    # expr + ctor promotion modifier) + 157d normalizer promoted attr +
    # 157b use-graph type_hint receiver + 157e promoted-write + 157f
    # self-field-php + 157g dyn-writeback + 157h recv-this + 157j new-op
    # ctor arg->__construct param binding + 157k alias fanout re-bind
    # (dfg_phase3 builder after alias).  Sparse-tree A/B task 7957 vs
    # 7940: +4/-0, 1 TP-family (RCFaxClient :522 disposeDoc unlink twin
    # of the 124450 family, linked) + 3 FP documented (X12RemoteTracker
    # :155/:174 bind-array passthrough on unresolved sqlInsert/sqlState-
    # ment, ub04_dispose :171 echo of application/pdf bytes).  Frozen
    # from mini8 task 7950 (rows 22677/22678) + repro dry-run task 7956
    # (rows 22682/22683); the 1017 DataSet:525 row is the pre-existing
    # UnlockCache lockfile sibling (GetCache return, LockFilePath+md5
    # key — present before the 157 fixes, kept as same-file witness).
    # 14 files byte-faithful v8_2_0 + composer.json marker at repro root.
    'MySQLi.php': {'1006': 1},
    'DataSet.php': {'1017': 1},
    # Fix 111/112/113 (CVE-2026-126480 OpenEMR Ccr parameter-name SQLi):
    # the whole $_REQUEST is passed to CcrTable::insertApprovedData() and
    # the taint surface is the ARRAY KEYS ('patient_data<col>-sel' →
    # substr → .= concat → UPDATE ... SET column list).  QueryUtils
    # ::sqlStatementThrowException registered as a query-text sink (Fix
    # 111, arg0-only); framework Class::method sink patterns tail-match
    # fully-qualified static call sites (Fix 112 — \OpenEMR\...\QueryUtils
    # ::method); wrapper delegation bodies inside the SQL wrapper family
    # are demoted to unconfirmed (Fix 113 — sql.inc.php:99/124 double
    # rows whose callers are themselves registered sink lines).
    'CcrTable_126480.php': {'1006': 1},
    # Fix 89 (CVE-2026-126491 OpenEMR patient_select match-arm SQLi):
    # the ONLY call-site of getByPatientDemographics() lives inside a
    # PHP 8 match arm — MatchArm/MatchDefaultArm are in no _*_NODES set
    # and phply nodes have no children(), so arm bodies (and every call
    # in them) were invisible: no call node → no cg edge → dead-code gate
    # killed the chain. sqlFetchArray (openemr source) → $row['field_id']
    # → $where → $sql → sqlStatement sink. Safe contrast in the same file
    # must NOT fire.
    'patient.inc.php': {'1006': 1},
    # Fix 114 (CVE-2026-126451 OpenEMR stored XSS via DocumentTemplateRender
    # iframe src): second-order chain — portal patient stores JSON into
    # OnsiteDocument.TemplateData (Create()); staff Read() fetches the row
    # back via $this->Phreezer->Get('OnsiteDocument', $pk) (Fix 114a: ORM
    # fetch object registered as a context-gated second-order source) →
    # doRender → json_decode → $formData['encounterForm'] → concat into
    # src='".attr($src)."' — htmlspecialchars (ENT_QUOTES) kills quote
    # breakout but NOT javascript: schemes, so Fix 114b's URL-attribute
    # escape sentinel (Path F + isolated sub-pass) reports CVI-1000 at the
    # concat line.
    'DocumentTemplateRender.php': {'1000': 1},
    # Fix 115 (CVE-2026-126478 OpenEMR Syndromic Surveillance SQLi):
    # form_icd_codes[] POST array (Fix 115a: getPost on a $request receiver
    # = openemr source) imploded into an UNQUOTED numeric IN() clause
    # wrapped in add_escape_custom (no-op for quote-free payloads —
    # deliberately NOT a repair, see rules/tamper/php/openemr.py) on both
    # UNION arms, executed via QueryUtils::fetchRecords (Fix 115c: arg0 =
    # caller-built query text sink).  Fix 115b: the getXyzTable() getter
    # (no declared return type) resolves its property class from the
    # constructor DI hint so the chained call gets a real cg edge.
    # Two arms -> two sink rows (count + rows fetchRecords sites).
    'CVE-2026-126478_syndromic_in_sqli.php': {'1006': 2},
    # Fix 116 (CVE-2026-126481 OpenEMR ERA 835 path traversal): uploaded
    # X12 835 (tmp_name file source) parsed by ParseERA; the registered
    # callback declares `global $eraname;` and writes GS04/ISA13-derived
    # content into it (Fix 116a: normalizer emits one marker per declared
    # name from phply Global.nodes; Fix 116b: DFG capture pass links the
    # function-scope WRITE to FILE-scope uses, PHP process-global
    # semantics); the file scope then interpolates $eraname into the
    # rename()/copy() destination -> arbitrary file write.  Fix 116c
    # (is_string et al. as neutral shape predicates) un-vetoes the
    # `if (is_string($tmp_name) && $tmp_name !== '')` upload guard.
    # Two sinks (rename :73 / copy :77); the island contrast (no `global`)
    # must NOT fire.
    'CVE-2026-126481_global_capture.php': {'1017': 2},
    # Fix 119 (CVE-2026-44381 MISP 2.5.36 CakePHP 2.x order-field SQLi):
    # $this->passedArgs (Fix 119a source) copied verbatim into
    # Model::find('all', $rules) rules['order'] / $this->request['named']
    # ['sort'] concatenated into $params['order'] — both reach
    # DboSource::renderStatement ORDER BY unescaped (fix 53fc6be7da
    # whitelist via findOrder).  Fix 119b: prefix member-chain semantics
    # ($this.request.named.sort under $this.request).  Fix 119c: ->find(
    # ORM-entry sink (framework-gated cakephp/).  DboSource.php row: the
    # extract($data) inside renderStatement carries the tainted order —
    # interior of the same chain (CVI 1014).  Tree under cakephp/ carries
    # the lib/Cake marker for per-subdir framework detection.
    'EventsController.php': {'1006': 1},
    'ShadowAttributesController.php': {'1006': 1},
    'DboSource.php': {'1014': 1},
    # Fix 119g scope-gate positives: the gated property sources must still
    # fire in their class contexts (controller passedArgs / view_helper
    # request.data).
    'ProbeController.php': {'1006': 1},
    'ProbeHelper.php': {'1011': 1},
    # CVE-2026-124469 (OpenEMR <= 8.2.0 Fee Sheet drug-inventory ORDER BY
    # SQLi, CVSS 9.4): $_POST['prod'][N]['warehouse'] → FeeSheet
    # ::checkInventory ($warehouse_id :845) → global sellDrug positional
    # wrapper (interface/drugs/drugs.inc.php, 9th arg) → DrugSalesService
    # ::sellDrug $default_warehouse interpolated into
    # "di.warehouse_id != '...'" ORDER BY → QueryUtils
    # ::sqlStatementThrowException (upstream fix 31e13ee2d9 binds ?).
    # Native detection, zero engine change this battle (Fix86 sink +
    # Fix120 .inc discovery + Fix106/110 chain plumbing).  Frozen from
    # task 6575 row 16862; GT on full focus corpus task 6574 row 16861
    # (DrugSalesService.php:326, all 6 files faithful to v8_2_0).
    'CVE-2026-124469_DrugSalesService.php': {'1006': 1},
    # CVE-2026-124490 (OpenEMR <= 8.2.2 oe-module-faxsms, CVSS 9.4,
    # GHSA-38jw-pwgq-9hpj): RCFaxClient::disposeDocument arbitrary file
    # read/write/delete — $_REQUEST['_ACTION_COMMAND'] → AppDispatch
    # ::dispatch (alias &$this->_request) → getRequest('file_path') →
    # file_put_contents($where)/unlink($where) + sendFile →
    # FaxUploadStaging::decryptFileBytes → file_get_contents.  Native
    # detection, zero engine change.  Plus TWO unpatched sibling vendors
    # found in this battle (GHSA names only RingCentral):
    #  - SignalWireClient::disposeDocument (same write/delete shape) and
    #    sendFax isContent=1 bypass → uploadFileForFax copy() staged
    #    read (PDF-constrained exfil, task 6588 row 16895);
    #  - EtherFaxActions::sendFax guards only under empty($isContent)
    #    → EtherFaxClient::etherFaxSend is_file() branch reads AND
    #    unlinks any existing file (task 6588 rows 16899/16900).
    # Frozen from task 6591 (openemr/ subdir scan, framework marker
    # resolves): GT on full module corpus task 6588 (8 TP family rows
    # 16893/16894/16901/16895/16896/16898/16899/16900; the 20 echo rows
    # there are attr()/js_escape()/text() outputs that die under the
    # Fix 108 openemr framework repair set — proven by marker-root
    # rescan task 6590: 37 → 17 rows, exactly the 20 echo rows gone).
    'CVE-2026-124490_RCFaxClient.php': {'1017': 2, '1000': 1},
    'CVE-2026-124490_SignalWireClient.php': {'1017': 3, '1000': 1},
    'CVE-2026-124490_EtherFaxClient.php': {'1002': 1, '1017': 1},
    'CVE-2026-124490_FaxUploadStaging.php': {'1002': 1},
    'CVE-2026-124490_AppDispatch.php': {'1000': 2},
    # CVE-2026-124450 (OpenEMR < 8.3.0, CVSS 9.3 CVSS:4.0 Critical,
    # GHSA-wf4w-mx2w-j4vv): SECOND advisory for the SAME disposeDocument
    # flaw as CVE-2026-124490 above — same component (oe-module-faxsms),
    # same version window (< 8.3.0), same both primitives (action=download
    # read via sendFile -> decryptFileBytes -> file_get_contents; action=
    # setup write via file_put_contents($where, ...)).  The 8.2.0 refactor
    # (#7859) split disposeDocument per-vendor; the advisory's divergence
    # table: EtherFaxActions hardened after CVE-2026-24848 (authenticate +
    # isPathAllowed/normalizePath + extension allowlist + exec-content
    # guard), RCFaxClient (:667) and SignalWireClient (:525) got none.
    # Adjudication 2026-11-26: re-verified on the REAL v8_2_0 tree (sparse
    # checkout, composer.json marker at root), focused scan task 7904:
    # 8/8 of the task-6588 family row set reproduces byte-identically at
    # HEAD (rows 22470-22479: RC:682/:690, SW:342/:514/:546/:580,
    # FaxUploadStaging:228 — all reason 'taint source $this.getRequest'),
    # plus one new RC saveFaxToFile twin (RC:633, same shape the 124490
    # run already judged TP-family on SW:514) and 4 EtherFaxActions rows
    # on the HARDENED vendor (post-isPathAllowed unlink/rename/chmod +
    # receive-staging write) = guard-unmodeled witness rows, documented
    # NOT linked.  EXPECTATIONS UNCHANGED — the 124490 repro above is
    # byte-faithful to the same v8_2_0 files this advisory describes, so
    # the gate already asserts both CVEs' sink shapes (61648/63215
    # second-adjudication precedent).  linked_cve CVE-2026-124450 back-
    # filled task 7904 rows 22470-22476/22479 (+ appended on the
    # task-6588 rows 16893-16896/16898/16901).
    # CVE-2026-124446 (8.7, GHSA-x2vr-jgg8-c57c): THIRD advisory for the
    # same disposeDocument flaw — same window (< 8.3.0), names RCFaxClient
    # and SignalWireClient disposeDocument, same action=download read /
    # action=setup overwrite primitives.  Same adjudication: strict
    # disposeDocument row set linked (fresh 22471/22472/22475/22476/22479,
    # old 16893/16894/16898/16901), expectations unchanged, zero engine
    # change.
    # Fix 144a/144b (CVE-2026-124463): OpenEMR CAMOS stored XSS — read side
    # QueryUtils::fetchArrayFromResultSet (OO second-order source, Fix 144a)
    # -> raw non-print_html else branch -> array_push value-arg container
    # write-back (Fix 144b) -> print.  Two sinks fire: the CVE branch print
    # (rx_print.php:228 @ v8_2_0; v8_3.0 wraps it in text()) + the
    # unpatched letterhead sibling (rx_print.php:377, preg_replace is a
    # passthrough not an encoder, still raw in v8_3.0).  The text()-wrapped
    # contrast in the same file must NOT fire (Fix 108 repair set).
    # Frozen from task 7205 (openemr/ subdir scan, Fix 144 WIP applied).
    'CVE-2026-124463_rx_print.php': {'1000': 2},
    # CVE-2026-124467 (GHSA-p4v7-crwp-qq7q): OpenEMR ESign router LFI.
    # foreach($_REQUEST) dynamic-key store into Request::_params (property
    # store, Fix 123/124 bridge) -> getParam('module') static-key read ->
    # ucfirst((string)) cosmetic -> require_once '<srcdir>/ESign/'.$Module
    # '/Controller.php' (library/ESign/Router.php:23-31 @ v8_3_0; exploit
    # module=../../.. chains with the fax upload write primitive -> RCE,
    # fixed 8.4.0 via closed MODULES allowlist).  Native detection, zero
    # engine change; corpus proof task 7224 row 20355.  Frozen from task
    # 7226 (openemr/ subdir scan, row 20356; fixed contrast file clean).
    'CVE-2026-124467_esign_router.php': {'1007': 1},
    # Fix 145b/c/d (CVE-2026-124468, GHSA-w3vv-4xjf-8mmp): OpenEMR <8.3.0
    # REST insurance/employer SQLi — attacker-controlled query-param KEY
    # becomes a SQL column identifier.  Chain: _rest_routes_standard.inc
    # :524/:540 $request->getQueryParams() -> InsuranceRestController:122
    # -> InsuranceService:96 build($search) -> FhirSearchWhereClauseBuilder
    # :38 new StringSearchField($key,...) -> (Fix 145d: ctor $this->
    # setField($field) indirect property write) -> SearchFieldStatement
    # Resolver:293 "BINARY ".$searchField->getField().' = ?' -> SearchQuery
    # Fragment ctor (Fix 145b corpus-ctor arg trace) -> return -> $sql .=
    # $whereClause->getFragment() (Fix 145c stub receiver passthrough) ->
    # QueryUtils::sqlStatementThrowException (CVI_1006).  EmployerService
    # :103 same shape via fetchRecords.  InsuranceService:202 = pre-existing
    # legacy getAll sibling (foreach-key SET column, present since first
    # scan task 7242).  QueryUtils :334/:431 = Fix 144a second-order
    # def-chain family rows of this tree.  Frozen from task 7247
    # (openemr/ subdir scan, rows 20448-20452).
    'InsuranceService.php': {'1006': 2},
    'EmployerService.php': {'1006': 1},
    'QueryUtils.php': {'1006': 2},
    # CVE-2026-100358 (GHSA-4773-c8fh-3rww): SuiteCRM <7.15.2 Studio
    # Dropdown Editor persistent PHP injection — admin $_REQUEST flows
    # whole-array into ParserDropDown::saveDropDown (ModuleBuilder
    # controller.php:594), $dropdown_name/$selected_lang recombine into
    # $contents/$filename, land in sugar_file_put_contents ->
    # file_put_contents (include/utils/sugar_file_utils.php:189, CVI_1017
    # dual-arg: $filename path via dropdown_lang + $data content via
    # dropdown_name).  The 5 sibling rows (:348 chmod / :371/:376 chown /
    # :400/:405 chgrp) are the same-entry TP-family — sugar_touch($filename)
    # -> sugar_chmod/chown/chgrp with the tainted path.  Native detection,
    # zero engine change; corpus proof task 7267 row 21060 (graph-forensics
    # dual-arg taint backtrace), repro subdir scan task 7268 rows 21067-
    # 21072.  The controller.php:851 echo row is a documented FP
    # (SugarCleaner::stripTags conditional sanitizer at source, not frozen).
    'sugar_file_utils.php': {'1017': 6},
    # CVE-2026-100365 (SuiteCRM <7.15.2 AOR Reports): second-order ORDER BY
    # SQLi — stored aor_fields rows loaded via the SugarBean mutator
    # (`$field = BeanFactory::newBean('AOR_Fields'); $field->retrieve(
    # $field_id)`), property reads splice into SQL.  GT = AOR_Report.php
    # build_group_report: label -> str_replace-only "sanitize" (:500) ->
    # $query_array['sort_by'][] (:501) -> foreach concat (:571-574) ->
    # $this->db->query($query) (:577, row 21203); upstream fix adds
    # preg_replace('/[^A-Za-z0-9_]/') on the label + field_defs validation
    # (7.15.2 d6bca97).  Fix 146a: DBManager instance sinks (->query/
    # ->limitQuery/->getOne) + quote/quoteIdentifier repair functions
    # (rules/tamper/php/suitecrm.py).  Fix 146b: suitecrm FRAMEWORK_CONFIGS
    # line (composer name + suitecrm_version.php fingerprint) with
    # orm_mutator_methods {retrieve, retrieve_by_string_fields}.  Fix 146c:
    # graph_analyzer _mutator_loaded_bean — receiver-variable property
    # reads after an in-file ->retrieve() call are second-order sources
    # ($this receivers excluded; probe-verified: $safe_label@501 code=1
    # chain root dfg $field.label, container read-back $query_sort_by@573
    # code=1, sink :577 code=1).  The 9 sibling 1006 rows (:254/:393/:656/
    # :791/:793/:1090/:1428x3) are the same mutator family — other
    # db->query sites consuming build_report_query-assembled SQL (field/
    # module_path derived), hardened by the same commit's field_defs
    # validation.  The 9 CVI_1015 unserialize rows are NOT frozen:
    # unserialize(base64_decode($field->module_path), ['allowed_classes'
    # => false]) mitigates object injection.  Corpus proof task 7285
    # (byte-faithful 5-file focus @7.15.1, GT row 21149); repro subdir
    # scan task 7286 rows 21198-21216.
    # 1006 count 10 -> 7 (Fix 149c, CVE-2026-63214 battle): the three
    # ":1428x3 join rows" were PHANTOM sinks — the whole-string dynamic-
    # dispatch test expanded `$module->$name->getJoin($params, true)` into
    # query/limitQuery/getOne sink names parked on the getJoin line
    # (no db->query exists at :1428 in source; A/B probe on graph task7394:
    # HEAD analyzer reports :1428 query/limitquery/getone all code=1,
    # 149c tree reports zero).  Real family rows :254/:393/:577/:656/:791/
    # :793/:1090 unchanged (probe-verified identical PB verdicts).
    'AOR_Report.php': {'1006': 6},
    # Fix 150 (CVE-2026-69134 battle): 7 -> 6 — :393 (dbSelect) was FP:
    # BOTH callers hand it quote-wrapped SQL — :331-339 buildMultiGroupReport
    # interpolates only quoteIdentifier($_fieldIdName)/quoteIdentifier(
    # $pth['module_path'][0]); :378-384 getGroupDisplayFieldByReportId builds
    # its WHERE from $this->db->quote($reportId).  The row fired only
    # because the suitecrm repair set (Fix 146a quote/quoteIdentifier,
    # +150b quoted) was invisible to the analyzer's qualified-name lookup
    # (Fix 150ga registry short-tail fallback closes that).  Remaining 6
    # (:254/:577/:656/:791/:793/:1090) are the 61648-verified TP family.
    #
    # CVE-2026-69134 (GHSA-3phg-q9w9-4pqw, SuiteCRM <7.15.2 REST v4
    # set_relationship SQLi): GT chain = SugarWebServiceImpl::set_
    # relationship :270 ($name_value_list RPC entry param, Fix 149b
    # sugarwebserviceimpl family) -> SoapHelperWebService::new_handle_set_
    # relationship :838 `$name_value_pair[$value['name']] = $value['value']`
    # -> Link2::add :547 -> M2MRelationship::add :193 getRowToInsert
    # array_merge($row, $additionalFields) -> SugarRelationship::addRow
    # :248 `"INSERT ... VALUES ($values)"` with `"'{$row[$field]}'"` raw
    # interpolation + updateRow :275 UPDATE (reached via checkExisting).
    # Upstream fix d6bca97 wraps both in $db->quote().  Family rows:
    # SugarRelationship :300 deleteByWhere / :326 checkExisting SELECT,
    # M2MRelationship :387 load / :490 getQuery ORDER BY.  Bonus TPs:
    # SugarRestJSON.php :71/:123 echo $_GET['jsoncallback'] raw (JSONP
    # reflected XSS, unfixed in 7.15.1).  Byte-faithful 9-file repro
    # (composer.json + suitecrm_version.php markers frozen per Fix 122),
    # proof scans: clean task 7419 (13 rows incl. 4 FP), fixed task 7424
    # (9 rows, 4 FP killed by Fix 150/150b/151).
    # CVE-2026-71548 (SuiteCRM <7.15.2 AOR Reports): FIRST-ORDER where-
    # clause SQLi via the report parameter pane — controller.php:87/150/
    # 186/258 `$this->bean->user_parameters = requestToUserParameters()`
    # ($_REQUEST['parameter_value'] etc.) → AOR_Report.php:1582-1584
    # `$condParam = $this->user_parameters[$condition->id]` overwrites
    # $condition->value/operator/value_type → case 'Multi' :1713
    # unencodeMultienum → :1728 `" '" . $multi_value . "'"` unquoted concat
    # (upstream 7.15.2 d6bca97 adds $this->db->quote) → $query['where'][]
    # :1732 → build_group_report db->query :577.  Fix 147a: receiver-typed
    # cross-file property-store linkage — the controller's `$this->bean`
    # resolves to AOR_Report by unique-method-definition inference
    # (build_report_query defined only there), admitting the store→read
    # pair G3's inheritance terms reject.  Fix 147b: G4 traces the WRITE
    # property node itself when the RHS call node has no dfg in-edge (the
    # corpus-wide return DFG delivers requestToUserParameters' tainted
    # return straight to the write node).  Row-count expectations are
    # UNCHANGED (the 1006 sink rows pre-exist via the second-order
    # family); the fix is observable at reason level — task 7304 row
    # AOR_Report.php:1639 flips to "cross-file property store
    # 'user_parameters' → superglobal '$_REQUEST'" with the full chain
    # 1639→1583/1582→controller:88→aor_utils:178/154→$_REQUEST, and PB on
    # the :1713 unencodeMultienum operand returns code=1 via the store.
    # 1015 rows stay unfrozen (allowed_classes=false).
    #
    # CVE-2026-61648 (GHSA-pqq6-v2mj-hrm2, SuiteCRM <7.15.2): Multi-condition
    # where-SQLi — same d6bca97 commit, DIFFERENT branch than 71548 (Field):
    # the case 'Multi' non-multienum else-arm at :1729 `$value .= $field . '
    # ' . $aor_sql_operator_list[$condition->operator] . " '" . $multi_value
    # . "'"` concatenates unencodeMultienum() output UNQUOTED (upstream adds
    # $this->db->quote($multi_value); the advisory notes AntiXSS prefix
    # selection lets literal quotes pierce securexss()).  Chain: controller
    # user_parameters store (Fix 147a/b) -> :1582-1584 condParam overwrite ->
    # :1713 unencodeMultienum($condition->value) -> :1729 raw concat ->
    # $query['where'][] :1732 -> assembled SQL -> db->query.  Native
    # detection, zero engine change (store chain resolved by Fix 147a/b).
    # Proof mini task 7355 (/tmp/cve-2026-61648/mini): PB chain values all
    # code=1 (:1713 reason "cross-file property store 'user_parameters' ->
    # superglobal '$_REQUEST'"); node-level graph ancestry puts all 7
    # Multi-chain nodes in the sink-arg ancestry of exactly 6 of the 10
    # frozen rows (:254/:577/:656/:791/:793/:1090 — :393 dbSelect param and
    # :1428x3 join rows ride other paths); linked_cve backfilled rows
    # 21145/21149/21150/21152/21153/21156, :577 now triple-linked
    # 100365+71548+61648.  Expectations unchanged.
    #
    # CVE-2026-63214 (GHSA-gjgm-wrr6-hrmp, SuiteCRM <7.15.2 / <8.10.2):
    # legacy REST SQLi — /service/v4_1/rest.php dispatches every public
    # method of the SugarWebServiceImpl family through a tainted-method-
    # name dynamic call (SugarRestJSON.php:100
    # `$this->implementation->{$method}(...$data)` with the receiver built
    # via `new $implementationClass()`), so no CG edge can ever bind args
    # to params.  GT = get_entries_count($session, $module_name, $query,
    # $deleted): the `query` parameter (intended WHERE clause) passes the
    # weak SugarSQLValidate checkQuery gate, splices into
    # $where_clauses[] -> $sql ' WHERE ' . implode -> :1203
    # DBManagerFactory::getInstance()->query($sql).  Upstream fix
    # (7.15.2 d6bca97) adds the disable_v4_api_query_where config gate in
    # SoapHelperWebService::checkQuery.  Fix 149b: rpc_entry_classes
    # registry line (sugarwebserviceimpl prefix family) + entry-param
    # source guard (public methods only).  Sibling rows: get_entry_list
    # $order_by/$query -> SugarBean::get_list SQL family (13 db->query/
    # limitQuery sites, :1288/:1290/:1439/:1506/:4284/:4305/:4307/:4533/
    # :4544/:4599/:5218/:5300/:5332) and search_by_module :1058/:1065
    # ($search_string raw-interpolated into a LIKE clause — that method
    # never calls checkQuery at all, unpatched sibling in 7.15.1).
    # Supporting fixes: 149a global-snapshot store (global $X; $X =
    # $_REQUEST -> $GLOBALS['X'] reads), 149c dynamic-dispatch last-
    # segment test (killed the getJoin-line phantom trio that inflated
    # AOR_Report to 10), 149d Fix-71 origin gate semantic form (RPC entry
    # evidence), 149e scanner NoneType row-loss guard, 149f mutator
    # function-scoping + 149g mutator line-order guard (pre-retrieve
    # reads are not stored data — killed build_related_list :5568 FP
    # where taint only reached the limitQuery die-message arg).
    # NOT frozen: SugarBean.php:1413 call_user_func_array 1009 — def-
    # merge of `$value` (row-loop :1373 vs field_defs assign :1379)
    # through the result-set passthrough brands the callback ARGS (fixed
    # field_defs function name) — documented FP family (name-approximate
    # def-chain debt).  Proof scans: repro task 7393 (17 rows), AOR
    # non-regression task 7394 (7394 vs frozen: -3 phantom only).
    #
    # CVE-2026-63215 (GHSA-pmhw-r27f-w92m, SuiteCRM <7.15.2 / <8.10.2):
    # REST API v4.1 get_entry_list time-based blind SQLi (CVSS 9.1 adv /
    # 8.3 GHSA) — NATIVE DETECTION, zero engine change.  Chain: /service/
    # v4_1/rest.php (impl SugarWebServiceImplv4_1) -> SugarRestJSON::serve
    # :100 tainted-method dispatch (RAW_REQUEST rest_data bypasses
    # clean_incoming_data/securexss, include/utils.php:2501-2529) ->
    # SugarWebServiceImplv4::get_entry_list :258-316 ($query/$order_by
    # entry params, Fix 149b rpc_entry_classes) -> checkQuery :276
    # (SugarSQLValidate PHPSQLParser gate, include/SugarSQLValidate.php:
    # 57-169 — the advisory's "two independent security mechanisms", both
    # bypassable per the CVE) -> SugarWebServiceUtilv4::get_data_list :89
    # (arg1 $order_by / arg2 $where) -> SugarBean::create_new_list_query
    # :3632 (where concat :4118, order_by build :4120-4122) ->
    # process_list_query :4265 -> GT sinks :4284 count-query / :4305
    # limitQuery / :4307 query (Fix 146a DBManager sinks).  Upstream fix
    # d6bca97: disable_v4_api_query_where config default true — kills the
    # v4 API query/where path wholesale rather than strengthening the
    # validators.  Proof mini task 7645 (/tmp/cve-2026-63215/mini, 5
    # byte-faithful 7.15.1 files incl. the advisory's affected
    # SugarWebServiceImplv4.php + SugarWebServiceUtilv4.php): 10 rows at
    # the frozen SugarBean family sites (:1288/:1290/:1439/:1506/:4284/
    # :4305/:4307/:4533/:4544/:5218, zero drift vs the 63214 freeze);
    # PB entry params $query/$order_by code=1 "framework RPC entry
    # parameter (SugarWebServiceImplv4.get_entry_list, legacy REST
    # dispatch)" at their use sites (:283/:313/:315).  First-order
    # entry->sink arm is guard-killed by defensible validator models the
    # real-world CVE bypasses (preg_match join-inspection post-guard on
    # $where; field_defs column-whitelist branch on $order_by) — modeling
    # boundary, not engine bug; the sink rows still fire via the
    # RPC-populated bean-property member-chain arm (new_handle_set_
    # entries $seed->outlook_id :416 -> $seed->get_list :417 -> sinks,
    # also first-order REST data).  linked_cve 6 rows: task 7645 fresh
    # 21982/21983/21984 (:4284/:4305/:4307) + dual-linked 63214 rows
    # 21835/21836/21837 (same sink sites, :577 triple-link precedent).
    # Expectations UNCHANGED — the suitecrm63214 repro already freezes
    # SugarBean.php 1006x10 covering these sink sites; no new repro dir
    # (61648 docs-only precedent).
    'SugarWebServiceImpl.php': {'1006': 1},
    # Fix 150 (CVE-2026-69134 battle) corrected three over-counted
    # expectations — every removed row was source-verified FP:
    #   :1058/:1065 (search_by_module) — $search_string is sanitized at
    #     :960 `trim(DBManagerFactory::getInstance()->quote(...))` before
    #     any interpolation; the surviving taint was the numeric
    #     $offset/$limit limitQuery args (Fix 151 arg0 declaration).
    #   SugarBean.php:4599 — retrieve() WHERE uses $this->db->quoted($id)
    #     (:4593, Fix 150b repair-set addition); the die-message arg4 was
    #     the only other channel (Fix 151).
    #   SugarBean.php:5300/:5332 — mark_deleted quotes $id at :5278 before
    #     the UPDATE interpolation; mark_undeleted re-quotes at :5330.
    # SugarWebServiceImpl 3->1, SugarBean 13->10 (task 7425 A/B proof).
    'SugarBean.php': {'1006': 10 + 10},  # 10 REST (63214) + 10 SOAP (97377)
    # CVE-2026-97377 repro (suitecrm97377/, byte-faithful 7.15.1): SOAP
    # portal SQLi — soap.php builds `$server = new soap_server` and
    # registers portal handlers (`$server->register('portal_get_entry_
    # list', ...)`); nusoap dispatches POST bodies to those plain
    # functions with client args, so their params are network input.
    # Fix 152 (graph_analyzer._soap_registered_function_param + scanner
    # origin-gate hook) marks them as entry-param sources; GT task 7466
    # row 21929 (limitQuery :5649) + 21930 (query :5651) are the advisory
    # portal_get_entry_list $order_by chain, 21665/21928 the sibling
    # portal_get_related_notes family.  Merged into the shared SugarBean
    # basename above: repro-gate dryrun 2026-11-24 measured got=20
    # (10 REST 63214 subdir arm + 10 SOAP 97377 subdir arm; root mixed
    # arm contributes 0 x 1006 — framework Unknown there).  The 97377
    # SOAP arm carries 6 passthrough over-approx rows (:1506/:4284/
    # :4305/:4307/:4533/:5826) counted in the 10, mirroring the 63214
    # convention.  SoapPortalHelper.php:229 (guard-verified FP) left
    # NON-asserted — 69135 1013-sibling precedent.
    # CVE-2026-69134 repro (suitecrm69134/, byte-faithful 7.15.1):
    # relationship-table SQLi family + JSONP XSS (see AOR_Report block
    # above for the full GT chain narrative; proof task 7424).
    'SugarRelationship.php': {'1006': 4},
    'M2MRelationship.php': {'1006': 2},
    'SugarRestJSON.php': {'1000': 2},
    # CVE-2026-69135 repro (suitecrm69135/, byte-faithful 7.15.1): Project
    # module duplicate-save first-order SQLi — Save.php:58
    # $_REQUEST['duplicateId'] -> :63 "SELECT id FROM project_task WHERE
    # project_id = '$base_project_id'" concat -> :64 $sugarbean->db->query
    # sink.  Upstream d6bca97 wraps :58 in DBManagerFactory quote().  Native
    # detection zero engine change (core $_REQUEST source + Fix 146a
    # DBManager sink); proof task 7445 row 21922 (1006 @ :64).  The
    # accompanying 1013 row (:134 header Location $return_id) is a
    # taint-plausible TP-shape sibling — populateFromPost copies $_POST
    # ['id'] into a fresh bean (formbase.php:122 skips id only when the
    # bean already has one) — NOT asserted, non-advisory.
    'Save.php': {'1006': 1},
    # CVE-2026-69142 repro (suitecrm69142/, byte-faithful 7.15.1): jjwg_Maps
    # map_markers distance SQLi (GHSA-pjc8-2w2x-xcgf) — controller.php:688/
    # :698 `$map_distance = (!empty($_REQUEST['distance'])) ? $_REQUEST
    # ['distance'] : ...` -> :770 concat into $where_conds -> :771
    # create_new_list_query -> :773 str_replace -> :784 $this->bean->db->
    # limitQuery($query, ...) sink.  Upstream d6bca97 casts both reads to
    # (float).  Native detection zero engine change (core $_REQUEST source
    # + Fix 146a suitecrm DBManager framework sink + Fix 150/151 limitQuery
    # arg0); PB three-segment proof task 7507 ($map_distance@690/@700
    # code=1, operand @771 code=1, sink $query@785 code=1, reason names
    # 'distance' member chain).  Proof scan task 7508 (3-file repro): 7 x
    # 1006 = GT :785 + table_name FP family :151/:162/:724/:874/:960
    # (cross-file property store display_object over-approx, documented,
    # 69134 convention) + TP-shape :936 ($_REQUEST['current_post'] ->
    # generateSearchWhere -> create_export_query -> limitQuery, non-
    # advisory sibling).  The :476 echo list_row_to_csv 1000 row is a
    # TP-shape XSS sibling — NOT asserted, 69135 1013-sibling precedent.
    # CVE-2026-61651 repro (suitecrm61651/, byte-faithful 7.15.1): Projects
    # Controller get_end_date task_id SQLi (GHSA-7cj5-pc2f-9xgv) — :278
    # `$id = $_POST['task_id']` -> :282 interpolation into $query ->
    # :283 `$db->getOne($query)`. Upstream d6bca97 quotes task_id and
    # casts lag. Native detection zero engine change (core $_POST source
    # + Fix 146a suitecrm DBManager getOne sink, registered since the
    # 100365 battle). PB three-segment proof task 7530 ($id@279 code=1
    # $_POST member access, concat .@283 code=1, getOne op@284 code=1).
    # Proof scan task 7530 (3-file repro): 5 x 1006 = GT :284 +
    # TP sibling :240 (update_GanttChart :123 `$project_id =
    # $_POST['project_id']` raw -> :238 interpolation -> :239 getOne,
    # ALSO fixed by d6bca97 `$db->quote(...)`, no separate CVE assigned)
    # + 3 retrieve() property-store FP family rows :73/:76/:81
    # ($project->retrieve($_POST['pid']) brands ->id, over-approx,
    # 69134/69142 convention). The :334/:577 echo rows are TP-shape XSS
    # siblings — NOT asserted, 69135/69142 convention. Basename shared
    # with suitecrm69142/ (7) — SugarBean 10+10 precedent, merged count:
    # CVE-2026-69141 repro (suitecrm69141/, byte-faithful 7.15.1): Cases
    # Controller search rebind SQLi (GHSA-wphj-qjgj-4j23, CVSS 8.3) — :52
    # `$search = trim($_POST['search'])` -> :63 interpolation into
    # $where -> :65 `$this->bean->db->limitQuery($query ...)`.  Upstream
    # quotes trim().  Native detection zero engine change (core $_POST
    # source + Fix 146a + Fix 150/151 limitQuery arg0).  PB three-segment
    # proof task 7533 (trim@53 code=1, $where concat @64 code=1,
    # limitQuery $query@66 code=1).  Proof scan task 7533 (3-file
    # repro): GT :65 1 x 1006; the :82/:102 retrieve() property-store
    # XSS rows are TP-shape siblings — NOT asserted, 69135 convention.
    # controller.php basename now shared by 69142/61651/69141 (three
    # subdirs, per-case framework markers) — merged count:
    'controller.php': {'1006': 7 + 5 + 1},  # 7 jjwg_Maps (69142) + 5 Project (61651) + 1 Cases (69141)

    # CVE-2026-69137 repro (suitecrm69137/, byte-faithful 7.15.1):
    # CalendarAccount SSRF (GHSA-72r3-24x4-j46c, CVSS 7.7) —
    # action_testConnection: $_REQUEST['server_url'] ->
    # setupCalendarAccountFromRequest :253 bean->server_url property store ->
    # :119 CalendarSync::testProviderConnectionWithValidation($bean) ->
    # registry getProviderForAccount -> factory createInstance ->
    # setConnection (dynamic `new $className()`, CG via unresolved-call
    # passthrough) -> CalDAVProvider getCalendarUrl :138
    # $this->connection->server_url readback -> makeCalDAVRequest ->
    # :158 curl_setopt(CURLOPT_URL) sink (CVI 1001).  Grammar-blocked
    # before lphply 2.2.11 (Fix 122: PHP 8.1 new-in-initializers — 3/6
    # files SyntaxError on promoted ctor defaults -> 0 rows); post-fix
    # native detection, zero engine change.  Upstream d6bca97 adds
    # validate_external_host() guard (runtime check, dataflow unchanged)
    # + CURLOPT_PROTOCOLS — no forbidden control (assignment unchanged).
    # :159 CURLOPT_HTTPHEADER = credentials-header sibling (username/
    # password from the same request); :324 simplexml_load_string =
    # response-XML sibling (parseCalendarQueryResponse of the tainted
    # request's response).  controller.php basename shared with
    # 69142/61651/69141 — this case adds NO controller.php rows (no sink
    # there), merged count unchanged.
    'CalDAVProvider.php': {'1001': 2, '1008': 1},

    # CVE-2026-61653 repro (suitecrm61653/, byte-faithful 7.15.1):
    # Campaigns PopupCampaignRoi SQLi (GHSA-5m7h-v4v6-2r8h, CVSS 8.3) — :67
    # `$campaign_id = $_REQUEST['id']` -> :73 interpolation into
    # $campaign->db->query(...) args.  Upstream quotes via
    # $campaign->db->quote.  Native detection zero engine change (core
    # $_REQUEST source + framework sink).  PB three-segment proof task
    # 7531 ($_REQUEST member access code=1, concat@73 code=1, query
    # op@76 code=1).  Proof scan task 7531 (3-file repro): 2 x 1006 =
    # GT :76 + TP sibling :90 (same $campaign_id second query, same
    # advisory fix, no separate CVE assigned):
    'PopupCampaignRoi.php': {'1006': 2},

    # CVE-2026-69140 repro (suitecrm69140/, byte-faithful 7.15.1):
    # Documents GetLatestRevision SQLi (GHSA-xg3m-xvc9-j55j, CVSS 8.3) — :53
    # `{$_REQUEST['get_latest_for_id']}` string interpolation directly
    # in the ->query(...) call.  Upstream moves it to
    # `$safe_id = quote(...)`.  Native detection zero engine change
    # (core $_REQUEST source + framework sink).  PB three-segment proof
    # task 7532 (interp node@53 code=1, query op@54 code=1).  Proof
    # scan task 7532 (3-file repro): GT :54 exact 1 x 1006:
    'GetLatestRevision.php': {'1006': 1},

    # CVE-2026-61649 repro (suitecrm61649/, byte-faithful 7.15.1):
    # Home dashlet RSS SSRF (GHSA-r665-27q3-wvg8, CVSS 7.7) —
    # MySugar::displayDashlet :146 $current_user->getPreference
    # ('dashlets', ...) store read (Fix 155a second-order source; the
    # same $dashlets array is also member-merged from $_REQUEST at
    # :160 sortOrder/orderBy) → :168 dynamic
    # `new $dashlets[$id]['className']($id, isset(...) ?
    # $dashlets[$id]['options'] : array())` (Fix 155b ternary value-
    # arm DFG + 155f branch-actual arm expansion at the 52s bridge) →
    # RSSDashlet ctor $def (Fix 155d dynamic-new ctor sites + 155e
    # param/arg positional matching — the bridge previously read a
    # nonexistent node 'index' attr and always matched arg0) →
    # $this->url write :75 inside a guard branch (Fix 155a own-
    # ancestor walk) → display :103 getRSSOutput($this->url) → :161
    # validate_external_host guard — a CONDITIONAL check, not a
    # sanitizer; the CVE itself is the stripos() substring bypass OF
    # this guard, so the sink must stay reported — → :165
    # file_get_contents (CVI 1002).  Upstream 7.15.2/8.10.2
    # (a11f5018 + d6bca97) replaces the guard's stripos hostname
    # containment with exact host equality.  Zero rows before Fix
    # 155a-f.  Proof scans: mini task 7725 row 22232 (8-file); 5-file
    # repro trial task 7726 row 22235.  The 2 MySugar.php echo-
    # passthrough rows (:175 $contents = $dashlet->display(), :204
    # displayScript — fetched-RSS second-order echo) are real-shaped
    # but carry no advisory row: MySugar.php is deliberately NOT in
    # expectations (count is minimum, not exact, per Fix 122):
    'RSSDashlet.php': {'1002': 1},

    # CVE-2026-69136 repro (suitecrm69136/, byte-faithful 7.15.1):
    # EmailTemplates handleAttachments authenticated SQLi
    # (GHSA-3mjp-45mc-3256, CVSS 7.1) — handleAttachments :393
    # `foreach ($_REQUEST['remove_attachment'] as $noteId)` (the
    # advisory's remove_attachment POST ARRAY; entryPoint.php
    # clean_incoming_data array_map('securexss') rewrites
    # $_REQUEST but only HTML-encodes — SQL metacharacters
    # survive) → :394 concat `'UPDATE notes SET deleted = 1
    # WHERE id = \''.$noteId.'\''` → :395 `$focus->db->query($q)`
    # (CVI 1006, reported at :396).  Upstream 7.15.2/8.10.2 wraps
    # the element in `$focus->db->quote($noteId)` — the ONLY
    # changed line in the whole file (diff verified against the
    # v7.15.2 tag), proving the interpolation is the live sink.
    # Native detection zero engine change (core $_REQUEST
    # array-member source + foreach value binding + Fix 146a
    # suitecrm DBManager query sink).  First-order single-file
    # chain: no cross-file edges needed, so the 3-file repro
    # (GT file + composer.json + suitecrm_version.php markers)
    # is sufficient — 69140/61653 flat-repro precedent.  Proof
    # scans: 5-file mini task 7758 row 22324 + trimmed 3-file
    # repro task 7759 row 22325 (identical reason
    # "superglobal '$_REQUEST' (via member chain from
    # 'remove_attachment')").  The 4 include/formbase.php
    # sibling rows seen in the 5-file mini (2x1013 header
    # return_url/return_action open-redirect family + 2x1000
    # json-encoded ajax echo) are real-shaped, carry no advisory
    # row and are NOT in the repro — 69135 1013-sibling
    # convention, deliberately not asserted:
    'EmailTemplateFormBase.php': {'1006': 1},

    # CVE-2026-63213 repro (suitecrm63213/, byte-faithful 7.15.1):
    # SuiteCRM Upgrade Wizard commit path traversal (GHSA-wfvr-mpq2-257w,
    # CVSS 7.2, CWE-22) — the commit flow trusts the hidden
    # $_REQUEST['zip_from_dir'] / ['zip_to_dir'] (:161-:171) and
    # $_REQUEST['copy_'.$iii] (:246); clean_path() normalises separators
    # but does NOT reject traversal sequences, so the values flow via
    # string interpolation into clean_path("$sugar_home_dir/$zip_to_dir/
    # $file_to_copy") (:252) and reach the file-operation sinks of the
    # copy loop: copy($dest_file,$rest_file) :266, copy($src_file,
    # $dest_file) :270 (the advisory's GT sink — copy extracted package
    # files outside the intended destination), copy($rest_file,$dest_file)
    # :277, unlink($dest_file) :279 — all CVI 1017.  Upstream 7.15.2 /
    # 8.10.2 (d6bca97, +28/-2 in this file only) wraps all three
    # parameter families in validate_safe_path() plus is_path_within_dir()
    # containment on src_file/dest_file — the guards sit exactly on this
    # chain, proving it live.  Native detection zero engine change (core
    # $_REQUEST sources + CVI_1017 copy/unlink sink family).  Proof scan
    # 3-file mini task 7790: rows 22327-22330 (fix-guarded family) +
    # 22331 :438 unlink($uh->filename) (second-order via
    # UpgradeHistory::retrieve($_REQUEST['previous_id']), NOT guarded
    # upstream — real second-order shape, included in the count which is
    # a minimum per Fix 122).  The 3 print rows (:520/:527/:536,
    # $install_type / $file_action / $files_to_handle echo of request
    # data) are real-shaped reflected XSS with no advisory row —
    # 69135/69136 no-advisory convention, NOT asserted:
    'UpgradeWizard_commit.php': {'1017': 5},

    # CVE-2026-133968 repro (monailabel/, byte-faithful 0.8.5, 18 files
    # md5-verified against the v0.8.5 tree + requirements.txt fastapi
    # marker): MONAILabel PUT /datastore/image directory traversal with
    # resultant RCE (GHSA-qc22-rmgc-vg94, CVSS 9.8, CWE-24, exploited
    # in the wild since 2026-09; fix = PR #1915 / 0.8.6).  Chain:
    # endpoints/datastore.py:69 add_image route — ``image: Optional[str]
    # = None`` FastAPI scalar query param -> image_id (:75) ->
    # instance.datastore().add_image(image_id, ...) (:86) ->
    # datastore/local.py:434 add_image -> name = _filename(image_id,
    # ext) (:440) -> dest = realpath(join(image_path(), name)) (:441)
    # -> shutil.copy(image_filename, dest) (:445, GT sink, row 22376
    # repro task 7834).  Sibling GT: save_label route param ``tag``
    # -> local.py:476 save_label -> label_path = label_path(label_tag)
    # (:495) -> os.makedirs(label_path) (:501) + shutil.copy
    # (label_filename, dest) (:502) — the 0.8.6 fix's _confine_path
    # explicitly covers BOTH (labels_root + dest), proving the label
    # tag family in-scope.  Engine work (Fix 156a-d, this commit):
    # 156a FastAPI scalar route params are sources (query/form/header
    # slots, scalar-hint + route-decorator discriminators; UploadFile
    # Fix 85 / Pydantic body Fix 118 already existed); 156b bare-name
    # DIRECT call binds same-file module-level function first (the
    # endpoint helper ``add_image(...)`` was hijacked by the abstract
    # Datastore.add_image method across files); 156c CVI_7005 const
    # veto requires ALL args const (shutil.copy(image_file, dest) has
    # const-ish arg0, tainted arg1); 156d realpath/os.path.realpath
    # removed from the GLOBAL repair table — canonicalization is NOT
    # sanitization, the 0.8.6 fix itself keeps realpath and adds a
    # commonpath containment CHECK on top (PHP keeps its svid-scoped
    # LFI repair via rules/tamper/php/_base.py).  Read/delete-side
    # TP-family rows (not separately asserted, minimum semantics):
    # endpoints FileResponse :147/:158 (download_image/download_label
    # — traversal id registered by the add_image write makes
    # objects.get(image_id) resolve, so the read side chains);
    # generic.py:50/:52 remove_file rmtree/unlink (remove_label
    # tag path); generic.py:144 file_checksum open.  Known FP family
    # documented, NOT in expectations: local.py:132/:143/:144/:673/:687
    # (ctor/refresh makedirs+open — object-store over-approx:
    # ``self._datastore.objects[image_id] = ...`` pollutes receiver
    # reads; label_path(tag) summary taints constant-tag call sites)
    # and auth.py:39 requests.get 7004 (realm_uri from settings/env,
    # config-driven, not request-tainted).  Proof scans: mini task
    # 7832/7833 14 rows; repro dry-run task 7834 rows 22373-22386.
    # 2026-12-02 adjudication (CVE-2026-32871 Fix 167j):
    # expected 8 -> 6.  The python method self-alignment fix (167j) binds
    # the ``label_path(tag)`` formal ``tag`` to its ACTUAL constant argument
    # (DefaultLabelTag.FINAL/ORIGINAL) instead of leaving it unbound at
    # one-arg call sites — killing exactly local.py:143/:144, the
    # "label_path(tag) summary taints constant-tag call sites" FP family
    # documented at registration (source-verified: tag is a compile-time
    # enum constant, no request input reaches :143/:144).  Causality proof:
    # task 8576 (167j in) = 6 rows, task 8577 (167j reverted) = 8 rows.
    # GT TP rows :445/:501/:502 and the :132/:673/:687 family intact;
    # flicker row :232 also dies with 167j.  Per the CVE-2026-69134
    # source-verified-FP expectation-correction precedent.
    'local.py': {'7005': 6},
    'datastore.py': {'7005': 2},
    'generic.py': {'7005': 3},

    # CVE-2026-103935 (OpenEMR < 8.3.0 stored XSS, Fix 159): interface/
    # forms/transfer_summary/new.php + functional_cognitive_status/new.php
    # render stored DB values (form_transfer_summary.transfer_to / form_
    # functional_cognitive_status.code+codetext via formFetch/sqlFetchArray
    # second-order sources) through text() = htmlspecialchars(ENT_NOQUOTES)
    # inside double-quoted HTML value attributes — the escape leaves `"`
    # intact so a stored `"` breaks out of the attribute (quote-breakout
    # event-handler injection).  Upstream 8.3.0 d301444f converts exactly
    # these 5 sites to attr() (ENT_QUOTES): FCS new.php 157/159/189/191 +
    # TS new.php 103 — byte-faithful to v8_2_0.  Fix 159 = the
    # echo#attr-noquotes-sentinel (Fix 70k doctrine, isolated sub-pass):
    # gate 1 call already taint_type='safe' (Fix 106 openemr repair-set
    # "text" entry), gate 2 callee in _NO_QUOTES_ESCAPERS, gate 3 raw-line
    # attribute-context regex (callee-anchored so a textarea-body text()
    # like FCS :173 never matches — the 159b fix, proven by scan3 task
    # 8035 producing row 22709 and scan4 task 8036 not reproducing it),
    # gate 4 escaper-arg controllable.  Discriminator: the root mixed scan
    # contributes 0 rows for this case (no framework → sqlFetchArray/
    # formFetch sources unresolved), and in the openemr/ scan the repair
    # set kills the generic echo rows on the 5 GT lines — so >=5 CVI-1000
    # rows on new.php can ONLY come from the sentinel; if it regresses,
    # only the 2 generic FP rows (FCS :168 ternary-literal / :169 $key+1
    # arithmetic — echo of literal/numeric arms, documented, NOT asserted
    # beyond this note) remain and the gate fails.  Repro layout:
    # forms-103935/ self-contained (6 files x 2 form dirs + composer.json
    # + library/api.inc.php for the formFetch source-summary; deliberately
    # no library/htmlspecialchars.inc.php / sql.inc.php — no duplicate
    # defs in the shared openemr/ scan, gate 1 rides the framework repair
    # set).  Proof: mini task 8036 rows 22707-22712 (5 GT + 2 FP):
    'new.php': {'1000': 5},

    # CVE-2026-124479 (OpenEMR < 8.4.0, GHSA-xgxv-36g2-hq5g): REST
    # document download arbitrary local file read.  downloadFile:160
    # `$results = $this->documentService->getFile($pid, $did)` returns
    # `['file' => $document, ...]` where `$document = (new \C_Document())->
    # retrieve_action(...)` fetches STORED UPLOADED DOCUMENT BYTES
    # (second-order source, Fix 161a C_Document.retrieve_action), and
    # :161 `new BinaryFileResponse($results['file'], ...)` (Fix 161b
    # CVI_1017 sink) treats those bytes as a FILESYSTEM PATH: an
    # authenticated uploader stores an absolute pathname (e.g. the
    # sqlconf.php location) as document content, then downloads it and
    # Symfony streams the local file at that path.  Upstream v8_4_0
    # replaces the response with `new StreamedResponse(fn () => echo
    # $bytes)` — the fix comment states "BinaryFileResponse's first
    # constructor argument is a filesystem path"; bytes go to a
    # callback, keeping the response class out of the filesystem.
    # Byte-faithful v8_2_0 4-file repro (md5: DocumentRestController
    # 8520f686, DocumentService cd3e726e, C_Document bddd6a93 — all
    # tag-verified) with composer.json marker at the scan root.
    # Line-number contract: sink at :161 — lphply 2.2.13 (Fix 158
    # t_php_COMMENT attribute-block lineno double count, +1 per #[OA]
    # block, 3 blocks here) corrected the 2.2.12 :164 drift; task 8114
    # (2.2.12, :164) vs task 8120 (2.2.13, :161) prove it.  Ablation
    # controls (task 8122/8121-order): mini-nosql (sqlQuery -> literal)
    # still detects with reason 'retrieve_action'; mini-noret
    # (retrieve_action -> literal) still detects with reason 'sqlQuery'
    # via the array-return member writeback — both channels are
    # second-order sources so the verdict stands; which reason is
    # reported is traversal-order dependent (known W1 debt).  The 6
    # C_Document.class.php sibling rows are real-shaped, carry no
    # advisory row and are NOT asserted (69136 convention): :282
    # fopen($_FILES tmp_name) FP (PHP-controlled upload temp path);
    # :393/:394/:419 note_action_process couch temp-file write/
    # fwrite/unlink (receiver passthrough of stored url_file —
    # createDocument embeds upload $fname/$_GET[higher_level_path]);
    # :715/:889 echo ciphertext/filetext under attachment +
    # application/octet-stream — no XSS execution context:
    'DocumentRestController.php': {'1017': 1},
    # Fix 162a-h (CVE-2026-62643 Roundcube <1.7.2 SSRF, CVSS 7.2): email
    # HTML <link href> → washtml_link_callback $attribs (162b callback-
    # param source) → $_SESSION['modcssurls'] double-subscript store→read
    # bridge (162a) → modcss.php $realurl → $client->get($realurl)
    # GuzzleHttp\Client sink (162 qualified CVI_1001 + typed-receiver
    # use-alias candidate).  162h is the corpus-scan proof point: the safe-
    # call DFG cut deleted ALL dfg in-edges of the modcss get op (4/8
    # same-name 'get' defs legitimately safe stamped the bare-name hub),
    # so the typed-receiver fallback walks op--ast-->callee identifier
    # <--member--$receiver instead of dfg edges (scan11 task 8228 row
    # 23372 = full-corpus detection; mini task 8225 row 23286 pre-162h
    # because the mini has only 1 non-safe same-name def).  Byte-faithful
    # 1.7.1 mini (13 files, composer.json marker at scan root, md5
    # fb0323520ecf33a79db8ce1043a274cc on modcss.php); frozen from subdir
    # scan task 8229.  Sibling rows are the mini's stable family output.
    'modcss.php': {'1001': 1},
    'rcmail_output_html.php': {'1000': 2, '10003': 1},
    'rcube.php': {'1017': 1},
    'rcube_message.php': {'1000': 1, '1017': 2},
    'rcube_text2html.php': {'1002': 1},

    # Fix 163a/164/164b/164c (CVE-2026-48939 iCagenda <4.0.8 unauth
    # arbitrary file upload → RCE, CVSS 10.0, KEV): Joomla extension
    # (com_icagenda) corpus.  GT chain: SubmitController::submit (token
    # check only, no authz in 4.0.7) → SubmitModel::submit:592
    # $jinput->files->get('jform') — the FILES bag (Files::get overrides
    # the filter, returns the decoded raw file array; framework source
    # verified Joomla\Input\Files) → $files['file'] → :616
    # frontendFileUpload($file) → $filename=$file['name'] (extension
    # preserved, .php kept) → File::upload($src,$dest,false) :1482 —
    # Joomla's move_uploaded_file equivalent (Fix 164 CVI_1016 qualified
    # vocab + tamper joomla.py EXTRA_SINKS line).  Fix 4.0.8 wraps
    # MediaHelper::canUpload($file) authz gates around both call sites —
    # an authorization fix, NOT a data-flow break, so the 4.0.8 file is
    # not forbidden material (statically the taint remains; the 4.0.7
    # byte-faithful mini carries the expectation, md5
    # 0953c45703a3ee9aecb3f91d5f0d3008, dry-run task 8274 rows
    # 23466/23467).  :1388 is the IMAGE arm (frontendImageUpload —
    # stringToSlug + getimagesize mimetype forcing) in the same
    # byte-faithful file: engine-correct detection of the same primitive,
    # source-validated as not exploitable (FP, documented; included in
    # the count — minimum per Fix 122).  Fix 163a is the perf half:
    # _trace_return_value path enumeration budget (icagenda
    # RegistrationsModel::getContent = 4.5M+ recursive calls, scan
    # never finished; scan4 task 8270 first completed scan 113s, task
    # 8271/8273 118s).
    'SubmitModel.php': {'1016': 2},
    # Fix 168a/168b (CVE-2025-63601 Snipe-IT <8.3.3, post-auth backup
    # restore RCE, CVSS 9.x): an uploaded malicious backup zip is restored
    # by `php artisan snipeit:restore` — RestoreFromBackup::handle walks
    # ZipArchive entries (statIndex/getStream) and, pre-8.3.3, the
    # dirs-whitelist match (strrpos on the entry name) had NO extension
    # gate, so an entry named public/uploads/assets/pwn.php lands in the
    # web-served dir with attacker content → webshell RCE.  Fix = v8.3.3
    # PR 17966 (allowed_upload_extensions_array gate + SVG sanitize — a
    # policy fix, NOT a taint cut: the extraction loop is byte-identical
    # post-fix, so no fixed-shape FORBIDDEN is possible).  Engine chain:
    # ZipArchive member reads as CLASS-qualified builtin sources (Fix
    # 168a builtin_class_source_members, matched only on `new
    # ZipArchive()`-typed receivers via Fix 168b new-expr walk in
    # knowledge_bridge) → getStream@495 → fgets@501 → fwrite@502 (GT,
    # arbitrary-file-write content arm); the entry-NAME path arm dies at
    # basename() (path sanitization — correct: the vulnerability is the
    # extension policy, not traversal).  SQL-restore arms :141 (SQLStreamer
    # line_aware_piping) and :446 (legacy direct pipe) are the same
    # sink family on the same file (backup SQL → mysql stdin).  The two
    # 1000 print rows (:111/:118 — CLI table-name diagnostics) are
    # no-advisory CLI output, not in the expectation (63213 precedent).
    # Byte-faithful app/Console/Commands/RestoreFromBackup.php from
    # v8.3.2 (md5 6a6453e9f8f817af08737e9f8b94e1a5); dry-run task 8463
    # rows 23754-23756; corpus proof task 8439 row 23751.
    'snipeit/RestoreFromBackup.php': {'1017': {141, 446, 502}},
    # Fix 169a/169c/169d (CVE-2024-44065 Cloudlog 2.6.15 <2.6.16 unauthenticated
    # blind SQLi via the Logbook advanced search, CVSS 9.8): GT chain
    # Logbookadvanced::index:115 qsoresults=xss_clean($this->input->post(
    # 'qsoresults')) (xss_clean is NOT an SQL sanitiser — Fix 169b) →
    # $this->logbookadvanced_model->searchDb($searchCriteria) (Fix 169a
    # explicit-this receiver binding) → Logbookadvanced_model::searchDb:202
    # $limit ← $searchCriteria['user_id'] array level → :230 "LIMIT $limit"
    # → :232 $this->db->query($query).  The framework source leg is
    # CodeIgniter's CI_Input accessors (Fix 169c source registration).
    # Byte-faithful 3-file focus from 2.6.15 (md5-verified); line-locked so
    # sibling rows cannot mask GT loss (Fix 71 doctrine).
    # Live: task 8842 rows 1004@232 (169a-d); task 8890 rows 1004@{232,282}
    # with Fix 169e (framework request-source accessor callee judged inside
    # the analyzer BFS, chain step `framework_source_member` accepted as
    # request-origin evidence by the Fix 71c/149d DB-probe origin gate).
    # The :282 export_to_adif ORDER BY sibling (ctrl:183 sortorder=
    # xss_clean($this->input->post('sortorder')) → :186 getQsosForAdif arg3
    # → getSortOrder explode → "ORDER BY ... $sortorder[1]" → :282
    # db->query) is the same family and real; asserted since 169e.
    # The former arg#1 bind-parameter rows (model :14, User_options_model
    # :15/:27) are killed by Fix 169f (CodeIgniter BIND_ARGS: db->query arg1
    # is the driver-escaped bind list) — User_options_model is locked to 0
    # in FORBIDDEN below.
    'cloudlog/application/models/Logbookadvanced_model.php': {'1004': {232, 282}},
    # Fix 172 (CVE-2024-57521 RuoYi <=4.7.9 /tool/gen/createTable SQL
    # injection, CVSS 10.0): POST parameter ``sql`` → GenController.create
    # (@PostMapping, UN-ANNOTATED parameter — implicit @RequestParam, Fix
    # 172d Spring handler parameter source) → SQLUtils.parseStatements(sql)
    # → createTableStatement.toString() (Fix 81 zero-arg receiver
    # passthrough) → GenTableServiceImpl.createTable:163
    # ``genTableMapper.createTable(sql)`` → GenTableMapper.xml
    # ``<update id="createTable">${sql}</update>`` (raw ``${}`` interpolation
    # — Fix 172a MyBatis mapper discovery nominates the interface method as
    # CVI 6071 and gates the walkable args to the ``${}``-referenced
    # parameter; Fix 172c stops the 52t-2 bare-name fallback from binding
    # the unrelated static ``WorkbookFactory.create(is)`` onto
    # GenController.create).  SqlUtil.filterKeyword is a bypassable
    # keyword blacklist (the CVE is its %0B bypass, upstream fix ddd858ca
    # only adds \u000B to the regex) — never a taint sanitiser, so no
    # fixed-shape FORBIDDEN exists for this CVE.  Byte-faithful 6-file
    # focus from tag v4.7.9 (4f5bf990), line-locked.
    # Live: task 8990 rows 6071@163; with Fix 172d disabled → 0 (task 8994).
    'ruoyi/ruoyi-generator/src/main/java/com/ruoyi/generator/service/impl/GenTableServiceImpl.java': {'6071': {163}},
    # Fix 172c live positive inside the hijack control tree: a Spring
    # handler parameter reaching the same nominated ``${sql}`` mapper sink
    # must report (proves the nomination is live in ruoyi-hijack/, so the
    # HijackService.java zero below is not vacuous).  task 8992.
    'ruoyi-hijack/generator/HijackController.java': {'6071': {18}},
    # Fix 172a arg-position gate on a MULTI-parameter mapper (takeover
    # control, 2026-12-04): GenArgsMapper.updateComment(comment, tableName)
    # interpolates only the SECOND parameter (${tableName}); the first is a
    # #{} bind.  Only the ${} argument is a SQL surface, so the tainted
    # #{} argument in BindFirstController must NOT report (FORBIDDEN) while
    # the ${} argument in DollarController must (line-locked 18).  The
    # inherited gate was a silent no-op (FQ-key lookup + swallowed NameError):
    # dead gate = BindFirst row (task 8997); live gate = Dollar only, tasks
    # 8999/9000 deterministic.
    'ruoyi-args/generator/DollarController.java': {'6071': {18}},
    # CVE-2025-58360 (GeoServer <2.25.6 / 2.26.0-2.26.2, GEOS-11682 /
    # GHSA-fjf5-xgmq-5525, CVSS 9.8): the WMS POST SLD body reader
    # SLDXmlRequestReader.read(request, reader, kvp) hands the request-body
    # Reader to ``Styles.handler(fmt).parse(reader, version, null, null)``.
    # GeoServer's StyleHandler contract (org.geoserver.catalog.StyleHandler)
    # only installs an EntityResolver on the underlying GeoTools parser when
    # the LAST argument is non-null — a null literal there parses external
    # entities (XXE: file read / SSRF / DoS).  New rule CVI 6083: QUALIFIED
    # StyleHandler.parse/validate sink names (bare parse/validate never
    # match: SLDHandler's own SLDParser/SAXParser calls and
    # ResourcePool's Schemas.parse stay out) + a parameter-position gate —
    # report only when the EntityResolver argument is the null literal and
    # arg0 is not a constant.  Sibling readers in this tree already pass the
    # catalog resolver (GetMapXmlReader:187 / CapabilitiesXmlReader:52 /
    # GetMapKvpRequestReader:1129); non-request inputs with a null resolver
    # (StyleGenerator:153 template string, GeoServerDataDirectory:692
    # catalog file) carry no taint and stay out.  Upstream fix ebe34ef8
    # (PR #8192, 2.25.6) passes
    # ``wms.getCatalog().getResourcePool().getEntityResolver()``.
    # Byte-faithful 8-file focus from tag 2.25.5 (sparse tree, real maven
    # paths + module poms), line-locked: full-tree evidence task 9125 row
    # 24148 (1545 java files, the only 6083 row); mini task 9123 row 24093;
    # gate-layout dry run task 9126 row 24161.
    'geoserver/src/wms/src/main/java/org/geoserver/sld/SLDXmlRequestReader.java': {'6083': {42}},
    # CVE-2026-120705 (GeoServer <2.27.7, GHSA-39mw-5chv-jh47 / GEOS-12199,
    # CVSS 8.6): WFS 2.0 stored-query compilation hands attacker text to the
    # GeoTools XSD parser without an EntityResolver.  KVP GetFeature
    # ``storedquery_id=...&id=<payload>`` → GetFeatureKvpRequestReader
    # .buildStoredQueries:261 copies the raw ``id`` into the StoredQueryType
    # parameter → DefaultWebFeatureService.getFeature → GetFeature.run →
    # processStoredQueries:950 ``storedQuery.compile(sq)`` →
    # StoredQuery.compile(StoredQueryType query):241-263: ``sb = new
    # StringBuffer(qe.getValue())`` then ``sb.replace(i, i+len, p.getValue())``
    # for every ``query.getParameter()`` and finally
    # ``Parser p = new Parser(new WFSConfiguration()); p.parse(new InputSource(
    # new StringReader(sb.toString())))`` with no setEntityResolver — external
    # entities / xi:include resolve with the parser defaults (file read, SSRF).
    # Upstream fix be516f34 (PR #9928, 2.27.7) adds
    # ``p.setEntityResolver(getEntityResolver())`` right after ``new Parser``
    # (and the same in StoredQueryProvider.parseStoredQuery(Resource, Parser)).
    # New rule CVI 6084: QUALIFIED org.geotools.xsd.Parser.parse sink (bare
    # parse never matches; DocumentBuilder/SAXParser stay with 6083/6007) +
    # a receiver-repair gate keyed on the receiver identifier: silent only when
    # the same receiver got ``setEntityResolver(<non-null>)`` before the sink
    # line (``setEntityResolver(null)`` literal = still vulnerable); a const
    # arg0 is not reported.  Receiver type gate: the scanner compares
    # qualified sink names case-insensitively (PHP semantics), so a variable
    # merely NAMED ``parser`` (ElevationParser / TimeParser / SAXParser) also
    # reaches this rule — the rule only accepts a receiver that is a Parser
    # constructed in the same method body (``Parser <recv> = new Parser(...)``
    # before the sink); a Parser-typed PARAMETER receiver is the caller's
    # responsibility (WfsXmlReader.read installs the resolver before handing
    # the instance to WFSXmlUtils.parseRequest) and is not reported.  Engine
    # unchanged: the taint reaches ``sb`` through StringBuffer.replace
    # writeback from ``p.getValue()`` ← loop var ←
    # ``query.getParameter()`` (framework call source, servlet registry).
    # Byte-faithful 5-file focus from tag 2.27.6 (StoredQuery / GetFeature /
    # DefaultWebFeatureService / WebFeatureService / WfsXmlReader + real
    # gs-wfs pom.xml marker), line-locked: dev mini task 12 (row 9 at :263,
    # the only 6084 row; HEAD engine, rule only).  Gate-off A/B task 10 also
    # fires the hardened WfsXmlReader.java:76 (row 7) — the gate is live, not
    # vacuous.  Full-tree evidence: /tmp/cve-2026-120705 baseline task 9221
    # (HEAD, no rule) 0 rows in StoredQuery.java; first full rescan with the
    # rule (worktree task 9, 66 rows = baseline 62 + 5) fired 6084 at five
    # sites — the GT plus 4 FPs (ElevationKvpParser:35, TimeKvpParser:38,
    # ReaderUtils:600 which stole the 6007 SAXParser.parse row,
    # WFSXmlUtils:95 parameter receiver) — which is what the receiver type
    # gate removes.  Engine side, Fix 176 then stopped find_sinks from
    # nominating ``<var>.parse`` for a class-qualified rule when the
    # receiver's declared java type contradicts the variable name: the
    # javax SAXParser at ReaderUtils.java:600 had been shadowed by the 6084
    # nomination (rule declined -> the line lost its 6007 row); focused
    # A/B (6-file focus, HEAD engine vs Fix 176): HEAD -> only the StoredQuery
    # row, Fix 176 -> + 6007 SAXParser.parse at ReaderUtils.java:600 (dev
    # tasks 17/18).
    'geoserver-wfs/src/wfs/src/main/java/org/geoserver/wfs/StoredQuery.java': {'6084': {263}},
    # CVE-2025-30220 (GeoTools gt-xsd-core, GHSA-826p-4gcg-35vw, CVSS 9.1):
    # org.geotools.xsd.Schemas loaded schemas through Eclipse XSD / EMF
    # (XSDResourceImpl over JAXP) with NO EntityResolver — external entities
    # fully enabled on the schema parser.  org.geotools.xsd.Parser hands the
    # request XML to ParserHandler (a DefaultHandler2); a
    # ``parser.setEntityResolver(allowList)`` on the main document does not
    # cover the schema load that the root element's ``xsi:schemaLocation``
    # triggers: ParserHandler.startElement(uri, localName, qName, attrs):336
    # → loadSchemas(uri, attrs):341 → getSchemaLocations(attrs):529 →
    # ``attrs.getValue(i).split(" +")``:724 → ``location = locations[i+1]``:543
    # → ``Schemas.validateImportsIncludes(location, locators, resolvers)``:579
    # and ``Schemas.parse(location, locators, resolvers, uriHandlers)``:587.
    # Upstream fix fb60f28c1b (32.3 / 31.7 / 28.6.1) adds an EntityResolver
    # parameter to Schemas.parse / validateImportsIncludes / findSchemas and
    # passes the handler's own entityResolver field at both call sites
    # (XSD.buildSchema passes its injected field too).
    # New rule CVI 6085: QUALIFIED Schemas.parse / validateImportsIncludes /
    # findSchemas sinks (bare parse never matches; JDK SAXParser.parse /
    # DocumentBuilder stay with 6007, org.geotools.xsd.Parser.parse with 6084)
    # + a fix-shape gate keyed on the resolver argument position of the
    # post-fix overload (parse #4 / validateImportsIncludes #3 /
    # findSchemas #1): a non-null expression there = hardened, silent; a
    # ``null`` literal = still vulnerable; a const arg0 (hard-coded schema
    # location) is not reported.  Engine side, three gaps closed: Fix 177a
    # registers SAX ContentHandler callbacks (startElement/endElement/
    # characters/processingInstruction on classes implementing ContentHandler
    # or extending DefaultHandler/DefaultHandler2/HandlerBase) as
    # request-content sources — the ``Attributes`` argument is the document;
    # Fix 177b resolves java chained String transforms
    # (``attrs.getValue(i).split(" +")`` has a call-expression receiver, no
    # declared type) through the typed ``String.<method>`` receiver-flow
    # entry instead of the bare positional ``split`` entry (whose arg0 is the
    # separator) — the chain previously died as code=3 at :724; Fix 177c
    # stops the dfg return-value walk from descending into java nested
    # methods / lambdas (anonymous-class bodies own their returns): before
    # it, ``dependency.createSchemaLocationResolver()`` absorbed the
    # anonymous SchemaLocationResolver's ``return locationUri`` and every
    # LHS of that factory call (XSD.buildSchema ``resolver`` → the
    # ``resolvers`` list argument of Schemas.parse :238) inherited a
    # parameter taint — a 6085 row on a class-constant schema location.
    # Byte-faithful single file from tag 32.2 (ParserHandler.java), line-
    # locked: dev mini task 5 (rule + 177a/b, HEAD dfg) rows :579/:587;
    # task 11 after Fix 177c = the same two rows.  Falsification legs:
    # rule only → 0 rows (task 1: Attributes is not a source); rule + 177a
    # → 0 (task 2: split returns inconclusive); rule + 177a + 177b → 0
    # (task 3: PB reaches code=1 'receiver attributes.getValue (split)' but
    # the rule main() declined on the scanner's resolved_value picking the
    # ``String location = null;`` initialiser — rule fixed to trust only
    # quoted literals / const nodes); A/B with 177a removed → 0 (task 7).
    # Full-tree evidence (/tmp/cve-2025-30220): baseline task 9272 (HEAD,
    # no rule) 13 rows, Schemas.* zero; first full scan with the rule
    # (worktree task 9, 16 rows) fired 6085 at three sites — the two GT
    # rows plus XSD.java:238 (``Schemas.parse(getSchemaLocation(),
    # locators, resolvers)``, class-constant location) whose chain ran
    # through ``resolvers`` ← the anonymous-class return leak — the Fix
    # 177c row.  After 177c (task 13): 14 rows = 12 baseline + the two GT
    # rows; the 13th baseline row Schemas.java:483 6007 (``parser.parse(
    # location, validator)`` in validateImportsIncludes) was found ONLY via
    # the same leak (arg1 ``validator`` ← ``new SchemaImportIncludeValidator
    # (locators, resolvers)``; arg0 ``location`` was code=3 before and
    # after) — a historical FP-chain row on a TP line whose legitimate path
    # (param ← ParserHandler:579 → ``q.add(location)`` → ``q.removeFirst()
    # `` → :483) is cut by the java LinkedList collection write-back gap
    # (separate campaign).  Fixed arm gt-32.3 (task 10 / v2 task 14): 13
    # owned rows, 0 × 6085 — the same :579/:587 lines pass the handler's
    # entityResolver field (active negative: debug shows sink bound + source
    # reachable, main() False on the non-null resolver argument).
    'geotools-xsd/modules/extension/xsd/xsd-core/src/main/java/org/geotools/xsd/impl/ParserHandler.java': {'6085': {579, 587}},
    # CVE-2026-133637 (Apache Struts S2-081, CVSS 8.8): struts2-bean-validation-plugin's
    # BeanValidationInterceptor.addBeanValidationErrors (6.12.0, byte-faithful)
    # handed the Bean Validation provider message to the Struts text lookup:
    #   :139  String key = constraintViolation.getMessage();   // provider interpolates
    #                                                             the SUBMITTED value
    #                                                             (${validatedValue})
    #   :141  message = validatorContext.getText(key);        // bundle miss → default
    #                                                             message = key →
    #                                                             TextParseUtil.translateVariables
    #                                                             OGNL evaluation → RCE
    # Source side = Fix 178a: `ConstraintViolation.getMessage()` is a TYPE-qualified
    # builtin source member (Fix 79 typed-receiver arm; the bare name never matches,
    # so `exception.getMessage()` stays clean).  Sink = rule CVI 6086 (qualified
    # ValidatorContext/TextProvider/... .getText, arg0 key must be non-constant).
    # Fix 178b: the rule declares arg_only_taint — the receiver is never the tainted
    # party, so the scanner's whole-node receiver fallback is skipped (it walked the
    # fluent back-edge of `validatorContext.addActionError(message)` into an
    # unresolved-call passthrough on the FIXED tree).  The GT is framework-independent
    # (builtin typed source member): the case dir carries only the plugin pom and
    # detects as Unknown Framework, while the full 6.12.0 corpus detects Struts2.
    # Fix 178c: on the FULL tree the source call op was vetoed by the analyzer's
    # bare same-name safe route (core's ValidatorSupport.getMessage is summarised
    # "safe"; the op's own taint_type="source" annotation now wins, java-gated) —
    # without it this case fires alone but the plugin call site is lost when
    # xwork2 core is in the same scan.  The 26 framework-internal getText
    # delegation rows the full 6.12.0 tree adds (CompositeTextProvider / TextProviderSupport /
    # DelegatingValidatorContext / ActionSupport / TextProviderHelper, reached through
    # this call site's argument binding; full-arm task 22) never appear here: the
    # case dir has no xwork2 sources.
    'struts2-bean-validation/plugins/bean-validation/src/main/java/org/apache/struts/beanvalidation/validation/interceptor/BeanValidationInterceptor.java': {'6086': {141}},
    # CVE-2026-64618 (Apache Fineract <=1.15.0, CVSS 9.8): POST /v1/search/advance
    # SearchApiResource.advancedSearch(AdHocQuerySearchRequest request) (JAX-RS @POST
    # entity parameter) -> retrieveAdHocQueryMatchingData -> convertToSearchConditions
    # (:252) -> sqlValidator.validate(request.getOutStandingAmountPercentageCondition())
    # (:257, DefaultSqlValidator regex profile accepted SQL metacharacters) ->
    # AdHocQuerySearchConditions.instance(...) -> rm.schema(searchConditions, params)
    # appends the condition straight into the SQL text (:345 `sql.append(" a.percentOut
    # ").append(searchConditions.getOutStandingAmountPercentageCondition())`) ->
    # namedParameterJdbcTemplate.query(rm.schema(...), params, rm) :249.  Fix PR #6153
    # (1.16.1) replaces SqlValidator with the allowlist validateSearchCondition (throws
    # on anything but =,>,>=,<,<=,between).
    # Source side = Fix 179a: a parameter whose declared type is a request-body-bound
    # DTO (@RequestBody / @ModelAttribute / @BeanParam, or the un-annotated entity
    # parameter of a JAX-RS @POST/@PUT/@PATCH method) makes every typed zero-arg
    # accessor call of that type (request.getX(), Lombok-generated, absent from the
    # source) a source; convertToSearchConditions' return then summarises as source.
    # Sink = the existing rule CVI 6043 (JdbcTemplate.query).  Correct line numbers
    # need ljavalang >= 2.1.6 (Ljavalang Fix 65: token positions after a Java 15
    # text block; 2.1.5 reported this sink at :187, every declaration after the
    # swagger `"""` description shifted).  A/B at 2.1.6 on byte-identical copies
    # (dev tasks 9395 HEAD / 9396 Fix 179a): HEAD = :77 only; Fix 179a = :77 + :249.
    # :77 retriveMatchingData -> query(searchSchema(searchConditions), params, rm) is
    # a PRE-EXISTING FP (fires on HEAD too): the tainted @QueryParam "query" reaches
    # only the :search/:hierarchy bind values (params.addValue), searchSchema appends
    # static text blocks — documented, not forbidden (same basename as the GT file).
    # The 1.16.1 tree is NOT negative-control material: the fix is an allowlist gate
    # (data flow intact), the fixed file reports the same shape at :347.
    'fineract-advance-search/fineract-provider/src/main/java/org/apache/fineract/portfolio/search/service/SearchReadServiceImpl.java': {'6043': {249}},

    # CVE-2026-65874 (CVSS 8.8, Apache Fineract <= 1.15.0): GET /api/v1/centers
    # concatenates the caller-supplied `orderBy`/`sortOrder` @QueryParams into
    # the SQL ORDER BY clause (fix 1.16.1 PR#6230/#6277 swaps the bypassable
    # ColumnValidator regex for an InputValidator allowlist + strict ASC/DESC).
    # Chain: CentersApiResource:194-216 @QueryParam orderBy ->
    # SearchParameters.builder()...orderBy(orderBy).sortOrder(sortOrder).build()
    # -> this.centerReadPlatformService.retrieveAll(searchParameters, ...) ->
    # CenterReadPlatformServiceImpl.retrieveAll :356 `order by
    # getOrderBy()` -> :371 jdbcTemplate.query(sqlBuilder.toString(), ...).
    # Two engine blind spots held it at 0 rows (dev tasks 9455/9456 = 0 rows,
    # 9457 = +1 with both fixes): Fix 180a — `this.<field>.<method>()` was
    # claimed by the Fix 154d own-class lookup and hijacked to the ENCLOSING
    # method CentersApiResource.retrieveAll (field/method name collision), so
    # the tainted arg bound to that method's `uriInfo` parameter and the
    # service never received it; Fix 180b — the builder terminal `.build()`
    # is a zero-arg stub-bound call and the unresolved-call passthrough only
    # consults positional args, so builder-carried taint died as
    # "unresolved method — return inconclusive" (java builtin `build` -> [0]
    # = receiver passthrough, Fix 81 doctrine).  The 1.16.1 tree is NOT a
    # negative control (data flow intact, only the validator changes).
    # Only the retrieveAll leg reaches a JdbcTemplate sink directly; the paged
    # leg (:336 paginationHelper.fetchPage) is a separate sink shape.
    'fineract-centers-orderby/fineract-provider/src/main/java/org/apache/fineract/portfolio/group/service/CenterReadPlatformServiceImpl.java': {'6043': {371}},

    # CVE-2025-51742 (CVSS 9.8, jshERP 2.3.1, fastjson 1.2.55, no upstream
    # fix): GET /material/getMaterialEnableSerialNumberList @RequestParam
    # search -> MaterialController:388 JSON.parseObject(search) — an untyped
    # parse, native hit on HEAD (CVI 6037 sink family JSON.parseObject/parse/
    # parseArray).  Same-family blind spot closed by Fix 181
    # (rules/java/CVI_6037.py): 181a — com.alibaba.fastjson.JSONObject and
    # JSONArray extend JSON and inherit the very same static parse API;
    # application code reaches the untyped parse through the subclass name as
    # often as through JSON itself (AccountItemService:197-199
    # JSONArray.parseArray(inserted/deleted/updated) <- POST
    # /accountItem/saveDetials @RequestParam inserted/deleted/updated;
    # DepotItemService:319 JSONArray.parseArray(rows) <- POST
    # /depotHead/addDepotHeadAndDetail|updateDepotHeadAndDetail @RequestBody
    # DepotHeadVo4Body.getRows()).  Those calls were never nominated (first
    # full-tree scan task9515: CVI 6037 = MaterialController:388 only).  181b
    # — the typed-parse veto (parseObject(text, Foo.class) has no autoType
    # surface) is evaluated on the sink call ONLY; matching it against the
    # ±15-line context window killed every untyped parse sitting near a typed
    # one — jshERP's own idiom MaterialService :155 typed
    # parseObject(beanJson, Material.class) then :165 untyped
    # JSON.parseObject(beanJson) lost :165.  181a's veto pattern also lets
    # arg0 carry one level of parentheses (parseObject(map.get("k"), Foo.class)).
    # Three rows come through jshERP's generic dispatcher: ResourceController
    # /{apiName}/add|update (apiName=material) -> CommonQueryManager ->
    # InterfaceContainer.getCommonQuery(apiName) (Spring @Autowired
    # ICommonQuery[] registry keyed by the @ResourceInfo meta-annotation) ->
    # MaterialComponent.insert/update -> materialService.insertMaterial/
    # updateMaterial -> MaterialService:165/:199 JSON.parseObject(beanJson)
    # where beanJson = @RequestParam("info"); GET /{apiName}/list?search= ->
    # *Component.select -> StringUtil.getInfo(search, key) -> StringUtil:217
    # JSONObject.parseObject(search).  The *Component classes have no static
    # call site (Spring collects them by type), so a reference grep misreads
    # them as dead code — they are the runtime dispatch targets.
    # Full-tree A/B on byte-identical 2.3.1 copies: baseline task9515 (HEAD
    # 0c34ba0f) target-domain 190 rows -> fix arm task9522 197 rows, ADDED 7
    # / REMOVED 0 (cmp_mirror.py); dev repro scan task9523 = exactly these 8
    # rows.  The typed parses in UserController (:306/:345 UserEx.class),
    # MaterialCategoryController (:115/:134 MaterialCategory.class) and
    # SerialNumberController (:66/:84 SerialNumberEx.class) stay at 0 — see
    # FORBIDDEN (the CVE-2025-51743/51744/51746 "typed parse" endpoints;
    # fastjson 1.2.55 checkAutoType forces expectClass.isAssignableFrom and
    # the POJOs have no Object/Map/List field -> no autoType path).
    # The second-order parses JSONObject.parseObject(x.getString(i))
    # (AccountItemService:203/:227/:238, DepotItemService:323) read back the
    # array the outer parse produced — same text, same exposure, not a
    # separate sink.  JSON.toJSONString(node) -> parseObject(str) round-trips
    # (UserController:371, MaterialCategoryController:98) serialise stored
    # tree nodes, not request text — 0 rows by design.
    'jsherp-fastjson/src/main/java/com/jsh/erp/controller/MaterialController.java': {'6037': {388}},
    'jsherp-fastjson/src/main/java/com/jsh/erp/service/accountItem/AccountItemService.java': {'6037': {197, 198, 199}},
    'jsherp-fastjson/src/main/java/com/jsh/erp/service/depotItem/DepotItemService.java': {'6037': {319}},
    'jsherp-fastjson/src/main/java/com/jsh/erp/service/material/MaterialService.java': {'6037': {165, 199}},
    'jsherp-fastjson/src/main/java/com/jsh/erp/utils/StringUtil.java': {'6037': {217}},

    # CVE-2025-63689 (CVSS 10.0, ycf1998/money-pos 59765267,麦尼收银系统
    # MyBatis-Plus ORDER-BY SQL injection; upstream fix 11f276bd adds a
    # sortKeyMap whitelist + @Pattern on the sort options): GET /gms/brand,
    # /gms/goods, /oms/order, /ums/member, /roles, /users bind a
    # XxxQueryDTO (extends PageQueryRequest -> String orderBy, request
    # parameter "createTime,desc;id,asc;") -> ISortRequest.getOrderBySql()
    # default method splits on ";" / "," and concatenates
    # "ORDER BY " + StrUtil.toUnderlineCase(prop) + " " + dir.toUpperCase()
    # (no identifier/direction validation) -> the service list() methods
    # append it raw with the MyBatis-Plus Wrapper.last(condition, sql)
    # fluent-chain call:
    #   this.lambdaQuery().like(...).last(StrUtil.isNotBlank(queryDTO.getOrderBy()), queryDTO.getOrderBySql()).page(...)
    #   queryChainWrapper.eq(...).last(..., queryDTO.getOrderBySql()).page(...)
    # Two gaps held it at 0 rows on HEAD (full-tree dev task9579 = 6 rows,
    # none of them the GT; mini HEAD arm task9589 = 1 row): Fix 182b — CVI
    # 6071 only carried the BARE `apply` / `last` names, which never bind a
    # method call under the no-bare-name discipline, so the wrapper chain
    # was never nominated (rule-only arm task9581: 164 sink patterns, still
    # 20 sinks / 0 GT); Fix 182a (core/graph/graph_analyzer.py) — the chain
    # call's op name is `this.lambdaQuery().like().last` / `queryChainWrapper
    # .eq().last`, i.e. the receiver segment is a call expression, so the
    # single-identifier declared-type candidates (Fix 79/133c/135c) never
    # fire; `_java_fluent_chain_typed_candidates` derives the chain HEAD's
    # type (declared type of the root variable, or the known return types of
    # a MyBatis-Plus factory call lambdaQuery/lambdaUpdate/query/update) and
    # offers `<Type>.<method>` for the LAST call only — it binds solely when
    # a rule names it (engine-only arm task9587: 144 patterns, 20 sinks /
    # 0 GT).  Both arms together: full tree task9586 = 12 rows = the 6
    # baseline rows + exactly these 6 GT lines, REMOVED 0 (natural negatives
    # in the same tree stay silent: OSSDelegate:70 fileNameStrategy.apply()
    # is java.util.function.Function.apply, CronExpression:615
    # daysOfMonth.last() is a SortedSet).  The post-fix tree is NOT a
    # negative control (the whitelist is a map lookup the data flow keeps).
    'money-pos-orderby/qk-money-app/money-app-biz/src/main/java/com/money/service/impl/GmsBrandServiceImpl.java': {'6071': {48}},
    'money-pos-orderby/qk-money-app/money-app-biz/src/main/java/com/money/service/impl/GmsGoodsServiceImpl.java': {'6071': {66}},
    'money-pos-orderby/qk-money-app/money-app-biz/src/main/java/com/money/service/impl/OmsOrderServiceImpl.java': {'6071': {64}},
    'money-pos-orderby/qk-money-app/money-app-biz/src/main/java/com/money/service/impl/UmsMemberServiceImpl.java': {'6071': {46}},
    'money-pos-orderby/qk-money-app/money-app-system/src/main/java/com/money/service/impl/SysRoleServiceImpl.java': {'6071': {82}},
    'money-pos-orderby/qk-money-app/money-app-system/src/main/java/com/money/service/impl/SysUserServiceImpl.java': {'6071': {97}},
    # Fix 183 (CVE-2025-55343 Quipux 4.0.1 through e1774acd, CVSS 9.9): the
    # ADODB ADOConnection SQL-executing API (Execute/GetAll/GetRow/GetOne/
    # GetCol/GetAssoc/SelectLimit/PageExecute + Cache* twins) was invisible
    # — the Fix 71 generic-DB probe only knew query/exec and the unknown-
    # framework tamper set contributed no EXTRA_SINKS, so every page-level
    # $db->conn->Execute("... $id") sank without a verdict.  The adodb-quipux/
    # subdir vendors the byte-faithful adodb/adodb.inc.php marker (Fix 122
    # discipline: the root pass is framework-agnostic, the subdir scan is
    # where the ADODB tamper resolves).  Four GT lines locked: tx_realizar_tx
    # :36 / tx_seguridad_documentos :33 (limpiar_sql($_POST['txt_radicados'])
    # → `in ($radicados)`, numeric context, quote-neutraliser irrelevant),
    # revertir_firma_digital_grabar :75 ($radi_nume), cargar_doc_
    # digitalizado_paginador :54 (trim(limpiar_sql($_GET['txt_depe_codi']))).
    # Fix 71 control in the same tree: formArea_ajax :31 $db->conn->query()
    # (2-hop member chain) keeps firing.  Mini A/B (tasks 9654/9655): the
    # identical page files WITHOUT the adodb/ marker yield 0 Execute rows.
    'adodb-quipux/tx/tx_realizar_tx.php': {'1005': {36}},
    'adodb-quipux/tx/tx_seguridad_documentos.php': {'1005': {33}},
    'adodb-quipux/tx/revertir_firma_digital_grabar.php': {'1005': {75}},
    'adodb-quipux/uploadFiles/cargar_doc_digitalizado_paginador.php': {'1005': {54}},
    'adodb-quipux/radicacion/formArea_ajax.php': {'1005': {31}},
}

# Fix 119g (CVE-2026-44381): negative expectations — these files MUST stay
# at ZERO findings.  The scope_probe triad is copied verbatim from the
# battle's falsifiable probe: Shell::$params is CLI argv (Console/Command
# context), NOT a web source; before Fix 119g the receiver-blind member
# match turned it into system() command-injection FPs (MISP task 6510
# ServerShell et al.).  A regression here re-opens the whole CLI FP family.
FORBIDDEN = {
    'ProbeShell.php': ('1011', '1002', '1006'),
    # Fix 169f (CVE-2024-44065 Cloudlog): CodeIgniter `db->query($sql, $binds)`
    # arg#1 is the driver-escaped bound-parameter list (compile_binds) — never
    # an injection surface.  Every query in this byte-faithful file is a
    # literal INSERT with a bind array (task 8845 rows :15/:27 were the FP).
    # A 1004 row here means the BIND_ARGS skip regressed (arg loop or the
    # args-present receiver fallback), or db.query re-entered the query-text
    # table (which also flips the SuiteCRM SugarRelationship 1006 family).
    'User_options_model.php': ('1004',),
    # CVE-2026-48939 negative control (joomla/, Fix 164c vocabulary
    # guard): Joomla typed/charset-filtered Input accessors must NOT be
    # XSS sources — getInt casts to int, plain get() defaults to the
    # 'cmd' filter ([A-Za-z0-9_.-], quotes/brackets stripped; framework
    # source verified Joomla\Input\Input::get), getCmd uses the same
    # filter.  The three echoes in the control file are charset-safe.  A
    # 1000 row here means the joomla request_methods regressed back to
    # registering sanitized accessors, or the Fix 164b receiver-qualified
    # gate stopped scoping marks to payload-grade receiver chains.  The
    # payload-grade contrast is the FILES bag (Files::get returns the
    # decoded raw file array) — that shape is SubmitModel.php, which
    # must keep firing.
    'CVE-2026-48939_typed_getter_control.php': ('1000',),
    # CVE-2026-8481 negative control (langflow v1.10.1 compile-only
    # validate): same route/body-model/AST walk, FunctionDef branch has
    # compile() but NO exec — a 7001 row here means the detection fires
    # on the compile/ast shapes instead of the exec sink.
    'CVE-2026-8481_langflow_validate_code_fixed.py': ('7001',),
    # CVE-2026-44181 negative control (jupyter enterprise_gateway 3.3.0
    # fixed shape): same launch_process(**kwargs) entry and kwargs['env']
    # KERNEL_POD_NAME template probe, but pod templates go through the
    # regex-only _safe_template_substitute (Jinja2 render removed,
    # upstream 1e6b2f3549) — a 7006 row here means the detection fires
    # on re.sub/env-arg shapes instead of the from_string sink.
    'CVE-2026-44181_jupyter_pod_name_ssti_fixed.py': ('7006',),
    # CVE-2026-124490 safe-escape contrast: the real module echoes every
    # request-derived value through OpenEMR's official output helpers
    # (attr/attr_js/js_escape/text — library/htmlspecialchars.inc.php
    # wrappers, Fix 108 openemr framework repair set).  A 1000 row here
    # means the framework-scoped repair set stopped applying (e.g.
    # openemr composer marker lost, or the repair set was broken).
    # Context caveat per Fix 114b: attr() inside URL attributes
    # (src=/href=) is NOT a repair — that shape lives in
    # DocumentTemplateRender.php (sentinel), which must keep firing.
    'CVE-2026-124490_contact_escape.php': ('1000',),
    # CVE-2026-124467 FIXED shape (OpenEMR 8.4.0 Router): the raw module
    # request value resolves through the closed MODULES allowlist
    # (resolveModule returns map constants only) — a 1007 row here means
    # allowlist const-return semantics regressed (e.g. unresolved-call
    # passthrough turning the tainted arg into a tainted return).
    'CVE-2026-124467_esign_router_fixed.php': ('1007',),
    # CVE-2026-32871 negative control (FastMCP 3.2.0 fixed shape, scoped
    # to fastmcp/): same OpenAPITool.run(arguments) entry (Fix 167a
    # source armed by the fastmcp/ marker) and the same
    # _build_url → httpx.Request(url=…) chain, but path params go
    # through ``quote(str(param_value), safe="").replace(".", "%2E")``
    # — a 7004 row here means the sanitizer verdict regressed (Fix
    # 167h repair algebra / 167k callee-authoritative repair / quote
    # safe-table entry), not that the source went quiet.
    'CVE-2026-32871_fastmcp_build_url_fixed.py': ('7004',),
    # Fix 139 (CVE-2026-128347) negative controls: non-streaming
    # ExcelJS.Workbook#addImage REJECTS parent-directory traversal and a
    # const filename is untainted — a 3101 row on either shape means the
    # typed-receiver candidate regressed to bare-name binding.
    'negatives.js': ('3101',),
    # Fix 172 (CVE-2024-57521 RuoYi) negative controls.
    # (a) ruoyi-bind/: identical chain shape to ruoyi/ but the mapper binds
    #     through a prepared-statement ``#{sql}`` — only ``${}`` is raw
    #     interpolation, so the Fix 172a mapper discovery must nominate
    #     nothing and the service must stay at 0 (task 8991: 0 sinks).
    'GenBindServiceImpl.java': ('6071',),
    # (b) ruoyi-hijack/: HijackService.create(String sql) has NO callers;
    #     before Fix 172c the 52t-2 same-name fallback bound the unrelated
    #     static ``WorkbookFactory.create(is)`` (ExcelLikeUtil, InputStream
    #     source) onto it and fabricated a 6071 row (A/B with 172c disabled:
    #     row at HijackService.java:11, task 8993; 172c on: 0, task 8992).
    'HijackService.java': ('6071',),
    # (c) ruoyi-args/: the tainted argument is the #{} bind (arg0); the ${}
    #     argument is a constant.  The Fix 172a arg-position gate must drop
    #     arg0 from the walk — a 6071 row here means the gate is dead again.
    'BindFirstController.java': ('6071',),
    # Fix 173 (CVE-2026-45568 zrok) negative control, zrok/: the route
    # handler is a nested def inside the app-factory `_create_app`; its
    # `return Response(...)` (← requests.request(url=urljoin(self.target,
    # path)) ← Fix 91 source param `path`) must NOT be a return flow of the
    # factory.  Before Fix 173 the nested return leaked through three
    # channels (function_summary own-set, analyze_function_return return
    # DFS, dfg return-value binding), the factory became a source-summary
    # function and `serve(self._app)` (waitress, proxy.py:191) inherited
    # the handler's request.* taint.  A/B on this very file: Fix 173 off →
    # 7015 row at proxy.py:191 (task 9057); on → 0 (task 9056).
    'proxy.py': ('7015',),
    # Fix 174 (CVE-2026-45568 zrok) negative controls, zrok/: byte-faithful
    # zrok2/environment/{__init__,dirs,enable,root}.py (v2.0.2, md5
    # 84c2dcd6 root / 1d0d8653 enable).  zrok's `@dataclass class
    # Environment` (root.py:27) is NOT the jinja2 SSTI sink that CVI 7006
    # lists as bare `Environment`; before Fix 174 the short name alone
    # nominated both constructions — root.py:214 (same-file binding, ←
    # json.load of ~/.zrok/environment.json) and enable.py:81 (from-import
    # of the corpus module, ← json.loads of the API error body).  A/B on
    # this very case: Fix 174 off → 7006 at root.py:214 + enable.py:81
    # (CI-DB task 1); on → 0 (task 214), proxy.py:157 unchanged.  The
    # library symbol stays nominated: `from jinja2 import Environment`
    # and a corpus `__init__.py` re-export both keep their 7006 rows
    # (dev A/B /tmp/cve-2026-45568/fx174/{v_jinja,v_reexport}).
    'root.py': ('7006',),
    'enable.py': ('7006',),
    # CVE-2025-58360 negative control (GeoServer 2.25.6 fixed shape,
    # geoserver/): byte-faithful 2.25.6 SLDXmlRequestReader (class/ctor
    # renamed SLDXmlRequestReaderFixed so the fixed shape can share the scan
    # with the vulnerable 2.25.5 sibling without a duplicate FQN).  Same
    # entry (XmlRequestReader.read, request-body Reader), same qualified
    # StyleHandler.parse sink, but the last argument is the catalog's
    # EntityResolver (a local fed by wms.getCatalog().getResourcePool()
    # .getEntityResolver()) — the CVI 6083 parameter-position gate must stay
    # quiet.  Live control, not vacuous: with the gate disabled the file
    # fires 6083 at :59 (A/B task 9127); gate on → 0 (task 9126).
    'SLDXmlRequestReaderFixed.java': ('6083',),
    # CVE-2026-120705 negative controls (geoserver-wfs/ and geoserver-wfs-fixed/).
    # (a) WfsXmlReader.java (geoserver-wfs/, byte-faithful 2.27.6): the WFS
    #     POST body reader parses the request Reader with the SAME qualified
    #     org.geotools.xsd.Parser.parse sink, but installs the catalog's
    #     EntityResolver on the parser first (``parser.setEntityResolver(...)``
    #     before ``parser.parse(new InputSource(reader))`` at :76) — the CVI
    #     6084 receiver-repair gate must keep this silent while StoredQuery
    #     .java:263 in the same scan keeps firing.  Live control: gate
    #     disabled → 6084 at WfsXmlReader.java:76 (dev task 10 row 7); gate on
    #     → only the StoredQuery row (task 12).
    # (b) StoredQueryFixed.java (geoserver-wfs-fixed/, byte-faithful 2.27.7
    #     tag files, class/ctor/DEFAULT renamed StoredQueryFixed so the fixed
    #     shape can coexist; GetFeature.java:940 declaration type adjusted;
    #     real 2.27.7 gs-wfs pom.xml marker): compile() now calls
    #     ``p.setEntityResolver(getEntityResolver())`` after ``new Parser`` —
    #     a 6084 row here means the receiver gate stopped recognising the
    #     repair (or matched the null literal).  Live control: gate disabled →
    #     6084 at StoredQueryFixed.java:268 (dev task 11 row 8); gate on → 0
    #     (task 13).  Scoped to the fixed subdir scan (Fix 122 rule); the
    #     marker matters — with an empty pom the servlet source registry is
    #     not armed and the control would be vacuous.
    'WfsXmlReader.java': ('6084',),
    'StoredQueryFixed.java': ('6084',),
    # CVE-2026-120705 receiver-type-gate negative controls (geoserver-wfs/,
    # byte-faithful 2.27.6 files).  The scanner compares qualified sink names
    # case-insensitively, so ``<var named parser>.parse(`` reaches CVI 6084
    # whatever the variable's type is; the full-tree rescan (worktree task 9)
    # fired four such FPs next to the GT.
    # (c) WFSXmlUtils.java: parseRequest(Parser parser, Reader reader, ...) is
    #     the PARAMETER-receiver leg — both callers (v1_1_0/v2_0 WfsXmlReader)
    #     call ``parser.setEntityResolver(...)`` on the instance before passing
    #     it in, outside the rule's ±15-line window.  Live control: type gate
    #     disabled → 6084 at WFSXmlUtils.java:95 (dev task 16 row 78); gate on
    #     → silent while StoredQuery.java:263 keeps firing (task 14 row 76).
    # (d) ElevationKvpParser.java: the NOT-A-Parser leg — the receiver is an
    #     ``ElevationParser`` (KVP list parser, not XML at all); full-tree task
    #     9 fired 6084 at :35 via ``parser.parse(value)``.  In this 5-file
    #     focus the ``value`` parameter is not a source (no KvpParser base /
    #     servlet callback registry here), so the file is silent with the gate
    #     on AND off (dev tasks 14/16) — the leg's falsification is the
    #     offline unit check on the byte-faithful file
    #     (/tmp/cve-2026-120705/unit_typegate.py: old rule reports, new rule
    #     silent) plus the full-tree rescan.
    'WFSXmlUtils.java': ('6084',),
    'ElevationKvpParser.java': ('6084',),
    # CVE-2025-30220 negative control (geotools-xsd-fixed/, byte-faithful
    # 32.3 tag ParserHandler.java with class / ctor / logger literal renamed
    # ParserHandlerFixed so the fixed shape has a basename of its own — the
    # FORBIDDEN scope resolves per subdir and the vulnerable twin must keep
    # firing in geotools-xsd/).  The same :579/:587 call sites now pass the
    # handler's ``entityResolver`` field
    # (``Schemas.validateImportsIncludes(location, locators, resolvers,
    # entityResolver)`` / ``Schemas.parse(location, locators, resolvers,
    # uriHandlers, entityResolver)``) — a 6085 row here means the CVI 6085
    # resolver-position gate stopped recognising the hardened overload (or
    # matched the ``null`` literal).  Live control: the vulnerable twin
    # fires both lines (dev tasks 5/11) while this file stays at 0 (dev
    # tasks 6/12; debug run shows the sink bound and the source reachable,
    # main() declining on the non-null resolver argument).
    'ParserHandlerFixed.java': ('6085',),
    # CVE-2026-133637 negative control (struts2-bean-validation-fixed/,
    # byte-faithful 6.13.0 tag BeanValidationInterceptor.java — WW-5757 /
    # a6cc073c02 — with the class + logger literal renamed
    # BeanValidationInterceptorFixed so the fixed shape has a basename of its
    # own: the FORBIDDEN scope resolves per subdir through the FIRST glob hit,
    # and a twin with the vulnerable basename would be scoped to
    # struts2-bean-validation/ and fail on the GT itself).  The fix routes the
    # lookup through resolveMessage(): key = violation.getMessageTemplate()
    # (provider key template, never the submitted value) and only
    # validatorContext.hasKey(key) reaches getText (:176) — the provider
    # message violation.getMessage() is displayed as plain text.  A 6086 row
    # here means the arg-only taint declaration (Fix 178b) stopped holding and
    # the receiver fallback resurrected the fluent back-edge channel (dev
    # tasks 4/7/8 all reported :176 without it; task 6 / fixed repro task 2
    # stay at 0 with it).
    'BeanValidationInterceptorFixed.java': ('6086',),
    # Fix 181 (CVE-2025-51742 jshERP) negative controls (jsherp-fastjson/):
    # typed fastjson parses JSON.parseObject(beanJson, X.class) carry no
    # autoType surface (fastjson 1.2.55 ParserConfig.checkAutoType forces
    # expectClass.isAssignableFrom; UserEx / MaterialCategory /
    # SerialNumberEx declare no Object/Map/List field), so the three
    # CVE-2025-51743/51744/51746 endpoints must stay at 0 while the untyped
    # siblings in the same scan keep firing (MaterialController:388,
    # AccountItemService:197-199, DepotItemService:319).  A 6037 row here
    # means the typed-parse veto regressed — the veto stopped looking at the
    # call itself, or its one-level-parenthesis arg0 pattern broke on
    # parseObject(map.get("k"), Foo.class) (dev probe typed2 task9519: L18/
    # L22/L26-27 typed skip, L19-21/L24 untyped fire).
    'UserController.java': ('6037',),
    'MaterialCategoryController.java': ('6037',),
    'SerialNumberController.java': ('6037',),
    # Fix 182 (CVE-2025-63689 money-pos) negative control (money-pos-orderby/):
    # OSSDelegate:70 `fileNameStrategy.apply(rawFileName, fileType)` is
    # java.util.function.Function.apply through the FileNameStrategy
    # functional interface — the receiver-declared-type candidate is
    # `FileNameStrategy.apply`, which no rule names, and the bare `apply`
    # entry of CVI 6071 must stay inert.  A 6071 row here means the
    # no-bare-name discipline regressed or a loose suffix match crept into
    # the fluent-chain / typed-receiver candidates (Fix 182a / 79 / 133c).
    'OSSDelegate.java': ('6071',),
    # Fix 183 (CVE-2025-55343 Quipux) negative controls (adodb-quipux/, scope
    # = the subdir scan where the ADODB tamper resolves):
    #  * ConnectionHandler::query($sql) → $this->conn->Execute($sql) and the
    #    library's own Execute/GetAll passthrough wrappers: the SQL arg is an
    #    entry parameter whose safety is decided at each caller.  A 1005 row
    #    here means the Fix 71e/84 in-function gate stopped covering the
    #    tamper-declared probe names (structural-FP family reopened).
    #  * CVE-2025-55343_pdo_execute_control.php: ADOConnection::Execute($sql,
    #    $inputarr) bound array, and PDOStatement::execute($params) — the
    #    case-insensitive short-name collision with ADODB Execute.  A 1005
    #    row at :5/:8/:10 means the statement-receiver veto (prepare() result)
    #    or the bind-array handling regressed.
    'ConnectionHandler.php': ('1005',),
    'adodb.inc.php': ('1005',),
    'CVE-2025-55343_pdo_execute_control.php': ('1005',),
}


def _finding_sites(scan_dir, rows):
    """归一化扫描根目录，按文件、规则和行号保留独立命中。"""
    root = Path(scan_dir)
    sites = defaultdict(set)
    for location, rule in rows:
        raw = str(location).replace('\\', '/')
        path, sep, line = raw.rpartition(':')
        if not sep or not line.isdecimal():
            path, line = raw, None
        path = Path(path)
        # to_db_params 移除扫描根目录后可能留下前导分隔符。
        if not path.is_relative_to(root):
            path = root / path.as_posix().lstrip('/')
        sites[(path.name, str(rule))].add((path, int(line) if line is not None else None))
    return sites


def main() -> int:
    # sys.path[0] is the script's dir (repo root), so it must be added explicitly —
    # django needs the repo root importable for Kunlun_M.settings.
    if REPO not in sys.path:
        sys.path.insert(0, REPO)
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings')
    import django
    django.setup()
    from web.index.models import ScanResultTask

    def _case_exists(fname: str) -> bool:
        if os.path.exists(os.path.join(CASES_DIR, fname)):
            return True
        # Fix 67: framework-scoped subdirs
        for d in os.listdir(CASES_DIR):
            sub = os.path.join(CASES_DIR, d, fname)
            if os.path.isdir(os.path.join(CASES_DIR, d)) and os.path.exists(sub):
                return True
        # Fix 78: deep repro trees (nodejs/CVE-…/packages/server/routes/)
        if glob.glob(os.path.join(CASES_DIR, '**', fname), recursive=True):
            return True
        return False

    missing = [f for f in EXPECTATIONS if not _case_exists(f)]
    missing += [f for f in FORBIDDEN if not _case_exists(f)]
    if missing:
        print('GATE FAIL: expectation references missing case files:', missing)
        return 2

    # Fix 67: framework-scoped repros live in framework subdirectories
    # (e.g. symfony1/ carries its own core/lib/symfony marker so
    # detect_framework resolves per-subdir, not per-mixed-root).  Scan the
    # root (framework-agnostic repros) plus each framework subdir.
    scan_dirs = [CASES_DIR] + sorted(
        os.path.join(CASES_DIR, d) for d in os.listdir(CASES_DIR)
        if os.path.isdir(os.path.join(CASES_DIR, d)) and not d.startswith(('.'))
    )
    # Fix 110 (CVE-2026-126482): pin the hash seed — measured on t-osticket
    # 2026-11-18, unpinned runs flip ±11 verdicts purely from set-iteration
    # order (see tools/anchor_baseline.py Fix 110 note).  Gate expectations
    # must not depend on interpreter hash randomization.
    env = dict(os.environ, PYTHONPATH=REPO, PYTHONHASHSEED='0')
    all_sites = defaultdict(set)
    scoped_sites = {}
    for scan_dir in scan_dirs:
        print(f'[cve-repro-gate] scanning {scan_dir} ...')
        # Fix 68: repros span languages (php root + java repros) — scan all
        # languages so java cases enter the graph; php-file semantics are
        # unchanged (their rules are php-scoped).  Root dir only; framework
        # subdirs (symfony1/) stay php-scoped as before.
        _lang68 = 'all' if scan_dir == CASES_DIR else 'php'
        # Fix 72: python repro subdirs (iot2050 config-file chain) scan as
        # python — the php default silently skipped them and the gate read 0.
        if scan_dir != CASES_DIR and glob.glob(os.path.join(scan_dir, '**', '*.py'), recursive=True):
            _lang68 = 'python'
        # Fix 78 (CVE-2026-41478): nodejs repro subdir scans as js — same
        # silent-skip trap as python above (php default → 0 rows → the
        # saltcorn expectation would read as an engine regression).
        if (scan_dir != CASES_DIR
                and not glob.glob(os.path.join(scan_dir, '**', '*.php'), recursive=True)
                and not glob.glob(os.path.join(scan_dir, '**', '*.py'), recursive=True)
                and glob.glob(os.path.join(scan_dir, '**', '*.js'), recursive=True)):
            _lang68 = 'js'
        # Fix 79 (CVE-2026-32613): java repro subdir scans as 'all' — the
        # php default silently skips .java files (same trap as python/js
        # above).  'all' keeps the root-scan semantics for the subdir.
        if (scan_dir != CASES_DIR
                and not glob.glob(os.path.join(scan_dir, '**', '*.php'), recursive=True)
                and not glob.glob(os.path.join(scan_dir, '**', '*.py'), recursive=True)
                and not glob.glob(os.path.join(scan_dir, '**', '*.js'), recursive=True)
                and glob.glob(os.path.join(scan_dir, '**', '*.java'), recursive=True)):
            _lang68 = 'all'
        proc = subprocess.run(
            [sys.executable, os.path.join(REPO, 'kunlun.py'), 'scan',
             '-t', scan_dir, '--yes', '-lan', _lang68, '--no-cache'],
            # 7200s: corpus keeps growing past each calibration (2400s
            # raised 2026-11-28 CVE-2026-8481; 3600s raised 2026-11-30
            # CVE-2026-48939 gates: REPRO hit exactly 3600s with the
            # python sink-loop still progressing normally in
            # ScanTask_8275.log — spurious TimeoutExpired, not a hang.
            # Full cve_regressions scan measures ~90-100min under swap
            # pressure on the 3GB box.  Harness fix only — expectations
            # unchanged.
            cwd=REPO, capture_output=True, text=True, env=env, timeout=7200)
        if proc.returncode:
            print(f'扫描失败（{proc.returncode}）：{scan_dir}')
            print(proc.stdout[-800:], proc.stderr[-400:])
            return 2
        m = None
        for line in (proc.stdout + '\n' + proc.stderr).splitlines():
            if 'TaskID' in line:
                m = line.split('TaskID:')[1].strip().split()[0]
                m = m.replace('\x1b[0m', '').strip()
        if not m:
            print('GATE FAIL: could not read TaskID from scan output for', scan_dir)
            print(proc.stdout[-800:], proc.stderr[-400:])
            return 2
        # 下一次扫描可能把已有数据库行重新归到新任务，在此读取本次结果。
        rows = ScanResultTask.objects.filter(scan_task_id=int(m)).values_list('vulfile_path', 'cvi_id')
        scoped_sites[scan_dir] = _finding_sites(scan_dir, rows)
        for key, sites in scoped_sites[scan_dir].items():
            all_sites[key].update(sites)

    failures = []
    for fname, expect in sorted(EXPECTATIONS.items()):
        for cvi, want in sorted(expect.items()):
            sites = all_sites.get((os.path.basename(fname), cvi), ())
            if isinstance(want, set):
                path = Path(CASES_DIR) / fname
                missing_lines = sorted(line for line in want if (path, line) not in sites)
                status = 'FAIL' if missing_lines else 'ok'
                print(f'  [{status}] {fname}: CVI {cvi} 必查行 {sorted(want)}，缺失 {missing_lines}')
                if missing_lines:
                    failures.append(f'{fname}:{cvi}:{missing_lines}')
                continue
            have = len(sites)
            status = 'ok' if have >= want else 'FAIL'
            print(f'  [{status}] {fname}: CVI {cvi} expected>={want} got {have}')
            if have < want:
                failures.append(f'{fname}:{cvi}')
    # Fix 119g: negative expectations — must-have-ZERO rows (FP regressions).
    # Fix 122 (CVE-2026-124490): framework-scoped forbidden files evaluate
    # ONLY in their framework subdir scan.  The root pass is a deliberately
    # framework-agnostic mixed scan (Fix 67 subdir trap: a mixed root loses
    # per-subdir framework detection), so an openemr escape-helper contrast
    # fires there by design — the zero must hold in the scan where the
    # framework marker actually resolves (proved live: gate run 16:56 root
    # task 6592 fired contact_escape:19-21 while the openemr/ task had 0).
    def _forbidden_scope(fname):
        for h in glob.glob(os.path.join(CASES_DIR, '**', fname), recursive=True):
            rel = os.path.relpath(h, CASES_DIR)
            top = rel.split(os.sep)[0]
            if top != fname:  # lives inside a framework subdir
                return os.path.join(CASES_DIR, top)
        return None  # root-level file: every scan counts

    for fname, cvis in sorted(FORBIDDEN.items()):
        scope = _forbidden_scope(fname)
        got = scoped_sites[scope] if scope else all_sites
        for cvi in cvis:
            have = len(got.get((fname, cvi), ()))
            status = 'ok' if have == 0 else 'FAIL'
            print(f'  [{status}] {fname}: CVI {cvi} expected==0 got {have}'
                  + (f' (scoped to {scope})' if scope else ''))
            if have:
                failures.append(f'{fname}:{cvi}:FP-regression')
    if failures:
        print(f'GATE FAIL: {len(failures)} expectation(s) not met: {failures}')
        print('→ investigate the engine change; do NOT lower the expectation')
        return 1
    print('GATE PASS: all CVE mini-repro expectations met')
    return 0


if __name__ == '__main__':
    sys.exit(main())
