"""Graph-based vulnerability backtracking analyzer.

Operates on an already-built igraph AST graph (with ast/own/use/cg/dfg edges)
to perform taint analysis.  Graph-native replacement for the legacy
``_parameters_back_impl`` and ``function_back`` in php/parser.py.
"""

from __future__ import annotations

import logging
import os
import re
import sys
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Optional

import igraph as ig

from core.graph.node_edge_schema import (
    AstRole, EdgeLabel, NodeLabel, OperatorType,
)
from utils.igraph_compat import _vattr

__all__ = ["GraphAnalyzer", "AnalysisResult"]
logger = logging.getLogger("KunlunLog")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------


# Fix 217: expression shapes that yield TRUTH VALUES, not data.  Superglobal
# reads inside them never contribute payload to a stored value.
_BOOLEAN_OPERATORS = {"&&", "||", "!", "and", "or", "xor",
                      "==", "===", "!=", "!==", "<", ">", "<=", ">=", "<=>"}
_BOOLEAN_PREDICATES = {"isset", "empty", "is_array", "is_string", "is_numeric",
                       "is_int", "is_integer", "is_null", "is_bool", "is_object",
                       "is_float", "is_double", "is_scalar", "is_callable",
                       "is_file", "is_dir", "file_exists", "array_key_exists",
                       "defined", "in_array", "ctype_alnum", "ctype_alpha",
                       "ctype_digit"}

_SUPERGLOBALS: frozenset[str] = frozenset({
    # PHP superglobals ($_SESSION excluded — server-side session data, not direct user input)
    # ($argc/$argv excluded — CLI-only sources, not web-controllable)
    # ($_SERVER removed — mixed controllability, handled per-key by _SERVER_UNCONTROLLED_KEYS)
    # ($_ENV excluded — OS-level environment variables, not HTTP-client controllable)
    "$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES",
    "$_HTTP_RAW_POST_DATA",
    # Python web framework sources (object names)
    "request.GET", "request.POST", "request.REQUEST", "request.COOKIES",
    "request.FILES", "request.data", "request.body", "request.query_params",
    "request.query_string", "request.form",
    # Flask/WSGI
    "flask.request", "django.http.HttpRequest",
})

# Java known request variable name prefixes — gates suffix fallback in
# _is_source_variable so tree.getParameter doesn't match getParameter.
_JAVA_REQUEST_PREFIXES: frozenset[str] = frozenset({
    "request", "req", "httpRequest", "httpServletRequest",
    "servletRequest", "httpReq",
})

# Fix 201a (CVE-2026-133677 Apache OFBiz 24.09): OFBiz service-context read
# accessors. A service method's Map parameter IS the request-parameter
# store — OFBiz invokes a service from a controller request by handing the
# REQUEST PARAMETERS in as that Map — so reads through these members yield
# attacker-controlled input.  The DispatchContext co-parameter proof lives
# in GraphAnalyzer._ofbiz_service_context_call_source.
_OFBIZ_CONTEXT_READ_MEMBERS: frozenset[str] = frozenset(
    {"get", "remove", "getOrDefault"})

# Fix 202 (CVE-2026-133731): the query calls whose RETURN is an OFBiz entity
# record (GenericValue).  Builder form ``EntityQuery.use(d).from("E")...
# .queryOne()`` ends in a queryOne/queryList/queryPage member; delegator
# form ``delegator.findOne("E", ...)``/``findList``/``findAll`` takes the
# entity as arg0.  Compared case-insensitively (graph member names keep
# source casing).
_OFBIZ_ENTITY_QUERY_MEMBERS: frozenset[str] = frozenset(
    {"queryone", "querylist", "querypage", "findone", "findlist", "findall"})

# $_SERVER keys that are NOT directly user-controlled (server config / runtime info).
# Keys not in this set (HTTP_*, REQUEST_URI, PHP_SELF, QUERY_STRING, etc.)
# are treated as user-controlled sources.
_SERVER_UNCONTROLLED_KEYS: frozenset[str] = frozenset({
    "SERVER_NAME", "SERVER_ADDR", "SERVER_PORT", "SERVER_SOFTWARE",
    "SERVER_SIGNATURE", "SERVER_ADMIN", "DOCUMENT_ROOT",
    "SCRIPT_FILENAME", "GATEWAY_INTERFACE", "PATH_TRANSLATED",
    "argv", "argc",
    "SERVER_PROTOCOL", "SCRIPT_NAME", "REMOTE_ADDR", "REMOTE_HOST",
    "REMOTE_PORT", "REQUEST_TIME", "REQUEST_TIME_FLOAT", "HTTPS",
})

# \$_FILES keys that are NOT user-controlled (server-generated metadata).
# 'name' is the client-side original filename, not a server-side path;
# it should not be treated as a source for path traversal / RFI rules.
# Keys not in this set ('type') are treated as user-controlled sources.
_FILES_NON_SOURCE_MEMBERS: frozenset[str] = frozenset({
    "tmp_name", "size", "error", "full_path", "name",
})

# \$_FILES member keys that ARE user-controlled (MIME type only).
# \$_FILES without these keys in the member chain is NOT a valid source.
_FILES_SOURCE_MEMBERS: frozenset[str] = frozenset({
    "type",
})

# Fix 106 (CVE-2026-126482): builtins whose passthrough[0] models
# "content read from a path" (fopen handle / file_get_contents return).
# When parameters_back walks the PATH argument of one of these, a
# $_FILES[...]['tmp_name'] chain is an UPLOADED-FILE source: the path value
# itself is server-generated, but the file it points to is attacker content.
_FILE_CONTENT_READERS: frozenset[str] = frozenset({
    "fopen", "file_get_contents",
})

# JS/TS source roots — kept EMPTY intentionally.
# Bare identifiers like "location", "document", "window" are NOT valid
# taint sources.  They cause FP when user code uses them as variable/param
# names.  All legitimate JS/TS sources (location.hash, document.cookie,
# window.name, process.env, etc.) are registered in SourceRegistry and
# matched via the dotted-path check below.
_JS_SOURCE_ROOTS: frozenset[str] = frozenset()

# Fix 142j (CVE-2026-104126): python container-mutator method tails whose
# arguments are storage sources of the receiver (mirrors dfg.py
# DataFlowBuilder._CONTAINER_MUTATORS — keep the two sets in sync).  Used
# by the PB Rule-4d empty-shell guard to keep walking a mutator call's
# DFG upstream instead of parking an unresolved verdict.
_PY_CONTAINER_MUTATORS_142J: frozenset[str] = frozenset({
    "append", "extend", "insert", "update", "add", "setdefault"})

# Fix 193a (CVE-2026-57308 Apache Syncope): java unresolved-call RECEIVER
# passthrough (the Fix 145c php doctrine).  JDK instance accessors whose
# return is a boolean / int / Class — never request VALUE — are excluded so a
# proven-tainted receiver cannot leak through `tainted.length()` into a
# string sink.  Everything else (`getSort`, `stream`, `map`, `collect`,
# `trim`, `toString`...) carries the receiver's verdict across the hop.
_JAVA_RECEIVER_PT_NON_VALUE_TAILS: frozenset[str] = frozenset({
    "length", "size", "isEmpty", "isBlank", "isPresent", "hashCode",
    "indexOf", "lastIndexOf", "compareTo", "compareToIgnoreCase",
    "equals", "equalsIgnoreCase", "contentEquals", "contains",
    "startsWith", "endsWith", "matches", "getClass", "getClassLoader",
    "canEqual",
})

# Fix 198a (CVE-2026-45744 Termix): leaves of a NON-container member chain
# (`req.query.cmd.length`, `req.body.items.length`) that are numeric
# prototypes, not request values.  Applies from chain depth 2 on only — a
# depth-1 property of a request container (`req.query.length`) is a query
# parameter the attacker names, whatever the name.
_TS_MEMBER_NON_VALUE_LEAVES: frozenset[str] = frozenset({
    "length",
})

_REPAIR_FUNCTIONS: frozenset[str] = frozenset({
    # PHP — well-known sanitizer/encoding functions
    "htmlspecialchars", "htmlentities", "strip_tags", "urlencode",
    "rawurlencode", "addslashes", "intval", "floatval",
    "escapeshellarg", "escapeshellcmd",
    "mysql_real_escape_string", "mysqli_real_escape_string",
    "pg_escape_string", "pg_escape_bytea",
    "SQLite3::escapeString", "PDO::quote",
    # NOTE: "trim" removed (Fix 52z-7, CVE-2026-110185) — trim only strips
    # leading/trailing whitespace; it neutralizes NO injection class (path
    # traversal, XSS, SQLi payloads carry no leading/trailing blanks).
    # As a repair function it wrongly suppressed the whole
    # Utility::getFilePath(trim($filePath)) chain → WP_Filesystem
    # get_contents pre-auth LFI (bit-pi ImageHelperTool:492).
    "stripslashes", "filter_var", "filter_input",
    "htmlspecialchars_decode", "basename",
    # NOTE: "realpath" and "os.path.realpath" removed (Fix 156d,
    # CVE-2026-133968) — canonicalization is NOT sanitization.
    # os.path.realpath('../../etc/x') resolves to /etc/x: the traversal
    # survives (the MONAI fix added a commonpath containment CHECK on top
    # of realpath — the check is the guard, realpath itself only
    # normalizes).  As global repairs they silently killed every
    # dest=realpath(join(base, tainted)) write chain (shutil.copy arg1
    # judged code=2 "repair 'path.realpath'" before the source was ever
    # reached).  PHP keeps its svid-scoped LFI repair via the registry
    # (rules/tamper/php/_base.py "realpath": [1007]); python
    # builtin_knowledge already holds the authoritative verdict
    # ({"passthrough": [0], "safe": False}).
    "ctype_alnum", "ctype_digit", "ctype_alpha",
    "is_numeric", "json_encode", "serialize",
    # CMS Made Simple — framework sanitizer (full HTML entity encode)
    "cleanValue",
    # Python
    "shlex.quote", "shlex.quote_plus",
    "html.escape", "html.unescape",
    "re.escape", "urllib.parse.quote", "urllib.parse.quote_plus",
    "cgi.escape", "markupsafe.escape",
    "os.path.basename",
    # Fix 167k (CVE-2026-32871 FastMCP): "str" removed — a pure cast
    # neutralizes NO injection class (str(tainted) is still tainted);
    # builtin_knowledge already holds the authoritative verdict
    # ({"passthrough": [0], "safe": False}) and the two tables disagreed,
    # silently killing every sound chain routed through a str() cast
    # (FastMCP _build_url's str(param_value) — 142c json.dumps precedent).
    # int/float stay: they parse to numeric literals, a real constraint.
    "int", "float",
    # Fix 142c (CVE-2026-104126): json/pickle serialization removed from the
    # repair table. A serializer neutralizes NO injection class: json.dumps
    # escapes neither shell metacharacters ('" breakouts in sshpass
    # ProxyCommand strings) nor ansible/jinja {{ }} template evaluation, and
    # builtin_knowledge.py already holds the authoritative verdict
    # ({"passthrough": [0], "safe": False}) — the two tables disagreed and
    # the repair entry silently killed every write(json.dumps(tainted))
    # config-injection chain (ladder L1-L5 all code=2 "calls repair
    # 'json.dumps'" before any source lookup ran).
    "reverse",  # Django URL reverse — returns fixed internal path
    "url_for",  # Flask URL builder — returns fixed internal path
    # NOTE: "path" and "save" removed — too generic, caused TP suppression
    # Java — canonical path normalization (path traversal guard)
    # Also used in branch conditions: if (!x.getCanonicalPath().equals(...))
    "getCanonicalPath",
    "java.io.File.getCanonicalPath",
    # Java
    "StringEscapeUtils.escapeSql",
    "org.apache.commons.lang3.StringEscapeUtils.escapeSql",
    "org.apache.commons.lang3.StringEscapeUtils.escapeHtml4",
    "org.apache.commons.lang3.StringEscapeUtils.escapeHtml3",
    "org.apache.commons.lang3.StringEscapeUtils.escapeXml11",
    "org.apache.commons.text.StringEscapeUtils.escapeHtml4",
    "org.apache.owasp.esapi.ESAPI.encoder.encodeForHTML",
    "org.apache.owasp.esapi.ESAPI.encoder.encodeForHTMLAttribute",
    "org.apache.owasp.esapi.ESAPI.encoder.encodeForJavaScript",
    "org.apache.owasp.esapi.ESAPI.encoder.encodeForURL",
    "org.apache.owasp.esapi.ESAPI.encoder.encodeForSQL",
    "org.apache.tomcat.util.security.Escape.htmlElementContent",
    "Escape.htmlElementContent",
    "org.apache.tomcat.util.security.Escape.xml",
    "Escape.xml",
    # Parameterized query APIs (taint bound as parameters, not concatenated)
    "NamedParameterJdbcTemplate.query",
    "NamedParameterJdbcTemplate.queryForObject",
    "NamedParameterJdbcTemplate.queryForList",
    "NamedParameterJdbcTemplate.update",
    "SqlParameterSource.addValue",
    # NOTE: OFBiz delegator/query functions removed — they can return
    # user-influenced data. resolveLocation/getURL/getLocation removed
    # for the same reason.
    # OFBiz path normalization
    "FileUtil.createFileWithNormalizedPath",
    "createFileWithNormalizedPath",
    "SecuredUpload.isValidFile",
    "isValidFile",
    # Go
    "html.EscapeString", "url.QueryEscape",
    "shellescape.Quote",
    # JavaScript/TypeScript
    # Fix 162f (CVE-2026-62643): the bare JS-only names (escape,
    # unescape, sanitizeHtml) moved to _REPAIR_BARE_BY_LANG — same
    # cross-language poisoning class as the Rails 'tag' entry: a PHP
    # project defining its own escape()/sanitizeHtml() helper would be
    # silently certified as a sanitizer.  encodeURIComponent/encodeURI
    # stay flat (no realistic PHP collision).
    "encodeURIComponent", "encodeURI",
    "DOMPurify.sanitize",
    # Ruby
    "ERB::Util.html_escape", "ERB::Util.url_encode",
    "CGI.escapeHTML", "CGI.escape",
    "Shellwords.escape", "Shellwords.shellescape",
    "ActiveRecord::SanitizationHelper.sanitize_sql",
    "params.to_unsafe_h",
    # Rails ActionView helpers — auto HTML-escape content.
    # Fix 162f (CVE-2026-62643): the bare Rails helper names moved to
    # _REPAIR_BARE_BY_LANG['ruby'].  A flat-set bare name is
    # language-blind: PHP's Roundcube html::tag()/html::div()
    # (program/lib/Roundcube/html.php @ 1.7.1) are RAW HTML builders —
    # tag() concatenates '<'.$tagname.attrib_string().'>'.$content
    # with NO escaping — yet the bare 'tag' entry certified
    # html::div as a sanitizer in function_summary Pass 2, and the
    # "member access inside safe function call" rule then killed the
    # stored-XSS source read (show.php:709 self::$MESSAGE->body) for
    # the whole CVE-2026-54433 campaign.  strip_tags stays in the
    # flat set (it is also a real PHP built-in sanitizer).
    "strip_tags",
    # Django open-redirect guard
    "url_has_allowed_host_and_scheme", "is_safe_url",
    # NOTE: expandString, getProperty, getPropertyValue, getSignature,
    # getStaticPart, get_success_url, get_absolute_url, get_redirect_url
    # are now in builtin_knowledge (safe=True) and resolved automatically
    # by _is_repair_function via that knowledge base.
    # Framework-specific sanitizer aliases
    "getParser.filter",  # e107 e107::getParser()->filter() -- official
    "$tp.filter",  # e107 $tp->filter() input filter (file/text types)
    "hsc",  # DokuWiki htmlspecialchars alias
    "htmlchars",  # osTicket Format::htmlchars — array-recursive htmlspecialchars
    "Format.htmlchars",  # qualified static call (dotted fullname on the wire)
    "Format.input",  # osTicket Format::input — alias of Format::htmlchars
    #    (NEVER add bare "input": it would match Laravel $request->input etc.)
    "Format.sanitize",  # osTicket Format::sanitize — safe_html() HTMLPurifier
    #    wrapper (source comment: "Avoid XSS injection"). Fix 148 (CVE-2026-71548
    #    anchor fallout): cross-file property-store channel surfaced 10 XSS rows
    #    all originating at ajax.i18n.php:77 $p->text = trim(Format::sanitize(..)).
    #    Qualified only — bare "sanitize" stays Rails-scoped; no other corpus
    #    defines Format::sanitize (checked realworld pool + SuiteCRM 7.15.1).
    "esc_html", "esc_attr", "esc_js", "esc_url", "esc_textarea",  # WordPress
    "sanitize_file_name", "sanitize_title",  # WordPress (sanitize_text_field: Fix 69 — tags only, quotes survive; XSS verdict via tamper registry per-svid)
    "sanitize_url",  # WordPress (alias of esc_url since WP 5.3)
    "wp_kses", "wp_filter_post_kses", "wp_kses_post",  # WordPress
    # Java type conversions — numeric/hash output cannot carry payload
    "Long.parseLong", "Integer.parseInt", "Double.parseDouble",
    "UUID.nameUUIDFromBytes",
    "getWebSocketAccept",  # Tomcat SHA1+Base64 hash transformation
    "canonicalize",  # Path canonicalization — prevents directory traversal
    # Python URL/path safety validators
    "get_next_path", "is_safe_url", "is_safe_redirect",
})

# Fix 162f (CVE-2026-62643): language-scoped bare repair names.  These are
# sanitizer names whose semantics belong to ONE language's framework stack;
# in the flat set they are language-blind and poison every other language
# (Roundcube html::tag is a raw HTML builder, Rails tag auto-escapes).
# Consumers must union the language entry with _REPAIR_FUNCTIONS themselves
# (graph_analyzer._is_repair_function via self.language; knowledge_bridge
# and function_summary via the node's 'language' attribute).
_REPAIR_BARE_BY_LANG: dict[str, frozenset[str]] = {
    # Rails ActionView helpers — auto HTML-escape content
    "ruby": frozenset({
        "content_tag", "tag", "safe_join", "safe_concat",
        "sanitize", "strip_links", "truncate", "excerpt",
        "word_wrap", "simple_format",
    }),
    # JS global escape family (deprecated JS escape()/unescape())
    "javascript": frozenset({"escape", "unescape", "sanitizeHtml"}),
    "typescript": frozenset({"escape", "unescape", "sanitizeHtml"}),
}


def _repair_set_for_lang(lang: str) -> frozenset[str]:
    """Fix 162f: _REPAIR_FUNCTIONS plus this language's scoped bare names."""
    extra = _REPAIR_BARE_BY_LANG.get((lang or "").lower(), frozenset())
    if not extra:
        return _REPAIR_FUNCTIONS
    return _REPAIR_FUNCTIONS | extra

# Format-string sanitizers: sanitized ONLY when the format constant (arg0)
# contains no string-passthrough conversion (%s/%f/%e/%g/%u).  Checked
# per-call by _format_string_arg0 — never add these to _REPAIR_FUNCTIONS,
# because sprintf('%s', $x) passes taint straight through.
_FORMAT_STRING_SANITIZERS: frozenset[str] = frozenset({
    "sprintf", "printf", "vsprintf", "fprintf",
})

# Fix 114b (CVE-2026-126451): HTML-entity escaper family — functions whose
# job is encoding HTML-special characters (& < > " ').  They neutralize
# quote/tag breakout but leave URI schemes intact (`javascript:` survives
# htmlspecialchars with ENT_QUOTES), so their output concatenated into a
# URL-loading attribute literal (src='…' href='…') is still injectable.
# Members are publicly-recognized encoding functions plus verified thin
# wrappers (OpenEMR attr/text = htmlspecialchars ENT_QUOTES in
# library/htmlspecialchars.inc.php).  Deliberately EXCLUDED: urlencode /
# rawurlencode (encode ':' → scheme dies), json_encode (quotes the value),
# full-entity encoders like cleanValue (encode everything).
# Used only by the Path F URL-attribute sentinel, always paired with the
# enrich-time taint_type=='safe' gate — a bare name never fires alone.
_HTML_ENTITY_ESCAPERS: frozenset[str] = frozenset({
    "htmlspecialchars", "htmlentities",
    "html_escape", "escape_html", "escapeHtml",
    "esc_html", "esc_attr",  # WordPress — html-entity escapers
    "attr", "text",  # OpenEMR htmlspecialchars wrappers (Fix 108 set)
    "hsc", "htmlchars", "Format.htmlchars", "Format.input",  # DokuWiki / osTicket aliases
})

# Fix 159 (CVE-2026-103935): escapers that encode HTML-special chars but
# leave BOTH quote characters intact (htmlspecialchars with ENT_NOQUOTES).
# Safe in an HTML text-node context, UNSAFE inside any quoted attribute
# value — a bare `"` breaks out of value="…".  Used ONLY by the
# echo#attr-noquotes-sentinel pass, always paired with the enrich-time
# taint_type=='safe' gate, so a bare name never fires alone.
_NO_QUOTES_ESCAPERS: frozenset[str] = frozenset({
    # OpenEMR library/htmlspecialchars.inc.php @ v8_2_0:
    # function text($text) { return htmlspecialchars(($text ?? ''), ENT_NOQUOTES); }
    # (attr() is the ENT_QUOTES counterpart and stays a full repair.)
    "text",
})

# Fix 14: PHP type cast operators that sanitize taint.
# (int), (float), (bool), (array) casts destroy string content,
# making XSS/SQLi/injection impossible through the cast result.
_TYPE_CAST_SAFE: frozenset[str] = frozenset({
    "int", "integer", "float", "double", "real",
    "bool", "boolean", "array", "object",
})

# Fix 191d (CVE-2025-67325): PHP arithmetic binary operators.  ``+ - * / %
# **`` on NUMERIC operands always produce an int/float, so no path / query /
# markup content survives through the operator.  QloApps 1.8.0
# qlohotelreview saveReviewImages:
#   foreach ($files as $key => $file) {
#       $ext = pathinfo($file['rename'], PATHINFO_EXTENSION);
#       if (!in_array($ext, $allowedExtensions, true)) { continue; }
#       $imgPath = $dir.($key + 1).'.'.$ext;
#       ImageManager::resize($file['tmp_name'], $imgPath);
#   }
# The foreach key (tainted as a member of the $_FILES-derived array)
# reached the upload sink through ``$key + 1`` and kept the Fix 141c
# re-trace alive, so the whitelist guard on the real payload leg ($ext)
# could not veto — the PATCHED tree was reported at the resize call.
# PHP only: Java/Python ``+`` concatenates strings and must keep flowing.
#
# Fix 191d2 (osticket anchor regression): ``+`` is ALSO array union in PHP
# (``$fields = array(...) + $cdata``, ``$queues = array(0=>..) + $queues``)
# and a union keeps every element of BOTH operands — the element taint
# survives and the template echoes it.  Pruning ``+`` unconditionally
# silently dropped six CVI 1000 rows on the osticket anchor
# (advanced-search.tmpl.php:56/58, queue-fields.tmpl.php:71/73,
# ticket-print.tmpl.php:204/267).  Every site therefore prunes only when
# the result is PROVABLY a number — an operand is a numeric literal (see
# ``GraphAnalyzer._php_arith_yields_number``).  Anything else stays
# conservative and keeps flowing.
_PHP_ARITH_BINARY_OPS: frozenset[str] = frozenset({
    "+", "-", "*", "/", "%", "**",
})

# Node ``type`` values the PHP front end uses for a numeric literal.
_PHP_NUMERIC_LITERAL_TYPES: frozenset[str] = frozenset({
    "number", "int", "float", "double", "integer",
})

# Fix 21b-2: PHP functions whose result elements pass through a caller-
# supplied CALLBACK (arg0).  If the callback is provably safe, the whole
# result is sanitized (code=2) regardless of the passthrough annotation.
_ARRAY_CALLBACK_FUNCS: frozenset[str] = frozenset({
    "array_map", "array_filter", "array_walk", "array_walk_recursive",
    "usort", "uasort", "uksort",
})

_SINK_FUNCTIONS: frozenset[str] = frozenset({
    "system", "exec", "passthru", "shell_exec", "popen", "proc_open", "pcntl_exec", "expect_popen",
    "eval", "create_function",
    "call_user_func", "call_user_func_array", "register_tick_function", "register_shutdown_function", "dl",
    "usort", "uasort", "array_map", "array_filter",
    "echo", "print", "printf", "vprintf", "sprintf", "vsprintf", "print_r", "var_dump",
    "file_put_contents", "file_get_contents", "fopen", "readfile",
    "fwrite", "fputs",
    "include", "require", "include_once", "require_once",
    "header", "setcookie", "mail", "mb_send_mail",
    "unlink", "rmdir", "mkdir", "rename", "copy", "move_uploaded_file",
    "chmod", "chown", "chgrp", "symlink", "link",
    "curl_exec", "curl_setopt",
    "mysqli_query", "mysql_query", "pg_query", "sqlite_query",
    "mysql_db_query", "pg_execute", "pg_insert", "pg_select", "pg_update",
    "odbc_exec", "oci_parse", "sqlsrv_query", "db2_exec",
    "ldap_bind", "ldap_search", "ldap_add", "ldap_delete", "ldap_list", "ldap_read",
    "unserialize",
    "extract", "parse_str",
    "highlight_file", "show_source", "php_strip_whitespace",
    "simplexml_load_string", "simplexml_load_file",
    # Python
    "HttpResponse", "JsonResponse", "render", "render_to_string",
    "write", "writelines",
    "subprocess.run", "subprocess.call", "subprocess.Popen",
    "pickle.loads", "yaml.load", "exec", "eval",
    # Java
    "start", "ProcessBuilder",
    # Go
    "exec.Command", "Output", "Run",
    # C / C++
    "system", "popen", "pclose",
    # JavaScript
    "write", "eval",
    # Lua
    "os.execute", "io.popen",
    "os.remove", "io.open",
    "loadstring", "dofile", "require",
})

# Fix 92 (CVE-2026-33078 roxy-wi): ORM query-builder method names whose
# UNRESOLVED (library) call returns are parameterized query objects — the
# call's tainted args bind as SQL parameters, so the return must NOT
# inherit arg taint via the Fix 50-11 passthrough.  Deliberately excludes
# generic names whose return legitimately carries tainted data (join =
# str.join, replace = str.replace, get = dict.get, filter/values builtin,
# union = set.union) — an ORM-builder chain still dies at its first
# select/where/annotate segment, so excluding them costs no ORM coverage.
# A user-defined builder with a return statement resolves through
# analyze_function_return and never reaches this set.
_ORM_QUERY_BUILDER_METHODS: frozenset[str] = frozenset({
    "select", "where", "update", "insert", "delete", "exclude",
    "order_by", "group_by", "having", "limit", "offset", "distinct",
    "on_conflict", "get_or_none", "get_or_create", "except_",
    "annotate", "aggregate", "outerjoin", "paginate",
})

# Java parameter annotations that indicate user-controlled input
_USER_INPUT_PARAM_ANNOTATIONS: frozenset[str] = frozenset({
    "RequestParam", "RequestBody", "PathVariable", "CookieValue",
    "RequestHeader", "ModelAttribute", "CurrentUsername",
    "AuthenticationPrincipal",  # Spring: @AuthenticationPrincipal → controllable
})

# Java parameter types that are framework-injected (not user-controlled)
# These are resolved from Spring MVC / Servlet API arguments.
_FRAMEWORK_INJECTED_TYPES: frozenset[str] = frozenset({
    "Authentication", "Principal",
    "HttpServletRequest", "HttpServletResponse",
    "HttpSession", "ServletContext", "ServletContextAware",
    "Locale", "LocaleResolver", "TimeZone",
    "Model", "ModelMap", "RedirectAttributes",
    "BindingResult", "WebDataBinder",
    "MultipartFile[]", "MultipartFile",
    "ApplicationContext", "Environment", "WebGoatUser",
})

# Fix 53 (CVE-2026-15564, WFLY-22156): Java stream-typed entry parameters
# that carry REMOTE peer data are sources.  The CORBA IIOP request stream
# (org.omg.CORBA[_2_3].portable.InputStream) arrives straight off the
# network socket — EjbCorbaServant._invoke(opName, InputStream in, handler)
# unmarshals it into Java objects (readParams) BEFORE authentication.
# Deliberately EXCLUDES file streams (FileInputStream/FileReader/...) and
# in-JVM streams (ByteArrayInputStream/StringReader/...) — those are not
# remote peer input.  Mirrors the legacy matcher's 'InputStream in
# param_type' heuristic but restricted to network-facing stream types.
_JAVA_STREAM_SOURCE_TYPES: frozenset[str] = frozenset({
    "InputStream",                   # org.omg.CORBA.portable.InputStream (IIOP)
    "ObjectInput",                   # RMI/IIOP unmarshalling
    "Reader",                        # servlet-style char streams (rare, network)
    "Socket", "DatagramSocket",      # raw network endpoints
    "Channel", "SocketChannel", "ServerSocketChannel", "DatagramChannel",
})

# Fix 135a (CVE-2026-90436, Apache Axis1): Java framework callback interface
# entry params are remote-content sources.  org.apache.axis.encoding.
# Callback is the Axis SOAP deserialization contract — the SAX framework
# invokes setValue(value, hint) with the freshly parsed element content of
# the INBOUND SOAP body (parsed pre-authentication during service
# dispatch), so every implementer's `value` param is attacker XML.  Keyed
# by interface bare name -> {method: (source positions, min param count)}.
# The (value, hint) shape is pinned by the min param count (>= 2): a
# single-arg `setValue(String)` on an unrelated class named Callback can
# never satisfy it.  Bare-name interface matching is acceptable here
# because the pair (interface "Callback", method "setValue", two params)
# is the Axis contract itself; extend with other deserializer callback
# contracts as corpora demand (SAX DefaultHandler-style entry params
# belong here too, with their own shapes).
_JAVA_CALLBACK_SOURCE_INTERFACES: dict[str, dict[str, tuple[tuple[int, ...], int]]] = {
    "Callback": {"setValue": ((0,), 2)},
}

# Fix 177a (CVE-2025-30220 GeoTools gt-xsd-core): SAX ContentHandler
# callbacks.  A server that feeds request XML to a SAX parser hands the
# parsed document to the handler's callback methods: ``startElement(uri,
# localName, qName, atts)`` receives the element's attributes (an
# ``xsi:schemaLocation`` pair in the root element is exactly what
# ParserHandler.loadSchemas turns into a schema URL), ``characters(ch,
# start, length)`` the element text, ``processingInstruction(target,
# data)`` the PI payload.  Those params are remote-content sources for
# every handler class, exactly like the Axis Callback contract above.
# Handler classes implement org.xml.sax.ContentHandler directly or — the
# overwhelmingly common form — extend one of the SAX adapter base classes
# (DefaultHandler / DefaultHandler2 / HandlerBase), which the graph
# records as a crg "extends" edge to a class node named after the base.
# Keyed by callback method -> (source positions, min param count); the
# min param count pins the SAX shapes (an unrelated ``startElement(
# String)`` can never satisfy them).
_JAVA_SAX_CALLBACK_METHODS: dict[str, tuple[tuple[int, ...], int]] = {
    "startElement": ((3,), 4),
    "endElement": ((3,), 4),
    "characters": ((0,), 3),
    "processingInstruction": ((0, 1), 2),
}
_JAVA_SAX_HANDLER_BASES: frozenset[str] = frozenset({
    "ContentHandler", "DefaultHandler", "DefaultHandler2", "HandlerBase",
})

# Go types that carry user-controlled HTTP request data.
# Parameters with these types in Go handler functions are SOURCES (controllable),
# unlike Java where HttpServletRequest is framework-injected (uncontrollable).
_GO_SOURCE_TYPES: frozenset[str] = frozenset({
    # *http.Request removed: only specific methods (r.URL.Query.Get, r.FormValue, etc.) are sources
    # The type itself is not a source - framework internal handling
})

# Fix 165a (CVE-2026-44181 Jupyter Enterprise Gateway): kernel-launch
# entry methods whose ``**kwargs`` carries the user-supplied kernel env
# (every KERNEL_* key of the POST /api/kernels body, merged by EG's
# MainKernelHandler.post into kernel_manager.start_kernel(env=env) and
# forwarded by the external jupyter_client into these entry methods —
# no CG edge from scanned code can ever bind them).  Restricted to
# classes whose extends closure reaches RemoteKernelManager /
# RemoteProcessProxy, and armed only when the source registry detected
# an enterprise_gateway/jupyter_server project marker.
_JUPYTER_KERNEL_ENV_METHODS: frozenset[str] = frozenset({
    "launch_process",              # *ProcessProxy.launch_process(**kwargs)
    "_determine_kernel_pod_name",  # k8s pod-name jinja render input
    "_launch_kernel",              # RemoteKernelManager._launch_kernel(**kwargs)
})

# Spring/JAX-RS annotations that mark a parameter as user-controlled input
_USER_CONTROLLED_ANNOTATIONS: frozenset[str] = frozenset({
    "RequestParam", "PathVariable", "RequestBody", "RequestHeader",
    "CookieValue", "ModelAttribute", "MatrixVariable",
    "PathParam", "QueryParam", "FormParam", "HeaderParam",
    "CookieParam", "Context",  # JAX-RS
})

_TYPE_VALIDATION_FUNCS: frozenset[str] = frozenset({
    # PHP
    "is_numeric", "is_int", "is_integer", "is_float", "is_double",
    "ctype_digit", "ctype_alnum", "ctype_alpha", "ctype_xdigit",
    "ctype_lower", "ctype_upper", "ctype_graph", "ctype_print",
    "ctype_punct", "ctype_space", "ctype_cntrl",
    "preg_match",  # PHP regex validation (whitelist/guard pattern)
    "check_input_parameter",  # PHP custom parameter validation (Piwigo, etc.)
    # Project-level whitelist validators (common helper names).  These take
    # the value and return true only for a restricted charset, so a value
    # that passes them cannot carry injection payloads:
    #   is_version        — numeric + decimal (pts_strings, Phoronix)
    #   is_alnum/is_alpha — alphanumeric / alphabetic wrappers
    "is_version", "is_alnum", "is_alpha", "is_alphanumeric",
    # Python
    "isdigit", "isalpha", "isalnum", "isdecimal", "isnumeric",
    "isupper", "islower", "istitle", "isspace",
    "isascii", "isidentifier", "isprintable",
    "isfinite", "isinf", "isnan",
    # NOTE Fix 99 (CVE-2026-29080): isinstance/issubclass/hasattr/callable
    # are TYPE/REFLECTION checks, not content validators — the true branch
    # of `if isinstance(key, InstrumentedAttribute)` still carries an
    # arbitrary attacker string.  Crediting them as function-level guards
    # let ONE isinstance anywhere in a function kill every taint trace on
    # the checked variable (rucio FilterEngine: 21 isinstance branches
    # suppressed the whole filters→text() SQLi chain).  isascii also does
    # NOT exclude quotes but is kept (pre-existing behavior, charset-only
    # relaxation is out of scope here).
    # Django open-redirect / URL validation guards
    "url_has_allowed_host_and_scheme", "is_safe_url",
    "validate_unicode_slug", "iri_to_uri",
    # Java — canonical path validation (path traversal guard)
    "getCanonicalPath",
})

# Fix 20b regression guard: existence/emptiness checks.  Their
# builtin_knowledge entries carry safe=True (the *return value* is safe),
# but they prove nothing about the *argument's* content, so they must never
# satisfy the Fix 20a safe-predicate branch guard.
_EXISTENCE_CHECK_FUNCS: frozenset[str] = frozenset({
    # PHP
    "isset", "empty", "is_null", "array_key_exists", "property_exists",
    "in_array",  # membership only — content unchanged
    # Fix 116c (CVE-2026-126481): PHP type-check predicates return a bool
    # about the argument's SHAPE, not its content — the same neutral class
    # as isset/empty (mirrors _NEUTRAL_GUARD_PREDS, Fix 42u).  That
    # `is_string($tmp_name)` passes proves nothing about the string's
    # content; these builtins carry safe=True (bool return value) which
    # Fix 20a's safe-predicate branch guard must not misread as a value
    # constraint.  Observed live: `if (is_string($tmp_name) && $tmp_name
    # !== '')` around the OpenEMR 835 upload handler vetoed the whole
    # tmp_name → ParseERA → global $eraname → rename() chain.
    "is_string", "is_bool", "is_scalar", "is_int", "is_integer",
    "is_float", "is_double", "is_long", "is_array", "is_object",
    "is_iterable", "is_countable", "is_callable", "is_resource",

    # Python
    "hasattr",
    # Java
    "containsKey", "containsValue", "contains",
})

# Java/Kotlin parameter annotations that indicate the parameter is
# framework-injected and NOT user-controlled input.
_SAFE_PARAM_ANNOTATIONS: frozenset[str] = frozenset({
    "@CurrentUsername", "@AuthenticationPrincipal",
    "@CurrentUser", "@LoginUser",
    "@ActiveUser", "@AuthUser",
})

_SAFE_CONSTRAINT_OPS: frozenset[str] = frozenset({"==", "==="})

_CALL_TYPES = {
    OperatorType.CALL.value,
    OperatorType.STATIC_CALL.value,
    OperatorType.METHOD_CALL.value,
    OperatorType.NEW.value,
}

# Fix 182a (CVE-2025-63689): known return types of java FLUENT-CHAIN FACTORY
# calls, keyed by the factory method name.  Only consulted by
# GraphAnalyzer._java_fluent_chain_typed_candidates for the LAST call of a
# pure fluent chain rooted at a factory call (``this.lambdaQuery()`` /
# ``Wrappers.lambdaQuery()``), and only ever binds when a rule names the
# resulting ``<Type>.<method>`` — the table itself nominates nothing.
# MyBatis-Plus (com.baomidou.mybatisplus): ServiceImpl.query()/lambdaQuery()/
# update()/lambdaUpdate() return the *ChainWrapper* variants, the static
# Wrappers.* factories return the plain wrappers; both families inherit the
# raw-SQL-fragment methods (last/apply/having/inSql/setSql) from
# AbstractWrapper, so one candidate set covers both shapes.
_JAVA_FLUENT_CHAIN_FACTORY_TYPES: dict[str, tuple[str, ...]] = {
    "lambdaQuery": ("LambdaQueryChainWrapper", "LambdaQueryWrapper"),
    "lambdaUpdate": ("LambdaUpdateChainWrapper", "LambdaUpdateWrapper"),
    "query": ("QueryChainWrapper", "QueryWrapper"),
    "update": ("UpdateChainWrapper", "UpdateWrapper"),
}

# ---------------------------------------------------------------------------
# AnalysisResult
# ---------------------------------------------------------------------------

@dataclass
class AnalysisResult:
    """Unified analysis result — replaces legacy (code, cp, expr_lineno).

    code values: 1=controllable, 2=repaired, 3=inconclusive, -1=uncontrollable,
    'deps'=depends on caller variables.
    """
    code: int | str = 3
    reason: str = ""
    chain: list[dict] = field(default_factory=list)
    path: list[int] = field(default_factory=list)
    deps: list[str] = field(default_factory=list)
    expr_lineno: int = 0

    @property
    def is_controllable(self) -> bool: return self.code in (1, 4)
    @property
    def is_repaired(self) -> bool: return self.code == 2
    @property
    def is_inconclusive(self) -> bool: return self.code == 3
    @property
    def is_uncontrollable(self) -> bool: return self.code == -1
    @property
    def has_deps(self) -> bool: return self.code == "deps"

    def __repr__(self) -> str:
        return (f"AnalysisResult(code={self.code!r}, reason={self.reason!r}, "
                f"path_len={len(self.path)}, deps={self.deps})")

# ---------------------------------------------------------------------------
# GraphAnalyzer
# ---------------------------------------------------------------------------

class GraphAnalyzer:
    """Vulnerability backtracking on an igraph AST graph.

    Usage::

        analyzer = GraphAnalyzer(graph, language="php")
        sinks = analyzer.find_sinks()
        for sink in sinks:
            result = analyzer.parameters_back(sink["vid"])

    图上的 function 节点可携带 taint_type 属性（由 knowledge_bridge 在
    构建阶段标注）。parameters_back 遇到 call 时沿 cg 边找到 function，
    直接根据 function 节点的 taint_type 判定可控性，无需运行时查询知识库。
    """

    def __init__(self, graph: ig.Graph, language: str = "php",
                 source_registry=None, framework_method_sinks: set[str] | None = None,
                 db_probe_methods: set[str] | None = None,
                 framework_static_sinks: set[str] | None = None, php_entry_file=None) -> None:
        self.graph = graph
        self._php_entry_file = os.path.realpath(php_entry_file) if php_entry_file else None
        self.language = language
        # Fix 48a: per-svid repair context (None = svid-blind legacy mode)
        self._sink_svid = None
        # Fix 169b2 (CVE-2024-44065): candidate svid set of the current sink
        # when more than one rule claims it (PHP echo/print are claimed by
        # both CVI_1000 and the legacy CVI_10002 — every PHP echo sink had
        # _sink_svid None, so the per-svid registry was never consulted at
        # the most common XSS sink; see _registry_safe_for_sink).
        self._sink_svid_candidates: frozenset = frozenset()
        self._repair_registry = None
        self._decision_cache: dict[int, AnalysisResult] = {}
        self._builtin_knowledge_cache: dict | None = None
        # Fix 106: depth of nested parameters_back calls that walk the PATH
        # argument of a _FILE_CONTENT_READERS builtin (fopen etc.).
        self._file_read_arg_depth = 0
        # Fix 191c (CVE-2025-67325): >0 while parameters_back walks the
        # DESTINATION-path argument of an upload sink (scanner sets it around
        # the per-arg PB call for a path-only sink, php only).  In that
        # context $_FILES[...]['name'] — the client-supplied original
        # filename — IS a source (the extension the attacker picked is the
        # CWE-434 payload); outside it 'name' stays a server non-source.
        self._upload_dst_arg_depth = 0
        self._call_stack: list[str] = []
        # Fix 83 (CVE-2026-32613 anchor FP root-cause): call-site bindings
        # for inline return traces.  While analyze_function_return recurses
        # into a callee body, each formal param node maps to THIS call's
        # actual arg (context-sensitive substitution).  Each frame dict is
        # {param_vid: (arg_vid, call_vid)} plus a "__sig__" cache signature.
        self._afr_bindings: list[dict] = []
        self._source_registry = source_registry
        # Framework method sinks: short method names from tamper EXTRA_SINKS
        # that are safe to match without qualified-name resolution because they
        # come from framework tamper configuration (e.g. Laravel DB::raw →
        # method 'raw' on Eloquent Builder, WordPress $wpdb->query → 'query').
        # These are receiver-type-agnostic: any ->raw() / ->query() call is a
        # potential sink regardless of the object's resolved type.
        self._framework_method_sinks: set[str] = framework_method_sinks or set()
        # Fix 71d: rule-driven generic-DB probes (PHP ->query/->exec), kept
        # SEPARATE from framework_method_sinks: Path C admits them (static
        # receiver method calls) but Path D dynamic-dispatch expansion must
        # NOT use them — `$this->CI->$rule($postdata, $param)` CodeIgniter
        # validator callbacks exploded into 4 FPs when 'query' entered the
        # framework whitelist (hm Form_validation anchor).
        self._db_probe_methods: set[str] = db_probe_methods or set()
        # Fix 112 (CVE-2026-126480): framework STATIC sinks — `Class::method`
        # patterns from tamper EXTRA_SINKS, stored as the dotted two-segment
        # tail ("queryutils.sqlstatementthrowexception").  Same contract as
        # _framework_method_sinks (receiver-agnostic), but for static calls:
        # the call site may carry the FULLY-QUALIFIED name
        # (\OpenEMR\...\QueryUtils::sqlStatementThrowException) while the
        # declared pattern is the short form (QueryUtils::sql...).  Path B
        # exact-matching on the use-edge fullname missed those; the tail
        # match requires BOTH class and method, so it stays qualified.
        self._framework_static_sinks: set[str] = framework_static_sinks or set()
        # Fix 93 (CVE-2026-29080): lazy per-file python from-import alias map
        # ({file_path: {local_name: module}}), used by find_sinks to resolve
        # bare calls like `text(...)` (from sqlalchemy import text) to their
        # library-qualified sink name.
        self._py_import_aliases: dict[str, dict[str, str]] | None = None
        # Fix 174 (CVE-2026-45568 zrok): {file_path: {module-level def/class
        # name}} for python corpus definitions — a bare call bound to one of
        # these is the corpus symbol, never the library sink of the same
        # short name (see _python_bare_name_corpus_bound).
        self._py_corpus_defs: dict[str, set[str]] | None = None
        self._py_corpus_bound_memo: dict[tuple[str, str], bool] = {}

        # --- 预构建 O(1) 索引 ---
        # 边索引: label → {src_vid: [tgt_vid, ...]}
        self._esrc: dict[str, dict[int, list[int]]] = {}
        # 边索引: label → {tgt_vid: [src_vid, ...]}
        self._etgt: dict[str, dict[int, list[int]]] = {}
        for e in graph.es:
            el = _vattr(e, 'label', '') or ''
            self._esrc.setdefault(el, {}).setdefault(e.source, []).append(e.target)
            self._etgt.setdefault(el, {}).setdefault(e.target, []).append(e.source)

        # 节点索引: label → [vid, ...]
        self._nlbl: dict[str, list[int]] = {}
        # 节点索引: (label, name) → [vid, ...]
        self._nname: dict[tuple[str, str], list[int]] = {}
        # Fix 63 (perf): function-node lookup indexes for find_function_def —
        # exact fullname bucket and namespace-tail bucket ('\'-separated,
        # matching the legacy endswith('\' + name) arm exactly).
        self._ffull: dict[str, list[int]] = {}
        self._ftail: dict[str, list[int]] = {}
        for v in graph.vs:
            _via_db_probe = False
            vl = _vattr(v, 'label', '') or ''
            vn = _vattr(v, 'name', '') or ''
            self._nlbl.setdefault(vl, []).append(v.index)
            if vn:
                self._nname.setdefault((vl, vn), []).append(v.index)
            if vl == NodeLabel.FUNCTION.value:
                vf = _vattr(v, 'fullname', '') or ''
                if vf:
                    self._ffull.setdefault(vf, []).append(v.index)
                    tail = vf.rsplit('\\', 1)[-1]
                    if tail and tail != vf:
                        self._ftail.setdefault(tail, []).append(v.index)

        # _nfile 索引延迟构建：只在 _find_identifier_by_name 首次调用时构建
        self._nfile: dict[tuple[str, str, str], list[int]] | None = None

        # 文件级索引：(label, file) → [(lineno, vid), ...] sorted by lineno
        # 用于 _has_function_level_guard 等函数的快速局部查找
        self._nfile_lineno: dict[tuple[str, str], list[tuple[int, int]]] = {}
        # Fix 184 (perf)：file → [(lineno, vid, name)]，只含 type-validation 调用节点，
        # 延迟按文件构建（_has_function_level_guard step 4 原来每次扫全文件 operator）
        self._val_call_ops_by_file: dict[str, list[tuple[int, int, str]]] = {}
        for v in graph.vs:
            _via_db_probe = False
            vl = _vattr(v, 'label', '') or ''
            vf = _vattr(v, 'file_path', '') or _vattr(v, 'path', '')
            vln = int(_vattr(v, 'lineno', 0) or 0)
            if vl and vf:
                self._nfile_lineno.setdefault((vl, vf), []).append((vln, v.index))
        for key in self._nfile_lineno:
            self._nfile_lineno[key].sort()

        # branch_safe DFG 边集合：(source_vid, target_vid)}
        # 替代 edge attribute 查询，O(1) lookup
        self._branch_safe_set: set[tuple[int, int]] = set()

        self._mark_branch_safe_dfg()

    # --- Sink discovery ---------------------------------------------------

    # Fix 70c: does the sprintf call at vid use a CONSTANT first argument
    # (the template literal) that carries a SQL-quote-interpolation shape?
    # Used by the scanner's fmt-only exception: PHP sprintf with a SQL-shaped
    # const template is the SQL literal-concat sentinel — its VALUE args are
    # the injection carriers and must remain taint-checkable.
    # Fix 70q: strongly-SQL shapes only (see find_sinks Path E) — the bare
    # "= '%s'" form matched HTML attribute templates and produced FPs.
    _SQL_TMPL_RE = re.compile(
        r"""%s[\s,]*'%s'|"""
        r"""(?:LIKE|SIMILAR\s+TO|POSIX|~)\s*'?%s'?|"""
        r"""VALUES?\s*\(\s*[^)]*'%s'|"""
        r"""MATCH\s*\([^)]*\)\s*AGAINST\s*\(\s*'%s'""", re.IGNORECASE)

    def _db_probe_arg_has_internal_source(self, call_vid: int,
                                          max_hops: int = 14) -> bool:
        """Fix 84 (CVE-2026-30530): in-function generic-DB probe gate.

        Fix 71e restricted the ->query()/->exec() probes to file scope
        because library wrappers (CI mysql_driver::query($sql), osticket
        db_query) would report the wrapper itself — there the SQL arg is an
        entry parameter whose safety is decided at each CALLER (structural
        FP).  But application action methods (sourcecodester
        Actions::save_customer: foreach($_POST) -> $data -> $this->query())
        hold the WHOLE chain inside the method body: taint originates from
        a superglobal INSIDE the same function, not from an entry
        parameter.  Semantic gate replaces the scope gate for in-function
        call sites: bind the probe only when a bounded backward dfg walk
        from the call's argument(s) reaches        a source node (superglobal /
        registry source).  Fix 84b: the walk must TERMINATE at entry
        'parameter' nodes — dfg arg-binding edges cross the call graph
        (caller $_POST → Installer.$vars → db_create_database($database)
        → query), and without the boundary the osticket wrapper anchors
        light up again exactly like Fix 71e's original FPs.  An entry
        parameter's safety is decided at each CALLER.
        """
        try:
            arg_vids = [e.target for e in self._edge_out(call_vid, "ast")
                        if _vattr(e, "role") == "arg"]
            if not arg_vids:
                arg_vids = [de.source
                            for de in self._edge_in(call_vid, "dfg")]
            seen: set[int] = set()
            frontier = list(arg_vids)
            for _hop in range(max_hops):
                if not frontier:
                    return False
                nxt: list[int] = []
                for vid in frontier:
                    if vid in seen:
                        continue
                    seen.add(vid)
                    nv = self.graph.vs[vid]
                    if _vattr(nv, "label") == NodeLabel.IDENTIFIER.value:
                        nm = _vattr(nv, "name", "")
                        if nm and (self._is_source_variable(nm)
                                   or self._is_source_via_member_chain(vid, nm)):
                            return True
                    # Fix 84b: entry parameters end this path — taint from
                    # a CALLER is decided at the caller, not here.
                    if _vattr(nv, "label") == "parameter":
                        continue
                    for de in self._edge_in(vid, "dfg"):
                        if de.source not in seen:
                            nxt.append(de.source)
                frontier = nxt
            return False
        except Exception:
            return False

    def _db_probe_receiver_is_statement(self, call_vid: int) -> bool:
        """Fix 183 (CVE-2025-55343 Quipux): veto the generic-DB probe on
        statement objects.

        The ADODB tamper adds ADOConnection::Execute($sql) to the db-probe
        set under the case-insensitive short-name match, which also captures
        PDOStatement::execute($params) / mysqli_stmt::execute() — the
        bound-parameter EXECUTOR whose argument is the params array, never
        raw SQL ($stmt = $pdo->prepare($sql); $stmt->execute([$_GET['id']])
        lit up as CVI 1005 the moment an ADODB marker was present).  A
        statement object is obtained ONLY from a ->prepare() call, so the
        receiver identifier's reaching definition (assign RHS) names its
        class: when that RHS is a prepare() call, this is the executor, not
        the connection.  Receiver resolution follows the member chain from
        the callee property identifier ($db->conn->Execute: Execute <-member-
        conn <-member- $db) to the nearest VARIABLE identifier — that is the
        USE-SITE node, which carries no assign edge of its own — then a
        bounded backward dfg walk over variable identifiers reaches the
        assignment LHS whose ast edge names the RHS call op.
        """
        try:
            callee_props = [e.target for e in self._edge_out(call_vid, "ast")
                            if _vattr(e, "role", "") == "callee"]
            frontier = list(callee_props)
            seen: set[int] = set(callee_props)
            receivers: list[int] = []
            for _ in range(4):
                if not frontier:
                    break
                nxt: list[int] = []
                for p in frontier:
                    for me in self._edge_in(p, "member"):
                        r = me.source
                        if r in seen:
                            continue
                        seen.add(r)
                        if _vattr(self.graph.vs[r], "type", "") == "variable":
                            receivers.append(r)
                        else:
                            nxt.append(r)
                frontier = nxt
            frontier = list(receivers)
            for _ in range(3):
                if not frontier:
                    return False
                nxt = []
                for vid in frontier:
                    rhs = self._find_assign_rhs_call(vid)
                    if rhs is not None:
                        rn = (_vattr(self.graph.vs[rhs], "name", "") or "")
                        if rn.lower().rsplit(".", 1)[-1] == "prepare":
                            return True
                    for de in self._edge_in(vid, "dfg"):
                        s = de.source
                        if s in seen:
                            continue
                        seen.add(s)
                        sv = self.graph.vs[s]
                        if (_vattr(sv, "label", "") == NodeLabel.OPERATOR.value
                                and _vattr(sv, "type", "") in _CALL_TYPES):
                            cn = (_vattr(sv, "name", "") or "")
                            if cn.lower().rsplit(".", 1)[-1] == "prepare":
                                return True
                            continue
                        if (_vattr(sv, "label", "") == NodeLabel.IDENTIFIER.value
                                and _vattr(sv, "type", "") == "variable"):
                            nxt.append(s)
                frontier = nxt
            return False
        except Exception:
            return False

    def _sprintf_sql_template_guard(self, vid: int) -> bool:
        try:
            args = [e.target for e in self._edge_out(vid, "ast")
                    if _vattr(e, "role", "") == "arg"]
            if not args:
                return False
            tmpl = str(_vattr(self.graph.vs[args[0]], "name", "") or "")
            # Fix 70e: phply stores string literals WITHOUT their quotes
            # ('"(%s %s \'%s\')"'), so a startswith-quote requirement never
            # holds; the SQL-shape regex alone discriminates.
            return ("%s" in tmpl and bool(self._SQL_TMPL_RE.search(tmpl)))
        except Exception:
            return False

    def _import_alias_map(self) -> dict[str, dict[str, str]]:
        """Fix 93 (CVE-2026-29080): build {file_path: {local_name: module}}
        from python `from X import a[, b as c]` import nodes (once per graph).

        Import nodes carry structured attributes (type='from_import',
        module='sqlalchemy', names="['text']"), so no source re-parsing is
        needed.  Used to resolve bare calls to library-qualified sink names.
        """
        if self._py_import_aliases is not None:
            return self._py_import_aliases
        amap: dict[str, dict[str, str]] = {}
        try:
            import ast as _ast
            for iv in self._nlbl.get(NodeLabel.IMPORT.value, []):
                v = self.graph.vs[iv]
                if _vattr(v, 'type', '') != 'from_import':
                    continue
                if _vattr(v, 'language', '') != 'python':
                    continue
                mod = _vattr(v, 'module', '') or ''
                fp = _vattr(v, 'file_path', '') or ''
                names_raw = _vattr(v, 'names', '') or ''
                if not mod or not fp or not names_raw:
                    continue
                try:
                    names = _ast.literal_eval(names_raw)
                    if not isinstance(names, (list, tuple)):
                        names = [names]
                except Exception:
                    names = [n.strip().strip('\'"')
                             for n in names_raw.strip('[]').split(',')
                             if n.strip()]
                d = amap.setdefault(fp, {})
                for n in names:
                    n = str(n).strip()
                    if not n:
                        continue
                    if ' as ' in n:
                        _alias = n.partition(' as ')[2].strip()
                        if _alias:
                            d[_alias] = mod
                    else:
                        d[n] = mod
        except Exception:
            pass
        self._py_import_aliases = amap
        return amap

    def _python_corpus_defs(self) -> dict[str, set[str]]:
        """Fix 174: {file_path: {MODULE-LEVEL def/class name}} over python
        corpus definition nodes (once per graph).

        Only module-level definitions count: a def nested in a function or
        a method inside a class shadows nothing at module scope, so it must
        not veto a same-file bare call elsewhere (the same-file-first call
        binding of Fix 156b applies to calls, this index is about names a
        bare call can actually resolve to).
        """
        if self._py_corpus_defs is not None:
            return self._py_corpus_defs
        idx: dict[str, set[str]] = {}
        try:
            for lbl in (NodeLabel.FUNCTION.value, NodeLabel.CLASS.value):
                for dv in self._nlbl.get(lbl, []):
                    vtx = self.graph.vs[dv]
                    if _vattr(vtx, "language", "") != "python":
                        continue
                    fp = _vattr(vtx, "file_path", "") or ""
                    nm = _vattr(vtx, "name", "") or ""
                    if not fp or not nm:
                        continue
                    nested = False
                    for e in self._edge_in(dv, "own"):
                        if _vattr(self.graph.vs[e.source], "label", "") in (
                                NodeLabel.FUNCTION.value, NodeLabel.CLASS.value):
                            nested = True
                            break
                    if not nested:
                        for e in self._edge_in(dv, "ast"):
                            if _vattr(self.graph.vs[e.source], "label", "") in (
                                    NodeLabel.FUNCTION.value, NodeLabel.CLASS.value):
                                nested = True
                                break
                    if not nested:
                        idx.setdefault(fp, set()).add(nm)
        except Exception:
            pass
        self._py_corpus_defs = idx
        return idx

    def _python_module_is_corpus(self, mod: str, defs: dict[str, set[str]]) -> bool:
        sfx = mod.replace(".", "/")
        return any(cf.endswith(sfx + ".py") or cf.endswith(sfx + "/__init__.py")
                   for cf in defs)

    def _python_bare_name_corpus_bound(self, vid: int, name: str) -> bool:
        """Fix 174 (CVE-2026-45568 zrok): does a python BARE call ``name(...)``
        resolve to a corpus definition instead of the library sink that
        shares the short name?

        The 7006 SSTI rule lists bare ``Environment`` (jinja2).  zrok's
        ``@dataclass class Environment`` (zrok2/environment/root.py:27) was
        constructed bare at enable.py:81 / root.py:214 and nominated as an
        SSTI sink on the strength of the short name alone — a config/API
        response flowing into a dataclass.  Resolution:

        1. same-file module-level ``def/class name`` — the corpus symbol
           shadows the library name for the whole module (156b precedent).
        2. the file's ``from <module> import name`` map (Fix 93 index): when
           <module> is a corpus module (``zrok2.environment.root`` → a file
           in the graph) that defines ``name`` at module level, the bare call
           is that corpus symbol.  A corpus module that merely RE-EXPORTS the
           library symbol (``from jinja2 import Environment`` in a corpus
           ``__init__.py``) does not veto.

        Anything unresolved (external module, alias chains, relative imports
        the index does not normalise) returns False — the library sink stays
        nominated, preserving every existing TP.  The jupyter GT
        (``env.from_string(pod_name)``, k8s.py:236) is a qualified
        ``.from_string`` sink and is untouched.
        """
        key = (_vattr(self.graph.vs[vid], "file_path", "") or "", name)
        if key in self._py_corpus_bound_memo:
            return self._py_corpus_bound_memo[key]
        res = False
        try:
            defs = self._python_corpus_defs()
            fp, nm = key
            if nm in defs.get(fp, ()):
                res = True
            else:
                mod = self._import_alias_map().get(fp, {}).get(nm)
                if mod:
                    sfx = mod.replace(".", "/")
                    for cf, names in defs.items():
                        if not (cf.endswith(sfx + ".py") or cf.endswith(sfx + "/__init__.py")):
                            continue
                        rexp = self._import_alias_map().get(cf, {}).get(nm)
                        if rexp and rexp != mod and not self._python_module_is_corpus(rexp, defs):
                            continue  # corpus re-export of an external symbol
                        if nm in names:
                            res = True
                            break
        except Exception:
            res = False
        self._py_corpus_bound_memo[key] = res
        return res

    def _python_receiver_typed_candidate(self, vid: int, short_name: str) -> str:
        cands = self._python_receiver_typed_candidates(vid, short_name)
        return cands[0] if cands else ""

    def _python_receiver_typed_candidates(self, vid: int, short_name: str) -> list[str]:
        """Fix 134 (CVE-2026-64849): receiver-typed qualified name for a
        python method call — ``requests.Session.post`` for
        ``session.post(...)``.

        Fix 195a (CVE-2026-10561 Langflow): returns EVERY candidate, and a
        CONSTRUCTOR stub imported through ``from <module> import <Class>``
        is qualified through the call file's from-import map.  The use-edge
        stub of ``python_repl = PythonREPL(_globals=globals_)`` carries only
        the bare class name (stub ``PythonREPL``, alias resolved_name
        ``PythonREPL`` — the Fix 72b two-hop chain qualifies attribute-chain
        callees like ``requests.Session``, not from-imported names), so the
        qualified-only test rejected it and ``python_repl.run(self.python_code)``
        (langchain_experimental PythonREPL, the Python Interpreter component's
        exec sink) never produced a candidate.  Fix 93's map gives
        ``PythonREPL -> langchain_experimental.utilities``; the same
        module-prefix-boundary candidates are tried (full path first,
        shortest last): ``<module...>.<Class>.<method>``.  The candidate is
        still QUALIFIED and only binds when a rule names it (CVI 7001 names
        ``langchain_experimental.utilities.PythonREPL.run``); a name the
        file does not import (locally defined class) yields no candidate.

        The receiver identifier is the member-edge source of the callee
        identifier (``session`` --member--> ``post``).  Its type comes from
        either form of python typing evidence, walked over reaching-def
        (dfg in-) edges, bounded:

        1. ANNOTATION — a function PARAMETER carrying ``type_hint``
           (``def f(..., session: requests.Session, ...)``).  The java
           analog is declared ``java_type`` (Fix 79/133c); python
           annotations are its counterpart.
        2. CONSTRUCTOR — a reaching def that is a call op resolving
           (use-edge) to a QUALIFIED external stub
           (``session = requests.Session()``).

        QUALIFIED-only discipline: a type must carry >= 2 dotted segments
        (single-segment annotations like 'Webhook'/'Session' cannot bind
        to a qualified sink without becoming short-name matches).  The
        annotation form additionally requires the parameter to live in
        the call's own file (Fix 133c same-file doctrine); constructor
        stubs are file-less externals, qualified by module instead.
        Returns "" when nothing resolvable.
        """
        try:
            g = self.graph
            op = g.vs[vid]
            op_fp = str(_vattr(op, "file_path", "") or "")
            out: list[str] = []
            _amap195: dict[str, str] | None = None

            def _add195(c: str) -> None:
                if c and c not in out:
                    out.append(c)
            # callee identifier (ast role=callee)
            callee_vid = None
            for e in self._edge_out(vid, "ast"):
                if (_vattr(e, "role") == "callee"
                        and _vattr(g.vs[e.target], "label")
                        in ("identifier", "property")):
                    callee_vid = e.target
                    break
            if callee_vid is None:
                return ""
            # receiver identifier = member-edge source of the callee
            recv_vid = None
            for e in self._edge_in(callee_vid, "member"):
                if _vattr(g.vs[e.source], "label") == "identifier":
                    recv_vid = e.source
                    break
            if recv_vid is None:
                return ""
            # bounded reaching-def walk over dfg in-edges
            seen: set[int] = set()
            frontier = [recv_vid]
            for _ in range(3):
                nxt: list[int] = []
                for rvid in frontier:
                    if rvid in seen:
                        continue
                    seen.add(rvid)
                    rnode = g.vs[rvid]
                    rlbl = _vattr(rnode, "label")
                    if rlbl == "parameter":
                        th = str(_vattr(rnode, "type_hint", "") or "")
                        th = th.split("<")[0].strip()
                        if ("." in th
                                and str(_vattr(rnode, "file_path", "") or "")
                                == op_fp):
                            return [f"{th}.{short_name}"]
                        continue
                    if rlbl == "operator":
                        # constructor reaching def: qualified callee via the
                        # use-edge external stub and its alias edges
                        # (op 'Session' -> use stub 'Session' -> alias
                        # 'requests.Session', resolved_name carries the
                        # qualified form — the Fix 72b two-hop chain)
                        for ue in self._edge_out(rvid, "use"):
                            stub_names = [str(_vattr(g.vs[ue.target], "name", "") or "")]
                            for ae in self._edge_out(ue.target, "alias"):
                                _rn = _vattr(ae, "resolved_name", "")
                                if _rn:
                                    stub_names.append(str(_rn))
                                stub_names.append(
                                    str(_vattr(g.vs[ae.target], "name", "") or ""))
                            for nm in stub_names:
                                nm = str(nm or "")
                                if not nm:
                                    continue
                                if "." in nm:
                                    _add195(f"{nm}.{short_name}")
                                    continue
                                # Fix 195a: bare from-imported class name —
                                # qualify through the file's import map.
                                if _amap195 is None:
                                    _amap195 = self._import_alias_map().get(op_fp) or {}
                                _mod195 = _amap195.get(nm)
                                if _mod195:
                                    _parts195 = _mod195.split(".")
                                    for _i195 in range(len(_parts195), 0, -1):
                                        _add195(".".join(_parts195[:_i195] + [nm])
                                                + f".{short_name}")
                        continue
                    # identifier: keep walking its own reaching defs
                    for e in self._edge_in(rvid, "dfg"):
                        if e.source not in seen:
                            nxt.append(e.source)
                frontier = nxt
                if not frontier:
                    break
            return out
        except Exception:
            return out

    def _java_fluent_chain_typed_candidates(self, vid: int, callee: str) -> list[str]:
        """Fix 182a (CVE-2025-63689): qualified ``<Type>.<method>`` candidates
        for the LAST call of a java fluent chain.

        ``callee`` is the operator name ``root.m1()...mk()`` (every middle
        segment is a call).  Two sources for the chain head's type:

        * ``root`` is a bare identifier (local/parameter) — its declared
          java_type through the Fix 133c file-scoped declared-type index
          (nearest declaration line in the same file).  Builders/chain
          wrappers return their own type, so the head type is the type of
          every later link.
        * the chain is rooted at a FACTORY call — ``this.lambdaQuery()`` or
          ``Wrappers.lambdaQuery()`` — the factory name's known return types
          (``_JAVA_FLUENT_CHAIN_FACTORY_TYPES``, MyBatis-Plus chain/wrapper
          factories).  ``query``/``update`` are generic names, so this only
          ever matters when a rule names the wrapper type (CVI 6071).

        Returns ``[]`` for anything that is not a pure fluent chain.
        """
        try:
            segs = callee.split(".")
            if len(segs) < 3:
                return []
            root, method = segs[0], segs[-1]
            if not re.fullmatch(r"[A-Za-z_$][\w$]*", root or ""):
                return []
            if not re.fullmatch(r"[A-Za-z_$][\w$]*", method or ""):
                return []
            if not all(re.fullmatch(r"[A-Za-z_$][\w$]*\(\)", s) for s in segs[1:-1]):
                return []
            out: list[str] = []
            if root != "this":
                from core.graph.knowledge_bridge import (
                    _recv_declared_type_index as _rdti182,
                )
                _call_fp = str(_vattr(self.graph.vs[vid], "file_path", "") or "")
                _call_ln = _vattr(self.graph.vs[vid], "lineno", 0) or 0
                _best_t = None
                for (_dvid, _djt, _dfp, _dln) in _rdti182(self.graph).get(root, ()):
                    if _dfp != _call_fp:
                        continue
                    _dist = abs((_dln or 0) - _call_ln)
                    if (_best_t is None or _dist < _best_t[0]
                            or (_dist == _best_t[0] and _dvid < _best_t[1])):
                        _best_t = (_dist, _dvid, _djt)
                if _best_t is not None and _best_t[2]:
                    out.append(f"{_best_t[2]}.{method}")
            factory = segs[1][:-2]
            for _t182 in _JAVA_FLUENT_CHAIN_FACTORY_TYPES.get(factory, ()):
                _cand182 = f"{_t182}.{method}"
                if _cand182 not in out:
                    out.append(_cand182)
            return out
        except Exception:
            return []

    def _js_receiver_typed_candidates(self, vid: int, short_name: str) -> list[str]:
        """Fix 139 (CVE-2026-128347): receiver-typed qualified candidates for
        a javascript method call — ``WorkbookWriter.addImage`` for
        ``wb.addImage(...)`` where ``const wb = new
        ExcelJS.stream.xlsx.WorkbookWriter()``.

        JS graph shape (normalizer emits the member chain as one qualified
        op name): the receiver identifier is the ``member``-edge SOURCE of
        the CALL op (``wb --member--> wb.addImage``), and its type comes
        from a bounded dfg reaching-def walk landing on a qualified
        member-chain operator (``ExcelJS.stream.xlsx.WorkbookWriter``).
        Returns candidates longest-first (full chain, then progressively
        shorter tails down to the two-segment ``Type.method`` form) so a
        rule may declare either the full or the short qualified sink.
        QUALIFIED-only discipline: a type name without a dot (bare
        ``new Workbook()`` / a require alias) yields NO candidate — those
        stay short-name territory and never bind here.
        """
        try:
            g = self.graph
            # receiver identifier = member-edge source of the CALL op
            recv_vid = None
            for e in self._edge_in(vid, "member"):
                if _vattr(g.vs[e.source], "label") == "identifier":
                    recv_vid = e.source
                    break
            if recv_vid is None:
                return []
            # bounded reaching-def walk over dfg in-edges
            seen: set[int] = set()
            frontier = [recv_vid]
            type_names: list[str] = []
            for _ in range(3):
                nxt: list[int] = []
                for rvid in frontier:
                    if rvid in seen:
                        continue
                    seen.add(rvid)
                    rn = g.vs[rvid]
                    nm = str(_vattr(rn, "name", "") or "")
                    if _vattr(rn, "label") == "operator" and "." in nm:
                        # qualified member-chain op (new-expression value)
                        type_names.append(nm)
                        continue
                    # identifier / other: keep walking its reaching defs
                    for e in self._edge_in(rvid, "dfg"):
                        if e.source not in seen:
                            nxt.append(e.source)
                frontier = nxt
                if not frontier:
                    break
            cands: list[str] = []
            for tn in type_names:
                parts = [p for p in tn.split(".") if p]
                if len(parts) < 2:
                    continue
                for k in range(len(parts)):
                    cands.append(".".join(parts[k:] + [short_name]))
            return cands
        except Exception:
            return []

    def _php_import_alias_map(self) -> dict:
        """Fix 162 (CVE-2026-62643): per-file PHP ``use`` alias map.

        Import nodes carry the FQN in ``name`` (e.g. ``GuzzleHttp\\Client``)
        and the local alias in ``alias`` (``HttpClient`` for
        ``use GuzzleHttp\\Client as HttpClient``).  Returns
        ``{file_path: {alias_or_tail_segment: fqn}}``, built once.
        """
        cached = getattr(self, "_php_import_aliases", None)
        if cached is not None:
            return cached
        amap: dict[str, dict[str, str]] = {}
        try:
            for v in self.graph.vs:
                if _vattr(v, "label") != "import":
                    continue
                fqn = str(_vattr(v, "name", "") or "")
                fp = str(_vattr(v, "file_path", "") or "")
                if not fqn or not fp or "\\" not in fqn:
                    continue
                entries = amap.setdefault(fp, {})
                alias = str(_vattr(v, "alias", "") or "")
                if alias:
                    entries[alias] = fqn
                tail = fqn.rsplit("\\", 1)[-1]
                entries[tail] = fqn
        except Exception:
            pass
        self._php_import_aliases = amap
        return amap

    def _php_function_defs_by_name(self) -> dict:
        """Fix 162: name -> [non-external definition vids] for php
        function/method nodes with a real file.  Uniqueness is decided by
        the CALLER (a name with several definitions stays unresolvable —
        cross-file bare-name hijack discipline)."""
        cached = getattr(self, "_php_func_def_idx", None)
        if cached is not None:
            return cached
        idx: dict[str, list[int]] = {}
        try:
            for v in self.graph.vs:
                if _vattr(v, "label") not in ("function", "method"):
                    continue
                if _vattr(v, "is_external", False):
                    continue
                fp = str(_vattr(v, "file_path", "") or "")
                nm = str(_vattr(v, "name", "") or "")
                if not fp or not nm:
                    continue
                idx.setdefault(nm, []).append(v.index)
        except Exception:
            pass
        self._php_func_def_idx = idx
        return idx

    def _php_resolve_class_fqn(self, cls_name: str, file_path: str) -> str:
        """Fix 162: resolve a NEW-expression class name to its FQN via the
        file's ``use`` aliases (``new HttpClient`` -> ``GuzzleHttp\\Client``).
        A name that is already namespace-qualified (contains ``\\``) returns
        itself stripped; a bare local class with no matching import returns
        "" (local classes resolve through use-edges, not this channel)."""
        if not cls_name:
            return ""
        if "\\" in cls_name:
            return cls_name.lstrip("\\")
        amap = self._php_import_alias_map()
        entries = amap.get(file_path) or {}
        fqn = entries.get(cls_name)
        return fqn or ""

    def _php_own_new_fqns(self, fdef_vid: int, limit: int = 400) -> list[str]:
        """Fix 162: FQNs of every ``new X(...)`` inside the function/method
        owned by ``fdef_vid`` (bounded own-edge walk)."""
        fqns: list[str] = []
        try:
            g = self.graph
            fp = str(_vattr(g.vs[fdef_vid], "file_path", "") or "")
            seen = {fdef_vid}
            frontier = [fdef_vid]
            for _ in range(limit):
                nxt: list[int] = []
                for cur in frontier:
                    for e in self._edge_out(cur, "own"):
                        t = e.target
                        if t in seen:
                            continue
                        seen.add(t)
                        tv = g.vs[t]
                        if _vattr(tv, "label") == "operator" and \
                                str(_vattr(tv, "raw_type", "") or "") == "New":
                            cls = str(_vattr(tv, "name", "") or "")
                            fqn = self._php_resolve_class_fqn(cls, fp)
                            if fqn:
                                fqns.append(fqn)
                        nxt.append(t)
                frontier = nxt
                if not frontier:
                    break
        except Exception:
            return []
        return fqns

    def _php_receiver_typed_candidates(self, vid: int, short_name: str) -> list[str]:
        """Fix 162 (CVE-2026-62643 Roundcube): receiver-typed qualified
        candidates for a php method call — ``GuzzleHttp\\Client.get`` for
        ``$client->get($url)`` where the receiver's reaching def is a
        factory call whose definition returns ``new HttpClient(...)``
        (``use GuzzleHttp\\Client as HttpClient``).

        PHP graph shape: the call op carries only the BARE method name;
        the receiver identifier flows into the call op over a **dfg**
        in-edge and is NOT among the call's ast children (ast children are
        the args).  Type evidence, walked over reaching defs (bounded):

        1. CONSTRUCTOR — ``$client = new HttpClient(...)``: the New op's
           class name resolved through the file's use-aliases.
        2. FACTORY — ``$client = rcube::get_http_client()``: the call's
           callee (use-edge) is looked up among function/method
           definitions BY NAME with a UNIQUENESS constraint (several
           same-name definitions leave it unresolved — cross-file
           bare-name hijack discipline), and the definition's own-subtree
           New ops supply the class names.

        QUALIFIED-only discipline: candidates are always
        ``<FQN>.<method>`` (>= 2 segments, namespace-qualified FQN); bare
        local class names yield nothing — those already resolve through
        use-edges (Path B).  Returns [] when nothing resolvable.
        """
        try:
            g = self.graph
            # 1. receiver identifier: dfg in-edge from a $variable that is
            #    not an ast child of the call (ast children are the args).
            ast_children = {e.target for e in self._edge_out(vid, "ast")}
            recv_vid = None
            for e in self._edge_in(vid, "dfg"):
                s = g.vs[e.source]
                if (_vattr(s, "label") == "identifier"
                        and str(_vattr(s, "name", "") or "").startswith("$")
                        and e.source not in ast_children):
                    recv_vid = e.source
                    break
            if recv_vid is None:
                # Fix 162h (CVE-2026-62643 corpus miss): structural
                # fallback — the callee identifier's member-edge parent IS
                # the receiver.  The dfg receiver edge into the call op is
                # deleted by the scanner's safe-call DFG cleanup when the
                # call's external bare-name hub carries a propagated
                # 'safe' stamp (PHP keeps the calibrated 102b hub
                # semantics: the rc-171 corpus had 4 natively-safe
                # Roundcube get() defs, so the 'get' hub was stamped safe
                # and the any-safe cut removed the $client/$realurl dfg
                # edges into the Guzzle call — a same-file mini with no
                # same-name safe def detected it natively).  The member
                # edge is AST structure: it survives every cut and names
                # the SAME receiver node the dfg edge named.  Same
                # $-identifier gate and not-an-ast-arg gate as the dfg
                # path, so the binding population is unchanged.
                for ce in self._edge_out(vid, "ast"):
                    callee_t = g.vs[ce.target]
                    if _vattr(callee_t, "label") != "identifier":
                        continue
                    for me in self._edge_in(ce.target, "member"):
                        mr = g.vs[me.source]
                        if (_vattr(mr, "label") == "identifier"
                                and str(_vattr(mr, "name", "") or "").startswith("$")
                                and me.source not in ast_children):
                            recv_vid = me.source
                            break
                    if recv_vid is not None:
                        break
            if recv_vid is None:
                return []
            # 2. bounded reaching-def walk; call ops / New ops are type
            #    producers, identifiers keep walking.
            fqns: list[str] = []
            seen: set[int] = set()
            frontier = [recv_vid]
            for _ in range(4):
                nxt: list[int] = []
                for rvid in frontier:
                    if rvid in seen:
                        continue
                    seen.add(rvid)
                    rn = g.vs[rvid]
                    rlbl = _vattr(rn, "label")
                    if rlbl == "identifier":
                        for e in self._edge_in(rvid, "dfg"):
                            if e.source not in seen:
                                nxt.append(e.source)
                        continue
                    if rlbl == "operator":
                        raw_t = str(_vattr(rn, "raw_type", "") or "")
                        if raw_t == "New":
                            fp = str(_vattr(rn, "file_path", "") or "")
                            fqn = self._php_resolve_class_fqn(
                                str(_vattr(rn, "name", "") or ""), fp)
                            if fqn:
                                fqns.append(fqn)
                            continue
                        if raw_t in ("MethodCall", "StaticCall",
                                     "FunctionCall"):
                            # factory call: callee name -> unique definition
                            callee_nm = str(_vattr(rn, "callee", "") or "") \
                                or str(_vattr(rn, "name", "") or "")
                            if not callee_nm:
                                continue
                            defs = self._php_function_defs_by_name().get(
                                callee_nm) or []
                            if len(defs) != 1:
                                continue  # unresolved or ambiguous
                            fqns.extend(self._php_own_new_fqns(defs[0]))
                            continue
                frontier = [x for x in nxt if x not in seen]
                if not frontier:
                    break
            fqns_clean = [fqn.replace("\\", "") for fqn in fqns]
            # sink-name cleaning convention: the rule loader strips PHP
            # namespace separators from qualified sink names
            # (GuzzleHttp\Client::get -> GuzzleHttpClient.get), so the
            # candidates align by dropping backslashes too.
            return [f"{fqn}.{short_name}" for fqn in fqns_clean]
        except Exception:
            return []

    def _is_framework_callback_param(self, param_vid: int) -> tuple[str, str] | None:
        """Fix 135a (CVE-2026-90436): is this entry param a source because
        its enclosing method implements a known framework callback interface
        (e.g. Axis ``Callback.setValue(value, hint)`` — SAX hands the
        implementer the deserialized inbound-XML element content)?

        Graph-local proof chain (all edges walked, nothing name-searched):
        param --own--> method(function node) --own--> class --crg
        implements--> interface node whose bare name is configured, the
        method name matches, the param's position among the method's
        parameter children is a configured source position, and the
        method's parameter count meets the configured minimum (pins the
        (value, hint) shape).  Returns (interface, method) or None.

        Fix 177a (CVE-2025-30220): the same chain admits the SAX
        ContentHandler contract (_JAVA_SAX_CALLBACK_METHODS): handler
        classes ``extends DefaultHandler2`` (GeoTools ParserHandler) —
        the crg edge is an *extends* to a configured SAX base class node
        (_JAVA_SAX_HANDLER_BASES) instead of an implements to an
        interface; ``implements ContentHandler`` is accepted too.
        """
        try:
            g = self.graph
            # param --own--> enclosing method (function node)
            method_vid = None
            for e in self._edge_in(param_vid, "own"):
                if _vattr(g.vs[e.source], "label", "") == "function":
                    method_vid = e.source
                    break
            if method_vid is None:
                return None
            mname = _vattr(g.vs[method_vid], "name", "")
            if not mname:
                return None
            # quick reject: method name must appear in some config entry
            _cfg_hit = None
            for _iface, _methods in _JAVA_CALLBACK_SOURCE_INTERFACES.items():
                if mname in _methods:
                    _cfg_hit = (_iface, _methods[mname])
                    break
            _sax_hit = _JAVA_SAX_CALLBACK_METHODS.get(mname) if _cfg_hit is None else None
            if _cfg_hit is None and _sax_hit is None:
                return None
            iface_name, (positions, min_params) = _cfg_hit if _cfg_hit is not None else ("", _sax_hit)
            # param position among the method's parameter children
            param_order: list[int] = []
            for e in self._edge_out(method_vid, "own"):
                if _vattr(g.vs[e.target], "label", "") == "parameter":
                    param_order.append(e.target)
            if param_vid not in param_order:
                return None
            if len(param_order) < min_params:
                return None
            pos = param_order.index(param_vid)
            if pos not in positions:
                return None
            # method --own--> enclosing class --crg implements--> interface
            class_vid = None
            for e in self._edge_in(method_vid, "own"):
                if _vattr(g.vs[e.source], "label", "") == "class":
                    class_vid = e.source
                    break
            if class_vid is None:
                return None
            for e in self._edge_out(class_vid, "crg"):
                _et = _vattr(e, "type", "")
                _tn = _vattr(g.vs[e.target], "name", "")
                if (_cfg_hit is not None and _et == "implements"
                        and _tn == iface_name):
                    return (iface_name, mname)
                if (_sax_hit is not None and _et in ("implements", "extends")
                        and _tn in _JAVA_SAX_HANDLER_BASES):
                    return (_tn, mname)
            return None
        except Exception:
            return None

    def _is_jupyter_kernel_env_param(self, param_vid: int) -> str | None:
        """Fix 165a (CVE-2026-44181): is this entry param the Jupyter
        kernel-launch env (user request data)?

        Jupyter Enterprise Gateway merges the POST /api/kernels body's
        ``env`` (every KERNEL_* key — docs/source/users/kernel-envs.md,
        handlers.py MainKernelHandler.post) into
        ``kernel_manager.start_kernel(env=env, ...)``.  jupyter_client
        (external) forwards it as ``kwargs['env']`` into
        ``RemoteKernelManager._launch_kernel`` / the process proxies'
        ``launch_process(**kwargs)`` — a KERNEL_POD_NAME value carrying a
        ``{{ ... }}`` expression reaches ``Environment.from_string`` and
        executes server-side (SSTI → RCE, GHSA-f49j-v924-fx9w).

        Graph-local proof chain (own + crg edges only):
        param --own--> method named in _JUPYTER_KERNEL_ENV_METHODS
        --own--> class whose crg EXTENDS closure reaches
        RemoteKernelManager / RemoteProcessProxy, and the param name is
        the env-carrying ``kwargs``/``env``.  Armed by the
        ``jupyter_kernel_env`` registry flag (marker:
        enterprise_gateway / jupyter_server in the project config) — a
        non-jupyter scan never enters.  Returns 'Class.method' or None.
        """
        try:
            g = self.graph
            # param --own--> enclosing method (function node)
            method_vid = None
            for e in self._edge_in(param_vid, "own"):
                if _vattr(g.vs[e.source], "label", "") == "function":
                    method_vid = e.source
                    break
            if method_vid is None:
                return None
            mname = _vattr(g.vs[method_vid], "name", "")
            if mname not in _JUPYTER_KERNEL_ENV_METHODS:
                return None
            pname = _vattr(g.vs[param_vid], "name", "")
            if pname not in ("kwargs", "env"):
                return None
            # method --own--> enclosing class
            class_vid = None
            for e in self._edge_in(method_vid, "own"):
                if _vattr(g.vs[e.source], "label", "") == "class":
                    class_vid = e.source
                    break
            if class_vid is None:
                return None
            cls_name = _vattr(g.vs[class_vid], "name", "")
            # crg extends closure (name-keyed, cached)
            if not self._extends_closure_reaches(cls_name,
                                                 ("RemoteKernelManager",
                                                  "RemoteProcessProxy")):
                return None
            return f"{cls_name}.{mname}"
        except Exception:
            return None

    def _is_fastmcp_tool_run_param(self, param_vid: int) -> str | None:
        """Fix 167a (CVE-2026-32871): is this entry param the FastMCP
        OpenAPI-provider tool-call ``arguments`` (client request data)?

        FastMCP turns every OpenAPI operation into an MCP tool whose
        ``run(arguments)`` is invoked by the MCP tool dispatch with the
        CLIENT-supplied argument mapping (server/providers/openapi/
        components.py OpenAPITool.run).  RequestDirector.build routes
        ``flat_args`` into ``path_params``; ``_build_url`` substitutes
        them into the URL template unencoded (GHSA-vv7q-7jx5-f767) and
        the result goes straight into ``httpx.Request(url=...)`` —
        SSRF/path traversal.

        Graph-local proof (own + crg edges only): param ``arguments``
        --own--> method ``run`` --own--> class whose crg EXTENDS closure
        reaches ``OpenAPITool`` (or IS OpenAPITool — its base Tool is
        external, so the closure from the class itself dead-ends).
        Armed by the ``fastmcp_openapi_tool`` registry flag (marker:
        fastmcp in the project config) — a non-fastmcp scan never
        enters.  Returns 'Class.method' or None.
        """
        try:
            g = self.graph
            # param --own--> enclosing method (function node)
            method_vid = None
            for e in self._edge_in(param_vid, "own"):
                if _vattr(g.vs[e.source], "label", "") == "function":
                    method_vid = e.source
                    break
            if method_vid is None:
                return None
            mname = _vattr(g.vs[method_vid], "name", "")
            if mname != "run":
                return None
            pname = _vattr(g.vs[param_vid], "name", "")
            if pname != "arguments":
                return None
            # method --own--> enclosing class
            class_vid = None
            for e in self._edge_in(method_vid, "own"):
                if _vattr(g.vs[e.source], "label", "") == "class":
                    class_vid = e.source
                    break
            if class_vid is None:
                return None
            cls_name = _vattr(g.vs[class_vid], "name", "")
            if not cls_name:
                return None
            if (cls_name != "OpenAPITool"
                    and not self._extends_closure_reaches(cls_name,
                                                          ("OpenAPITool",))):
                return None
            return f"{cls_name}.{mname}"
        except Exception:
            return None

    def _is_prefect_pull_step_param(self, param_vid: int) -> str | None:
        """Fix 194c (CVE-2026-5366 Prefect 3.1.11-3.6.24): is this entry
        parameter an argument of a Prefect deployment pull-step function?

        A deployment's ``pull_steps`` (REST DeploymentCreate, stored on the
        deployment record) is a list of ``{"module.func": {kwargs}}``
        entries.  The worker runs them through ``run_step``
        (deployments/steps/core.py): ``step_func = _get_function_for_step(
        fqn, ...)`` — an import by the dotted NAME taken from the
        deployment data — then ``Call.new(step_func, **inputs)``.  The
        name is data, so no CG edge from scanned code can ever bind those
        kwargs; they are the tenant's deployment configuration (any user
        with deployment-create permission).  ``git_clone(commit_sha=
        "--upload-pack=<program>")`` lands in ``GitRepository._commit_sha``
        -> ``git fetch/checkout`` argv -> worker RCE
        (GHSA-7pm4-56h2-5rxr).

        Graph-local proof (own edges + module path): param --own--> a
        module-level function with a public name, defined in a
        ``deployments/steps/`` module — the pull-step plugin contract
        (prefect's own ``prefect.deployments.steps`` and every provider
        package's ``deployments/steps``).  Armed by the
        ``prefect_pull_steps`` registry flag (marker: prefect in the
        project config) — a non-prefect scan never enters.
        Returns '<func>@<basename>' or None.
        """
        try:
            g = self.graph
            func_vid = None
            for e in self._edge_in(param_vid, "own"):
                if _vattr(g.vs[e.source], "label", "") == "function":
                    func_vid = e.source
                    break
            if func_vid is None:
                return None
            fname = _vattr(g.vs[func_vid], "name", "") or ""
            if not fname or fname.startswith("_"):
                return None
            fpath = str(_vattr(g.vs[func_vid], "file_path", "") or "")
            parts = [p for p in re.split(r"[\\/]+", fpath) if p]
            if not any(parts[i] == "deployments" and parts[i + 1] == "steps"
                       for i in range(len(parts) - 1)):
                return None
            if (_vattr(g.vs[param_vid], "name", "") or "") in ("self", "cls"):
                return None
            return f"{fname}@{parts[-1]}"
        except Exception:
            return None

    def _is_agent_tool_factory_param(self, param_vid: int) -> str | None:
        """Fix 196a (CVE-2026-39305 PraisonAI <=4.5.112): is this entry
        parameter an argument of an LLM agent tool function that its
        enclosing factory hands back to the agent runtime by name?

        PraisonAI Interactive registers its agent-centric tools by
        returning a list of nested closures from a factory
        (cli/features/agent_tools.py create_agent_centric_tools ->
        ``return [acp_create_file, acp_edit_file, acp_delete_file, ...]``;
        agents_generator.py:1092-1120 extends every agent's tools_list
        with them under approval_mode="auto").  The agent runtime invokes
        each tool with the MODEL-generated argument mapping, so no CG
        edge from scanned code ever binds those parameters.
        acp_create_file(filepath, content) -> "create file {filepath}" ->
        ActionOrchestrator.create_plan -> _create_fallback_plan
        ``re.search(..., prompt_lower).group(1)`` -> ActionStep.target ->
        _apply_step ``workspace / step.target`` -> write_text / unlink /
        rename: arbitrary file write/delete outside the workspace
        (GHSA-jfxc-v5g9-38xr; 4.5.113 adds resolve()+startswith).

        Graph-local proof (own + ast edges only; the only name match is
        inside the factory's own scope, where the bare name IS the nested
        def): param --own--> function F --own--> enclosing function G
        (a nested def, not a class/file member) and one of G's own
        ``return`` statements hands back a REGISTRY: F together with at
        least one sibling closure of G, each as a direct ast value child
        — the ``return [tool_a, tool_b, ...]`` registration list.
        The registry shape is what separates an agent tool factory from
        the other closure factories of the same runtime, which return a
        single closure: typer command factories (``create_run_command``
        -> ``return run_command``, registered via ``app.command()``),
        decorators / hooks / relays / middleware wrappers.  Those carry
        CLI arguments or the wrapped call's own arguments, not
        model-generated tool calls — accepting the single-return form
        armed all 65 closure factories of praisonai 4.5.112 and let the
        typer ``--priority`` option of ``run_command`` surface as the
        "source" of ~110 unrelated sinks.
        Armed by the ``agent_tool_factories`` registry flag (marker:
        praisonaiagents / praisonai in the project config) — a project
        without the agent runtime never enters.  Returns
        '<factory>.<tool>' or None.
        """
        try:
            g = self.graph
            func_vid = None
            for e in self._edge_in(param_vid, "own"):
                if _vattr(g.vs[e.source], "label", "") == "function":
                    func_vid = e.source
                    break
            if func_vid is None:
                return None
            pname = _vattr(g.vs[param_vid], "name", "") or ""
            if pname in ("self", "cls"):
                return None
            memo = getattr(self, "_atf196_memo", None)
            if memo is None:
                memo = {}
                self._atf196_memo = memo
            if func_vid not in memo:
                memo[func_vid] = self._agent_tool_factory_returns(func_vid)
            tag = memo[func_vid]
            if tag is None:
                return None
            return tag
        except Exception:
            return None

    def _agent_tool_factory_returns(self, func_vid: int) -> str | None:
        """Fix 196a helper (memoised per nested function): '<factory>.<fn>'
        when func_vid is a nested def that its enclosing function returns
        in a registry (``return [tool_a, tool_b, ...]``: the same return
        statement hands back func_vid and at least one sibling closure of
        the factory by bare name), else None."""
        g = self.graph
        fname = _vattr(g.vs[func_vid], "name", "") or ""
        if not fname or fname.startswith("_"):
            return None
        # F --own--> enclosing factory G (a nested def inside a function)
        factory_vid = None
        for e in self._edge_in(func_vid, "own"):
            if _vattr(g.vs[e.source], "label", "") == "function":
                factory_vid = e.source
                break
        if factory_vid is None:
            return None
        # G's nested closures, by name (the only name match: inside G's
        # own scope, where a bare name IS that nested def)
        nested = set()
        for e in self._edge_out(factory_vid, "own"):
            if _vattr(g.vs[e.target], "label", "") == "function":
                nested.add(_vattr(g.vs[e.target], "name", "") or "")
        # G's own return statements: one of them hands back a registry of
        # >= 2 of G's closures (F among them) as direct ast value children
        for e in self._edge_out(factory_vid, "own"):
            if _vattr(g.vs[e.target], "label", "") != "return":
                continue
            returned = set()
            for e2 in self._edge_out(e.target, "ast"):
                t = g.vs[e2.target]
                if (_vattr(t, "label", "") == "identifier"
                        and _vattr(t, "type", "") == "variable"
                        and _vattr(e2, "role", "") == "value"
                        and (_vattr(t, "name", "") or "") in nested):
                    returned.add(_vattr(t, "name", "") or "")
            if fname in returned and len(returned) >= 2:
                gname = _vattr(g.vs[factory_vid], "name", "") or ""
                return f"{gname}.{fname}"
        return None

    def _extends_closure_reaches(self, class_name: str, roots: tuple) -> bool:
        """Bounded BFS over the NAME-keyed extends map: does the class's
        extends closure reach any of ``roots`` (bare names)?

        Base references are per-file external stub CLASS nodes
        (is_external=True, never merged with the real class node), so a
        vid-based walk dead-ends at the first cross-file stub — the
        name-keyed map (child-name → [base-names], built once from all
        crg 'extends' edges) crosses files by construction.  Mirrors the
        analyzer-side semantics of dfg.py's _java_extends_map."""
        g = self.graph
        if not class_name:
            return False
        if class_name in roots:
            return True
        m = getattr(self, "_jeg_extends_map", None)
        if m is None:
            m = {}
            for e in g.es:
                if e["label"] != "crg" or _vattr(e, "type", "") != "extends":
                    continue
                s, t = e.source, e.target
                s_name = _vattr(g.vs[s], "name", "")
                if (s_name
                        and _vattr(g.vs[s], "label", "") == "class"
                        and _vattr(g.vs[t], "label", "") == "class"):
                    m.setdefault(s_name, []).append(
                        _vattr(g.vs[t], "name", ""))
            self._jeg_extends_map = m
        seen = {class_name}
        stack = [class_name]
        while stack:
            cur = stack.pop()
            for parent in m.get(cur, ()):
                if parent in roots:
                    return True
                if parent not in seen:
                    seen.add(parent)
                    stack.append(parent)
        return False

    def _is_rpc_entry_method_param(self, param_vid: int) -> str | None:
        """Fix 149b (CVE-2026-63214): is this entry param a network source
        because its enclosing method belongs to a registered RPC
        entry-method class (SugarCRM legacy REST/SOAP service family)?

        Graph-local proof chain (own edges only):
        param --own--> method(function) --own--> class whose bare name
        prefix-matches a registered rpc_entry_class.  PRIVATE/PROTECTED
        methods are never RPC endpoints (the JSON/SOAP dispatch only
        reaches public methods — method_exists + callable protocol), so
        they are rejected.  Returns 'Class.method' or None.
        """
        try:
            reg = self._source_registry
            is_rpc = getattr(reg, "is_rpc_entry_class", None)
            if is_rpc is None:
                return None
            method_vid = None
            for e in self._edge_in(param_vid, "own"):
                if _vattr(self.graph.vs[e.source], "label", "") == "function":
                    method_vid = e.source
                    break
            if method_vid is None:
                return None
            mods = str(_vattr(self.graph.vs[method_vid], "modifiers", "") or "").lower()
            if "private" in mods or "protected" in mods:
                return None
            for e in self._edge_in(method_vid, "own"):
                src = self.graph.vs[e.source]
                if _vattr(src, "label", "") == "class":
                    cn = str(_vattr(src, "name", "")
                             or _vattr(src, "fullname", "") or "").strip("'\"")
                    if cn and is_rpc(cn):
                        mname = _vattr(self.graph.vs[method_vid], "name", "") or ""
                        return f"{cn}.{mname}"
                    return None
            return None
        except Exception:
            return None

    # Fix 172d (CVE-2024-57521 RuoYi): Spring handler method parameters.
    # Spring MVC binds an UN-ANNOTATED simple-type parameter of a
    # @RequestMapping-family method straight from the HTTP request
    # (implicit @RequestParam; POJO params are implicit @ModelAttribute,
    # bound field by field).  RuoYi ``@PostMapping("/createTable")
    # public AjaxResult create(String sql)`` takes the raw request
    # parameter ``sql`` with no annotation anywhere, so the
    # annotation-only source rule (``_has_user_controlled_annotation``)
    # left the whole chain dead as "unresolved entry parameter 'sql'".
    # Method-level mapping annotations only — a class-level
    # @RequestMapping alone makes no handler.
    _SPRING_HANDLER_MAPPING_ANNOS: frozenset[str] = frozenset({
        "GetMapping", "PostMapping", "PutMapping", "DeleteMapping",
        "PatchMapping", "RequestMapping",
    })
    # Parameters the framework injects (not request data) — never sources.
    _SPRING_INJECTED_PARAM_TYPES: frozenset[str] = frozenset({
        "HttpServletRequest", "ServletResponse", "HttpServletResponse",
        "HttpSession", "Model", "ModelMap", "ModelAndView", "Map",
        "RedirectAttributes", "Locale", "java.util.Locale", "Principal",
        "Authentication", "UriComponentsBuilder", "WebRequest",
        "NativeWebRequest", "BindingResult", "Errors", "SessionStatus",
        "OutputStream", "Writer", "Reader", "HttpMethod", "TimeZone",
        "ZoneId", "RequestScope", "ResponseEntity", "ServerHttpRequest",
        "ServerHttpResponse", "ServerWebExchange", "MultipartRequest",
    })
    # Annotations that do not change where a parameter's value comes from
    # (bean-validation hints on an implicit request param).
    _SPRING_NEUTRAL_PARAM_ANNOS: frozenset[str] = frozenset({
        "Valid", "Validated", "Size", "NotNull", "NotEmpty", "NotBlank",
        "Pattern", "Min", "Max", "Length", "Email", "Positive",
        "PositiveOrZero", "Negative", "Digits", "Range", "DateTimeFormat",
        "NumberFormat", "SuppressWarnings", "Nullable", "NonNull",
    })

    def _spring_handler_param_source(self, param_vid: int) -> str | None:
        """Fix 172d: name of the Spring mapping annotation that makes this
        un-annotated (or validation-annotated) method parameter an HTTP
        request source, or None.  Graph-local proof (own edges only):
        param --own--> method(function) --own--> annotation in
        _SPRING_HANDLER_MAPPING_ANNOS.  Framework-injected parameter types
        (request/response/session/model/binding-result) are rejected, as are
        parameters carrying an annotation that is neither a user-controlled
        annotation nor a neutral validation hint (unknown semantics are
        never claimed)."""
        try:
            pv = self.graph.vs[param_vid]
            jt = str(_vattr(pv, "java_type", "") or "")
            _short_t = jt.rsplit(".", 1)[-1].split("<", 1)[0].strip()
            if _short_t in self._SPRING_INJECTED_PARAM_TYPES:
                return None
            for e in self._edge_out(param_vid, "own"):
                tgt = self.graph.vs[e.target]
                if _vattr(tgt, "label", "") != NodeLabel.ANNOTATION.value:
                    continue
                an = str(_vattr(tgt, "name", "") or "").lstrip("@")
                if (an not in _USER_CONTROLLED_ANNOTATIONS
                        and an not in self._SPRING_NEUTRAL_PARAM_ANNOS):
                    return None
            method_vid = None
            for e in self._edge_in(param_vid, "own"):
                if _vattr(self.graph.vs[e.source], "label", "") == NodeLabel.FUNCTION.value:
                    method_vid = e.source
                    break
            if method_vid is None:
                return None
            for e in self._edge_out(method_vid, "own"):
                tgt = self.graph.vs[e.target]
                if _vattr(tgt, "label", "") != NodeLabel.ANNOTATION.value:
                    continue
                an = str(_vattr(tgt, "name", "") or "").lstrip("@")
                if an in self._SPRING_HANDLER_MAPPING_ANNOS:
                    return an
            return None
        except Exception:
            return None

    # Fix 201a (CVE-2026-133677 Apache OFBiz 24.09): a service method's
    # ``Map`` parameter IS the request-parameter store.  OFBiz invokes a
    # service from a controller request by handing the REQUEST PARAMETERS
    # in as the service context Map (signature ``(DispatchContext dctx,
    # Map<String, ? extends Object> context)``), so reads via get/remove/
    # getOrDefault on that Map are attacker-controlled input.
    # CVE-2026-133677: massPrintOrders/sendPrintFromScreen read
    # screenLocation out of the service context and render it through
    # ScreenFactory → FlexibleLocation.resolveLocation, which honors file:
    # URLs — attacker-controlled screen-definition load → embedded script
    # execution (RCE).
    # Graph-local proof, Fix 172d shape (own edges only, nothing
    # name-searched):
    #   call ``X.get(...)`` --own*--> enclosing FUNCTION
    #     FUNCTION --own--> parameter typed DispatchContext   (service method)
    #     X is that function's Map-typed parameter name       (context store)
    # The member name alone proves nothing ('get' exists in every corpus —
    # task 10243 fans one bare `context.get` out to 14 unrelated corpus
    # definitions); the DispatchContext co-parameter is what makes the
    # receiver an OFBiz service context.
    def _own_enclosing_function(self, vid: int, max_hops: int = 24):
        """Fix 201a: nearest FUNCTION ancestor via own edges (Fix 155a walk
        shape)."""
        cur = vid
        seen = set()
        for _ in range(max_hops):
            if cur in seen:
                return None
            seen.add(cur)
            parents = [oe.source for oe in self._edge_in(cur, "own")]
            if not parents:
                return None
            cur = parents[0]
            if _vattr(self.graph.vs[cur], "label", "") == NodeLabel.FUNCTION.value:
                return cur
        return None

    def _ofbiz_service_context_call_source(self, call_vid: int) -> str | None:
        """Fix 201a: is this java call a read of an OFBiz service context
        Map parameter?  Returns the source reason string or None."""
        if (self.language != "java"
                or self._source_registry is None):
            return None
        # Fix 201a: framework presence.  The scanner registry carries the
        # walk-up answer of the scan ROOT in ``framework`` (often '' for
        # OFBiz — the ofbiz-component.xml markers live in component subdirs,
        # discover_project_sources finds them but never overwrites the
        # single string); the multi-framework ``frameworks`` set is the
        # authoritative presence signal.
        _fw201 = getattr(self._source_registry, "framework", "")
        _fws201 = getattr(self._source_registry, "frameworks", None) or set()
        if "ofbiz" not in _fws201 and _fw201 != "ofbiz":
            return None
        try:
            cv = self.graph.vs[call_vid]
            op_name = str(_vattr(cv, "name", "") or "")
            if "." not in op_name:
                return None
            recv_name, member = op_name.rsplit(".", 1)
            if member not in _OFBIZ_CONTEXT_READ_MEMBERS or not recv_name:
                return None
            method_vid = self._own_enclosing_function(call_vid)
            if method_vid is None:
                return None
            _has_dctx = False
            _recv_is_map_param = False
            for e in self._edge_out(method_vid, "own"):
                pv = self.graph.vs[e.target]
                jt = str(_vattr(pv, "java_type", "") or "")
                if not jt:
                    continue
                bare = jt.split("<", 1)[0].rsplit(".", 1)[-1].strip()
                if bare == "DispatchContext":
                    _has_dctx = True
                if (bare == "Map"
                        and str(_vattr(pv, "name", "") or "") == recv_name):
                    _recv_is_map_param = True
            if not (_has_dctx and _recv_is_map_param):
                return None
            logger.debug(
                "OFBiz service context read '%s.%s' vid=%d (method vid=%d, request-parameter store)",
                recv_name, member, call_vid, method_vid,
            )
            return (f"OFBiz service context parameter '{recv_name}' "
                    f"('{member}' read; request-parameter store)")
        except Exception:
            return None

    def _ofbiz_resolve_entity_name(self, call_v):
        """Fix 202: entity name behind an OFBiz entity-query call op.

        Builder form — the fluent chain is flattened into nested segment
        ops whose names are prefixes of one another
        (``EntityQuery.use().from().where().cache().queryOne``); the
        entity literal is a const-string ast child of the segment op
        whose name ends ``.from``.  Delegator form — ``findOne``/
        ``findList``/``findAll`` take the entity as their own string-lit
        arg0.  Bounded walk; no ``from`` segment ⇒ None (split
        ``var.where(...).queryOne()`` shapes stay undetected — narrow
        design).
        """
        op_name = str(_vattr(call_v, "name", "") or "")
        if not op_name or "." not in op_name:
            return None
        member = op_name.rsplit(".", 1)[-1].split("(", 1)[0]
        direct_arg = member.lower() in ("findone", "findlist", "findall")
        cur = call_v
        for _hop in range(12):
            seg_name = str(_vattr(cur, "name", "") or "")
            if direct_arg or seg_name.endswith(".from"):
                for e in self._edge_out(cur.index if hasattr(cur, "index") else cur, "ast"):
                    child = self.graph.vs[e.target]
                    if (str(_vattr(child, "label", "")) == "const"
                            and str(_vattr(child, "type", "")) == "string"):
                        lit = str(_vattr(child, "name", "") or "").strip()
                        if len(lit) >= 2 and lit[0] == lit[-1] and lit[0] in ('"', "'"):
                            lit = lit[1:-1]
                        if lit:
                            return lit
            if direct_arg:
                return None
            nxt = None
            for e in self._edge_out(cur.index if hasattr(cur, "index") else cur, "ast"):
                child = self.graph.vs[e.target]
                if str(_vattr(child, "label", "")) != "operator":
                    continue
                cname = str(_vattr(child, "name", "") or "")
                if seg_name and cname and seg_name.startswith(cname) and cname != seg_name:
                    nxt = child
                    break
            if nxt is None:
                return None
            cur = nxt
        return None

    def _ofbiz_entity_query_return_source(self, call_vid: int) -> str | None:
        """Fix 202 (CVE-2026-133731 Apache OFBiz 24.09): is this java call an
        entity query whose record fields carry attacker-set values?

        An entity-auto create/update service maps request parameters onto
        entity fields by name (EntityAutoService), so a GenericValue read
        back from ``EntityQuery...from("E")...queryOne()`` holds values an
        attacker wrote — when E's create/update service is actually bound
        to a controller request (SourceRegistry.ofbiz_writable_entities,
        populated by discover_project_sources via ofbiz_entity.py).
        Returns the source reason string or None."""
        if (self.language != "java"
                or self._source_registry is None):
            return None
        reg = self._source_registry
        _fw201 = getattr(reg, "framework", "")
        _fws201 = getattr(reg, "frameworks", None) or set()
        if "ofbiz" not in _fws201 and _fw201 != "ofbiz":
            return None
        writable = getattr(reg, "ofbiz_writable_entities", None) or {}
        if not writable:
            return None
        try:
            cv = self.graph.vs[call_vid]
            op_name = str(_vattr(cv, "name", "") or "")
            if "." not in op_name:
                return None
            member = op_name.rsplit(".", 1)[-1].split("(", 1)[0]
            if member.lower() not in _OFBIZ_ENTITY_QUERY_MEMBERS:
                return None
            entity = self._ofbiz_resolve_entity_name(cv)
            if not entity:
                return None
            if entity not in writable:
                _by_lower = {k.lower(): k for k in writable}
                if entity.lower() not in _by_lower:
                    return None
            logger.debug(
                "OFBiz entity query return '%s' on request-bound entity '%s' vid=%d",
                member, entity, call_vid,
            )
            return (f"OFBiz entity record '{entity}' "
                    f"('{member}' query; entity-auto request-bound store)")
        except Exception:
            return None

    def _soap_registered_names(self):
        """Fix 152 (CVE-2026-97377): handler names registered on a nusoap
         SOAP server in this scan.  Project-scoped pairing: the scan
         instantiates soap_server/nusoap_server somewhere, and a method
         call ``->register('<literal>', ...)`` names a handler function.
        arg0 must be a string literal — bare ``->register()`` (DI
        container / whoops family) never matches; SuiteCRM 7.15.1 full
        tree audit: the only string-literal ``->register(`` call sites
        are the nusoap handler registrations themselves."""
        cache = getattr(self, "_soap_reg_names", None)
        if cache is not None:
            return cache
        names = set()
        try:
            has_server = False
            for v in self.graph.vs:
                if _vattr(v, "label", "") != "operator":
                    continue
                cn = str(_vattr(v, "name", "") or "").lstrip("\\").lower()
                if cn in ("soap_server", "nusoap_server"):
                    has_server = True
                    break
            if has_server:
                for v in self.graph.vs:
                    if _vattr(v, "label", "") != "operator":
                        continue
                    if str(_vattr(v, "name", "") or "") != "register":
                        continue
                    # must be a method call: the callee identifier child
                    # named 'register' carrying a receiver via member edge
                    is_method = False
                    for e in self._edge_out(v.index, "ast"):
                        tv = self.graph.vs[e.target]
                        if (_vattr(tv, "label", "") == "identifier"
                                and str(_vattr(tv, "name", "") or "") == "register"):
                            for _me in self._edge_in(e.target, "member"):
                                is_method = True
                                break
                            break
                    if not is_method:
                        continue
                    for e in self._edge_out(v.index, "ast"):
                        tv = self.graph.vs[e.target]
                        if _vattr(tv, "label", "") == "const":
                            lit = str(_vattr(tv, "name", "") or "")
                            if len(lit) >= 2 and lit[0] in "'\"" and lit[-1] == lit[0]:
                                names.add(lit[1:-1])
        except Exception:
            names = set()
        self._soap_reg_names = names
        return names

    def _soap_registered_function_param(self, param_vid: int) -> str | None:
        """Fix 152 (CVE-2026-97377): is this the parameter of a top-level
        function registered on a nusoap SOAP server (``$server->register(
        '<name>', ...)`` + a ``new soap_server`` in the scan)?  nusoap
        dispatches POST bodies to the named plain function with
        client-supplied arguments, so its parameters are network input.
        Own-edge proof: param -> function (label 'function') whose own
        parent is NOT a class (top-level function — class methods are
        149b territory) and whose bare name is registered.  Returns
        "function 'name'" or None."""
        try:
            names = self._soap_registered_names()
            if not names:
                return None
            fn_vid = None
            for e in self._edge_in(param_vid, "own"):
                if _vattr(self.graph.vs[e.source], "label", "") == "function":
                    fn_vid = e.source
                    break
            if fn_vid is None:
                return None
            for e in self._edge_in(fn_vid, "own"):
                if _vattr(self.graph.vs[e.source], "label", "") == "class":
                    return None
            fname = str(_vattr(self.graph.vs[fn_vid], "name", "") or "").strip("$'")
            if fname and fname in names:
                return f"function '{fname}'"
            return None
        except Exception:
            return None

    def _washtml_callback_names(self) -> set[str]:
        """Fix 162b (CVE-2026-62643): handler names registered on a
        rcube_washtml washer in this scan: ``$washer->add_callback('link',
        'rcmail_action_mail_index::washtml_link_callback')`` — arg0 is the
        tag, arg1 the handler ('Class::method' or bare function name).
        Project-scoped pairing (Fix 152 doctrine): requires an
        rcube_washtml CLASS in the scan — roundcube and roundcube-derived
        code only; arg1 must be a string literal."""
        cache = getattr(self, "_wash_cb_names", None)
        if cache is not None:
            return cache
        names = set()
        try:
            has_washtml = False
            for v in self.graph.vs:
                if (_vattr(v, "label", "") == "class"
                        and str(_vattr(v, "name", "") or "") == "rcube_washtml"):
                    has_washtml = True
                    break
            if has_washtml:
                for v in self.graph.vs:
                    if _vattr(v, "label", "") != "operator":
                        continue
                    if str(_vattr(v, "name", "") or "") != "add_callback":
                        continue
                    # must be a method call: callee identifier child
                    # 'add_callback' carrying a receiver via member edge
                    is_method = False
                    for e in self._edge_out(v.index, "ast"):
                        tv = self.graph.vs[e.target]
                        if (_vattr(tv, "label", "") == "identifier"
                                and str(_vattr(tv, "name", "") or "") == "add_callback"):
                            for _me in self._edge_in(e.target, "member"):
                                is_method = True
                                break
                            break
                    if not is_method:
                        continue
                    # arg1 (the handler name), NOT arg0 (the tag literal)
                    for e in self._edge_out(v.index, "ast"):
                        if str(_vattr(e, "arg_index", "") or "") != "1":
                            continue
                        tv = self.graph.vs[e.target]
                        if _vattr(tv, "label", "") == "const":
                            lit = str(_vattr(tv, "name", "") or "")
                            if len(lit) >= 2 and lit[0] in "'\"" and lit[-1] == lit[0]:
                                names.add(lit[1:-1])
        except Exception:
            names = set()
        self._wash_cb_names = names
        return names

    def _washtml_callback_param(self, param_vid: int) -> str | None:
        """Fix 162b (CVE-2026-62643): is this one of the first three
        parameters of a callback registered on a rcube_washtml washer?
        rcube_washtml washes attacker-supplied e-mail HTML and dispatches
        ``call_user_func($callback, $tagName, $this->wash_attribs($node),
        $this->dumpHtml($node), $this)`` (rcube_washtml.php:617) — so a
        registered callback's parameters 0/1/2 (tag, attribute string,
        inner content) carry attacker mail data.  Position 3 is the washer
        object itself and is NEVER tainted.  The registration is
        ``->add_callback('link', 'Class::method')`` with an arg1 string
        literal (see _washtml_callback_names).
        Returns 'Class::method' description or None."""
        try:
            names = self._washtml_callback_names()
            if not names:
                return None
            fn_vid = None
            for e in self._edge_in(param_vid, "own"):
                if _vattr(self.graph.vs[e.source], "label", "") == "function":
                    fn_vid = e.source
                    break
            if fn_vid is None:
                return None
            cls_name = ""
            for e in self._edge_in(fn_vid, "own"):
                pv = self.graph.vs[e.source]
                if _vattr(pv, "label", "") == "class":
                    cls_name = str(_vattr(pv, "name", "") or "")
                    break
            fname = str(_vattr(self.graph.vs[fn_vid], "name", "") or "").strip("$'")
            if not fname:
                return None
            if cls_name:
                registered = f"{cls_name}::{fname}" in names \
                    or f"{cls_name}.{fname}" in names.replace("::", ".")
            else:
                registered = fname in names
            if not registered:
                return None
            # parameter position: the function's parameter children
            # ordered by lineno
            params = [
                e.target for e in self._edge_out(fn_vid, "own")
                if _vattr(self.graph.vs[e.target], "label", "") == "parameter"
            ]
            params.sort(
                key=lambda p: (_vattr(self.graph.vs[p], "lineno", 0) or 0, p))
            if param_vid not in params or params.index(param_vid) > 2:
                return None
            return f"{cls_name}::{fname}" if cls_name else fname
        except Exception:
            return None

    def _global_snapshot_store_source(self, gvar_bare: str) -> str | None:
        """Fix 149a (CVE-2026-63214): PHP global-snapshot store.

        ``global $X; $X = $_REQUEST;`` inside a function binds $X by
        REFERENCE to ``$GLOBALS['X']`` (include/utils.php @ SuiteCRM
        7.15.1:2503-2506, clean_incoming_data), so any later read
        ``$GLOBALS['X']['key']`` yields snapshotted user input — the
        pre-sanitization raw payload.  Language-level semantics, not a
        framework patch: any global var that stores a superglobal
        snapshot propagates container taint to $GLOBALS reads.

        Proof chain (all edges walked): an identifier node of type
        'global' named ``$X`` (the ``global $X;`` declaration) exists,
        AND an assign operator with LHS name ``$X`` whose RHS subtree
        reads a known superglobal (``_store_value_hits_superglobal``).
        Returns the snapshotted superglobal name, or None.
        """
        cache = getattr(self, "_gsnap_cache", None)
        if cache is None:
            cache = self._gsnap_cache = {}
        if gvar_bare in cache:
            return cache[gvar_bare]
        result = None
        dollar = "$" + gvar_bare.lstrip("$")
        has_global_decl = False
        for gv in self._nname.get((NodeLabel.IDENTIFIER.value, dollar), []):
            if _vattr(self.graph.vs[gv], "type", "") == "global":
                has_global_decl = True
                break
        if has_global_decl:
            for av in self._nname.get((NodeLabel.OPERATOR.value, dollar), []):
                if _vattr(self.graph.vs[av], "type", "") != "assign":
                    continue
                for ae in self._edge_out(av, "ast"):
                    if _vattr(ae, "role", "") == "rhs":
                        hit = self._store_value_hits_superglobal(ae.target)
                        if hit:
                            result = hit
                        break
                if result:
                    break
        cache[gvar_bare] = result
        return result

    def _java_fuzzy_receiver_type_conflicts(self, call_vid: int, cand: str) -> bool:
        """Fix 176 (CVE-2026-120705): does the receiver's DECLARED java type
        contradict the receiver-VARIABLE segment of a fuzzy (case-insensitive)
        qualified sink candidate?

        ``cand`` is ``<variable>.<method>`` (``parser.parse``) that only
        matched a class-qualified rule name (``Parser.parse``) through the
        case-insensitive fallback.  The nomination is legitimate when the
        variable is named after its class (``DocumentBuilder documentBuilder``)
        or when the declared type is unknown; it is false when the declared
        type is known and its simple name differs (``SAXParser parser`` /
        ``ElevationParser parser``), so the exact typed candidate
        (``SAXParser.parse``) must be tried instead of being pre-empted.
        Receiver segments that are not a single identifier (``this.parser``,
        chains) carry no declared-type lookup and never conflict.
        """
        recv_seg, _sep, short = cand.rpartition(".")
        if not recv_seg or not short or "." in recv_seg or "::" in recv_seg:
            return False
        try:
            from core.graph.knowledge_bridge import (
                _receiver_typed_lookup_name as _rtln176,
            )
            typed = _rtln176(self.graph, call_vid, short)
        except Exception:
            return False
        if not typed or "." not in typed:
            return False
        _type_simple = typed.rsplit(".", 1)[0].rsplit(".", 1)[-1].split("[")[0].strip()
        if not _type_simple:
            return False
        return _type_simple.lower() != recv_seg.lower()

    def find_sinks(self, sink_names: list[str] | None = None) -> list[dict]:
        """Locate sink operator nodes (call/static_call/method_call matching
        *sink_names*, defaulting to built-in _SINK_FUNCTIONS).

        Returns list of dicts with keys: vid, name, lineno, file_path, type,
        arg_vids (list of argument vertex ids).
        """
        if sink_names is None:
            sink_names = sorted(_SINK_FUNCTIONS)
        name_set = set(sink_names)
        normalized_set = {sn.replace("::", ".") for sn in name_set}
        # Case-insensitive fallback: vul_function 用类名 (JdbcTemplate.queryForObject)
        # 而图节点用代码级名称 (jdbcTemplate.queryForObject)，需要大小写不敏感匹配
        normalized_lower = {sn.lower() for sn in normalized_set}
        name_lower = {sn.lower() for sn in name_set}
        results: list[dict] = []

        # 收集所有作为 callee 的节点 vid（MemberExpression 等），用于去重
        # JS/PHP 中 method_call 的 callee MemberExpression 也会被标记为 operator+method_call
        # 我们只保留真正的调用点（有 ast[role=arg] 的 operator），跳过 callee 表达式
        # 但方法链中间有自身 arg 的节点是真正的调用点，不应跳过
        callee_targets: set[int] = set()
        callee_with_args: set[int] = set()
        try:
            for e in self.graph.es.select(label="ast"):
                if _vattr(e, "role") == "callee":
                    callee_targets.add(e.target)
        except KeyError:
            pass  # graph has no edges or no 'label' attribute
        # Identify callee_targets with their own args
        for ct_vid in callee_targets:
            try:
                has_arg = any(
                    _vattr(e, "role") == "arg"
                    for e in self._edge_out(ct_vid, "ast")
                )
            except KeyError:
                has_arg = False
            if has_arg:
                callee_with_args.add(ct_vid)

        for vid in self._nlbl.get(NodeLabel.OPERATOR.value, []):
            v = self.graph.vs[vid]
            # 只处理匹配当前分析器语言的节点
            node_lang = _vattr(v, 'language', '')
            if node_lang and self.language and node_lang != self.language:
                continue
            if _vattr(v, "type") not in _CALL_TYPES:
                continue
            # 跳过 callee 表达式节点（如 MemberExpression），只保留真正的调用 operator
            # 但方法链中间有自身 arg 的节点是真正的调用点，不应跳过
            if v.index in callee_targets and v.index not in callee_with_args:
                continue
            # 跳过没有参数的 MemberExpression（属性访问如 req.query，不是函数调用）。
            # JS normalizer 把 obj.prop 和 obj.method(arg) 都标记为 method_call，
            # 但只有后者有 ast[role=arg] 出边。
            if (_vattr(v, "type") == OperatorType.METHOD_CALL.value and
                    _vattr(v, "raw_type") == "MemberExpression" and
                    v.index not in callee_with_args and
                    not any(_vattr(e, "role") == "arg"
                            for e in self._edge_out(v.index, "ast"))):
                continue
            # Fix 117n/117n2 (CVE-2026-110279): python Subscript operators
            # are CONTAINER accesses, never calls — but the python
            # normalizer emits them with type='call' and name=<container
            # identifier>, so a bare vul_function entry (CVI_7002's
            # Django-ORM 'extra') collided with tainted local containers
            # named alike (``extra["user_id"] = tainted`` in mcpgateway
            # auth.py was nominated as a SQL sink).  Skip ONLY bare-container
            # nominations: a qualified container chain (``response.text[:n]``
            # → name 'response.text[...]') is a real semantic entity whose
            # resolved callee legitimately matches qualified sinks (7008 XSS
            # response.text — the blanket Subscript skip of 117n lost 4
            # corpus TPs, task6456 vs task6453).
            # ⚠ the name format is '<container>[...]': the ellipsis itself
            # contains '.' characters, so a raw `'.'
            # in name` qualification test is ALWAYS true (117n2's bug —
            # scan task6467 regressed to the full pre-117n 168-row set).
            # Test the CONTAINER PART before the first '[' instead.
            if (self.language == "python"
                    and _vattr(v, "raw_type") == "Subscript"):
                _sub_container = (_vattr(v, "name", "") or "").split("[", 1)[0]
                if "." not in _sub_container and "::" not in _sub_container:
                    continue
            callee_name = self._resolve_callee_name(v.index)
            if not callee_name:
                callee_name = _vattr(v, "callee", "")
            # Fallback: use operator's full name (e.g. "document.write")
            # when _resolve_callee_name only returned the short method name.
            # The operator name attribute contains the complete dotted expression
            # from the source (set by normalizer), which is the correct match
            # target for qualified sink names like "document.write".
            # However, if the short name already matches a sink pattern (e.g.
            # "exec" matching "exec" in the sink set), do NOT override it with
            # a longer qualified name like "require().exec" that would fail to
            # match.  Only override when the short name has no direct match.
            op_name = _vattr(v, "name", "")
            _short_norm = callee_name.replace("::", ".") if callee_name else ""
            if (op_name and callee_name and
                    op_name.endswith(callee_name) and op_name != callee_name and
                    "." in op_name and
                    _short_norm not in normalized_set and _short_norm not in name_set):
                callee_name = op_name
            if not callee_name:
                continue
            if not isinstance(callee_name, str):
                continue
            if callee_name.startswith("\\"):
                callee_name = callee_name[1:]
            # Normalize: Rust uses :: but sink names use .
            normalized_callee = callee_name.replace("::", ".")
            matched_name = None
            _is_qualified_match = False

            # Sink matching strategy (by call type):
            #
            # call (global function): callee_name IS the fullname.
            #   → direct match against sink_set is safe.
            #
            # method_call / static_call: callee_name is a short method name
            #   (e.g. "apply", "system").  Short names are ambiguous — many
            #   unrelated classes have methods with the same name.  These
            #   MUST be resolved via the use-edge to the function definition
            #   node, whose fullname encodes the receiver type (e.g.
            #   "BiFunction.apply", "Runtime.exec").  Only the fullname is
            #   matched against the sink_set.
            #
            #   Exception: if the callee_name already contains "." or "::",
            #   it is a qualified name from the source text (e.g.
            #   "document.write") and can be matched directly.
            call_type = _vattr(v, "type", "")
            _is_bare_call = call_type in (OperatorType.CALL.value, OperatorType.NEW.value)
            # Build a list of candidate names to try for direct match.
            # op_name may carry the qualified expression (e.g. "document.write")
            # even when _resolve_callee_name only returns "write".
            _candidates = []
            if op_name and op_name != normalized_callee:
                _candidates.append(op_name.replace("::", "."))
            _candidates.append(normalized_callee)

            if _is_bare_call:
                # Global function / constructor: callee_name IS the fullname.
                # Direct match any candidate (short or qualified).
                for _cand in _candidates:
                    if _cand in normalized_set:
                        matched_name = _cand
                        callee_name = _cand
                        _is_qualified_match = "." in _cand or "::" in _cand
                        break
                    if _cand.lower() in normalized_lower:
                        matched_name = _cand
                        callee_name = _cand
                        _is_qualified_match = "." in _cand or "::" in _cand
                        break
            else:
                # method_call / static_call: only match QUALIFIED candidates.
                # Bare short names (e.g. "apply") must go through Path B
                # (use-edge fullname) to resolve the receiver type.
                for _cand in _candidates:
                    if "." not in _cand and "::" not in _cand:
                        continue
                    if _cand in normalized_set:
                        matched_name = _cand
                        callee_name = _cand
                        _is_qualified_match = True
                        break
                    if _cand.lower() in normalized_lower:
                        # Fix 176 (CVE-2026-120705): a receiver-VARIABLE-
                        # qualified candidate (``parser.parse``) is only a
                        # fuzzy stand-in for a class-qualified rule name
                        # (``Parser.parse``).  When the receiver's declared
                        # java type is known and differs from the receiver
                        # segment (``SAXParser parser`` / ``ElevationParser
                        # parser``), the nomination is false — accept it only
                        # when the type is unknown or agrees (``DocumentBuilder
                        # documentBuilder``).  The declared type then gets its
                        # own exact try in the Fix 135c block below
                        # (``SAXParser.parse`` → CVI 6007), which the fuzzy
                        # match used to pre-empt: adding rule CVI 6084 made
                        # ``parser.parse`` on a javax SAXParser bind to 6084,
                        # the rule declined it in main() and the line lost its
                        # 6007 row (GeoServer ReaderUtils.java:600).
                        if not (self.language == "java"
                                and call_type in (OperatorType.METHOD_CALL.value,
                                                  OperatorType.STATIC_CALL.value)
                                and self._java_fuzzy_receiver_type_conflicts(v.index, _cand)):
                            matched_name = _cand
                            callee_name = _cand
                            _is_qualified_match = True
                            break

            # Fix 93 (CVE-2026-29080): python `from sqlalchemy import text`
            # makes the sink a BARE call `text(...)` — the callee at the call
            # site is only the local alias, so every direct candidate misses.
            # Resolve the alias through the file's from-import map and match
            # the QUALIFIED name against the sink set.  Libraries commonly
            # re-export at package level (`from sqlalchemy.sql.expression
            # import text` → canonical `sqlalchemy.text`), so every module
            # prefix boundary of the import module is tried: for module
            # `a.b.c` the candidates are `a.b.c.x`, `a.b.x`, `a.x` — the full
            # path first, shortest prefix last.  Qualified-name-only matching
            # is preserved: no bare name enters the sink set, so unrelated
            # local `text()` functions (different module) never bind; a
            # cross-package collision would require another package with the
            # same root name exporting the same alias.
            if (not matched_name and _is_bare_call
                    and self.language == 'python'
                    and '.' not in normalized_callee):
                _fp = _vattr(v, 'file_path', '') or ''
                _amap = self._import_alias_map().get(_fp)
                if _amap:
                    for _cand in _candidates:
                        if not _cand or '.' in _cand:
                            continue
                        _mod = _amap.get(_cand)
                        if _mod:
                            _parts = _mod.split('.')
                            _qs = ['.'.join(_parts[:i] + [_cand])
                                   for i in range(len(_parts), 0, -1)]
                            for _q in _qs:
                                if _q in normalized_set or _q.lower() in normalized_lower:
                                    matched_name = _q
                                    callee_name = _q
                                    _is_qualified_match = True
                                    break
                        if matched_name:
                            break

            if not matched_name:
                # Fix 134 (CVE-2026-64849 MLflow): python typed-receiver
                # sink candidate.  For a session-form python method call
                # the resolved callee is the VARIABLE-qualified form
                # ('session.post' — receiver is a local/param, not a
                # module), which can never equal a qualified sink name
                # ('requests.Session.post') textually: the module-level
                # ``requests.post`` form matches but the session form
                # never does.  When the receiver segment is a single
                # (unqualified) name, resolve the receiver's type
                # (parameter ``type_hint`` annotation, e.g.
                # ``session: requests.Session``; or constructor reaching
                # def ``session = requests.Session()``) and try
                # ``<QualifiedType>.<method>`` — a QUALIFIED candidate,
                # preserving the no-bare-name sink discipline (single-
                # segment annotations like 'Session' are rejected).
                if (self.language == 'python'
                        and call_type == OperatorType.METHOD_CALL.value
                        and "." in normalized_callee
                        and "." not in normalized_callee.rsplit(".", 1)[0]):
                    for _typed in self._python_receiver_typed_candidates(
                            vid, normalized_callee.rsplit(".", 1)[-1]):
                        # Fix 195a: several candidates (alias-qualified stub
                        # names, Fix 93 import-map module prefixes) — bind
                        # the first one a rule names.
                        if _typed in normalized_set or _typed.lower() in normalized_lower:
                            matched_name = _typed
                            callee_name = _typed
                            _is_qualified_match = True
                            break

            if not matched_name:
                # Fix 135c (CVE-2026-90436, Apache Axis1): java
                # typed-receiver sink candidate.  A java method call like
                # ``faultClass.newInstance()`` carries only the
                # receiver-qualified op name ("faultClass.newInstance" —
                # the receiver is a local/field, not the class literal),
                # which can never equal a qualified sink name
                # ("Class.newInstance") textually.  Resolve the receiver
                # identifier's declared java_type (dfg/member reaching-def
                # carrying java_type, plus the Fix 133c file-scoped
                # declared-type index fallback — the same lookup the
                # enrichment path uses via
                # knowledge_bridge._receiver_typed_lookup_name) and try
                # ``<Type>.<method>``.  Single-segment java types
                # (Class/Constructor/String) are canonical simple names in
                # this engine (Fix 79/133 receiver catalog doctrine); the
                # candidate stays QUALIFIED (Type.method), preserving the
                # no-bare-name sink discipline.
                if (self.language == "java"
                        and call_type in (OperatorType.METHOD_CALL.value,
                                          OperatorType.STATIC_CALL.value)
                        and "." in normalized_callee):
                    _recv_seg135 = normalized_callee.rsplit(".", 1)[0]
                    if _recv_seg135 and "." not in _recv_seg135:
                        try:
                            from core.graph.knowledge_bridge import (
                                _receiver_typed_lookup_name as _rtln135,
                            )
                            _typed135 = _rtln135(self.graph, v.index,
                                                 normalized_callee.rsplit(".", 1)[-1])
                        except Exception:
                            _typed135 = ""
                        if _typed135 and (_typed135 in normalized_set
                                          or _typed135.lower() in normalized_lower):
                            matched_name = _typed135
                            callee_name = _typed135
                            _is_qualified_match = True

            if not matched_name:
                # Fix 182a (CVE-2025-63689, money-pos / MyBatis-Plus): java
                # FLUENT-CHAIN typed-receiver sink candidate.  A builder-style
                # chain ``queryChainWrapper.eq().like().last(sql)`` or
                # ``this.lambdaQuery().eq().last(sql)`` carries the op name
                # ``root.m1().m2().last`` — the receiver segment is a call
                # expression, so Fix 79/133c/135c (single-identifier receiver
                # with a declared java_type) never fire and the chain's raw
                # SQL append (MyBatis-Plus Wrapper.last / apply) was never
                # nominated: CVI 6071's bare ``last``/``apply`` entries are
                # inert under the no-bare-name discipline, and the rule had
                # no qualified wrapper names.  Derive the chain HEAD's type
                # — the declared type of the root variable/parameter (Fix
                # 133c index), and for a chain rooted at a factory call
                # (``this.lambdaQuery()`` / ``Wrappers.lambdaQuery()``) the
                # factory's known return types — and try ``<Type>.<method>``
                # for THIS call.  The candidate stays QUALIFIED and only
                # binds when a rule names it, so unrelated chains
                # (``daysOfMonth.last()``, ``sb.append(x).toString()``) are
                # untouched.  Only pure fluent chains are considered: every
                # middle segment must be a call.
                if (self.language == "java"
                        and call_type in (OperatorType.METHOD_CALL.value,
                                          OperatorType.STATIC_CALL.value)):
                    # The chain text lives in op_name (the resolved callee is
                    # the bare ``last``); try both spellings.
                    _chains182 = []
                    for _nm182 in (op_name.replace("::", ".") if op_name else "",
                                   normalized_callee):
                        if "." in _nm182 and _nm182 not in _chains182:
                            _chains182.append(_nm182)
                    _hit182 = False
                    for _ch182 in _chains182:
                        for _typed182 in self._java_fluent_chain_typed_candidates(
                                v.index, _ch182):
                            if (_typed182 in normalized_set
                                    or _typed182.lower() in normalized_lower):
                                matched_name = _typed182
                                callee_name = _typed182
                                _is_qualified_match = True
                                _hit182 = True
                                break
                        if _hit182:
                            break

            if not matched_name:
                # Fix 139 (CVE-2026-128347, ExcelJS): javascript
                # typed-receiver sink candidate.  A JS method call carries
                # only the receiver-qualified op name ("wb.addImage" — the
                # receiver is a local), which can never equal a qualified
                # sink name ("WorkbookWriter.addImage") textually.  Resolve
                # the receiver's constructor chain over dfg (``wb = new
                # ExcelJS.stream.xlsx.WorkbookWriter()``) and try every
                # qualified tail.  This keeps the sink match QUALIFIED, so
                # the vulnerable streaming writer fires while the
                # traversal-REJECTING non-streaming ``new ExcelJS.
                # Workbook()`` receiver never binds.
                if (self.language == "javascript"
                        and call_type == OperatorType.METHOD_CALL.value
                        and "." in normalized_callee
                        and "." not in normalized_callee.rsplit(".", 1)[0]):
                    _cands139 = self._js_receiver_typed_candidates(
                        v.index, normalized_callee.rsplit(".", 1)[-1])
                    for _q139 in _cands139:
                        if (_q139 in normalized_set
                                or _q139.lower() in normalized_lower):
                            matched_name = _q139
                            callee_name = _q139
                            _is_qualified_match = True
                            break

            if not matched_name:
                # Fix 162 (CVE-2026-62643 Roundcube): php typed-receiver
                # sink candidate.  A php method call ``$client->get($url)``
                # resolves to the VARIABLE-qualified op name
                # (``$client.get`` — receiver is a local $variable), which
                # can never equal a qualified sink name
                # (``GuzzleHttp\Client.get``) textually.  Resolve the
                # receiver's type over dfg reaching defs — direct
                # ``new HttpClient(...)`` or a UNIQUE factory definition
                # (``rcube::get_http_client()`` returning new, with
                # ``use GuzzleHttp\Client as HttpClient`` alias resolution)
                # — and try ``<FQN>.<method>``.  The candidate stays
                # QUALIFIED (namespace-qualified FQN), preserving the
                # no-bare-name sink discipline; bare local classes never
                # bind here (local class names are not in use-alias maps).
                # Gate mirrors Fix 134/139: receiver segment must be a
                # single unqualified ``$``-variable (``$client.get``) or a
                # bare callee (no receiver info in the name at all) —
                # multi-segment receivers (``$a.b.get`` chains) are left
                # to Path B, and non-$ receivers are class literals.
                _recv162 = normalized_callee.rsplit(".", 1)
                if (self.language == "php"
                        and call_type == OperatorType.METHOD_CALL.value
                        and ("." not in normalized_callee
                             or ("." not in _recv162[0]
                                 and _recv162[0].startswith("$")))):
                    _short162 = (_recv162[-1]
                                 if "." in normalized_callee
                                 else normalized_callee)
                    _cands162 = self._php_receiver_typed_candidates(
                        v.index, _short162)
                    for _q162 in _cands162:
                        if (_q162 in normalized_set
                                or _q162.lower() in normalized_lower):
                            matched_name = _q162
                            callee_name = _q162
                            _is_qualified_match = True
                            break

            if not matched_name:
                # Path B: qualified fullname match via use-edge function node.
                # This is the ONLY path for bare method_call/static_call.
                for ue in self._edge_out(v.index, "use"):
                    tgt = self.graph.vs[ue.target]
                    if _vattr(tgt, "label") != NodeLabel.FUNCTION.value:
                        continue
                    tgt_fullname = _vattr(tgt, "fullname", "")
                    if not tgt_fullname:
                        continue
                    # Fix 112: a leading backslash is PHP's global-namespace
                    # marker (\OpenEMR\...\QueryUtils::method) — pure syntax,
                    # no matching semantics; strip before normalizing.
                    norm_fn = tgt_fullname.replace("::", ".").lstrip("\\")
                    # Fix 14: A bare fullname (no "." or "::") provides no
                    # receiver-type resolution for method_call/static_call.
                    # Without a qualifier, the match is indistinguishable from a
                    # global function call — e.g. $db->exec() resolving to a
                    # builtin stub named "exec" instead of the real method.
                    # Skip to prevent PHP method calls on objects (PDO::exec,
                    # Redis::exec, etc.) from matching bare "exec" sinks.
                    if "." not in norm_fn and "::" not in norm_fn and not _is_bare_call:
                        continue
                    if norm_fn == normalized_callee and not _is_bare_call:
                        # fullname same as short name, no additional info
                        continue
                    if norm_fn in normalized_set:
                        matched_name = norm_fn
                        callee_name = tgt_fullname
                        _is_qualified_match = True
                        break
                    if norm_fn.lower() in normalized_lower:
                        matched_name = norm_fn
                        callee_name = tgt_fullname
                        _is_qualified_match = True
                        break
                    # Fix 112 (CVE-2026-126480): framework STATIC sink —
                    # `Class::method` EXTRA_SINKS patterns are declared in the
                    # short form (QueryUtils::sqlStatementThrowException) but
                    # the use-edge fullname may carry the whole namespace
                    # (\OpenEMR\Common\Database\QueryUtils::...).  Tail match
                    # on the last TWO dotted segments (class.method) — both
                    # must agree, so this stays a QUALIFIED match; bare names
                    # can never hit it.  Scoped to static calls and to the
                    # framework-declared set (zero effect on other sinks).
                    if (self._framework_static_sinks and "." in norm_fn
                            and call_type == "static_call"):
                        _tail2 = ".".join(norm_fn.lower().rsplit(".", 2)[-2:])
                        if _tail2 in self._framework_static_sinks:
                            matched_name = norm_fn
                            callee_name = norm_fn
                            _is_qualified_match = True
                            break

            # Path C: framework method sink — short name whitelist.
            # Framework tamper EXTRA_SINKS define method-call sinks like
            # ->query(), ->raw(), ->render() that are receiver-type-agnostic.
            # These cannot be resolved via use-edge (no user-defined function
            # node), so they need an explicit short-name match path.
            if not matched_name and (self._framework_method_sinks or self._db_probe_methods):
                # Short-name match: compare the BARE method name (last
                # dotted segment).  _resolve_callee_name returns the
                # receiver-qualified form ("_session.fetch_token"), and a
                # strict whole-string compare made every qualified call
                # miss the whitelist.  The whitelist's contract is
                # receiver-agnostic ("any .fetch_token(...) call").
                _short_lower = normalized_callee.lower().rsplit(".", 1)[-1]
                # Fix 71e: db probes are FILE-SCOPE only.  The generic-DB
                # probe targets application pages calling their DB handle
                # directly ($dbh->query("... $id") in a top-level script —
                # CVE-2026-93997 edit_symptom.php).  Inside library code
                # (CI mysql_driver::query($sql), osticket db_query wrapper)
                # the SQL arg is a pass-through parameter whose safety is
                # decided at each CALLER — reporting the wrapper itself is a
                # structural FP (hm/osticket anchors, both 'query' family).
                # Walk the OWN chain upward — the owning function may sit
                # several levels above (call > branch > branch > function).
                _in_function = False
                _ow = v.index
                for _ in range(24):
                    _ins = self._edge_in(_ow, "own")
                    if not _ins:
                        break
                    _ow = _ins[0].source
                    if _vattr(self.graph.vs[_ow], "label") in ("function", "method"):
                        _in_function = True
                        break
                # Fix 84 (CVE-2026-30530): Fix 71e's flat file-scope gate
                # also excluded application action methods that hold the
                # whole source->sink chain INSIDE the method
                # (Actions::save_customer: foreach($_POST) -> $data ->
                # $this->query($sql)).  Replace the scope gate with a
                # semantic one for in-function call sites: admit the probe
                # when a bounded backward dfg walk from the call args
                # reaches a source node (superglobal/registry).  Wrapper
                # pass-through params and constant SQL still never bind.
                _via_db_probe = (_short_lower in self._db_probe_methods
                                 and _short_lower not in self._framework_method_sinks
                                 and (not _in_function
                                      or self._db_probe_arg_has_internal_source(v.index))
                                 and not self._db_probe_receiver_is_statement(v.index))
                if (_short_lower in self._framework_method_sinks or _via_db_probe):
                    matched_name = normalized_callee
                    _is_qualified_match = False

            # Path D: dynamic dispatch — `$obj->{$expr}(...)` (PHP) or
            # computed member calls.  The callee name is an EXPRESSION
            # string (e.g. "ArrayOffset(Variable('$src_item'), 'prop')"),
            # never a plain identifier, so every name-based path above
            # misses.  CVE-2026-110895: `$mainobj->{$src_item['prop']}(...)`
            # dispatches to like/order_by with attacker-chosen names.
            # Semantics: the possible targets include every method the
            # project defines; expand the call into one virtual sink per
            # FRAMEWORK-WHITELISTED method that actually exists in the
            # graph.  Downstream taint analysis (pb on arg_vids) filters
            # harmless cases, exactly like Path C.
            # Fix 78g (CVE-2026-41478): JS method-chain names like
            # 'res.status().json' contain '(' from the INNER CALL, but they
            # are static chains, not dynamic-dispatch expression strings.
            # A '()' segment marks a call in the chain — exclude it.
            _is_dyn_expr_name = bool(callee_name) and "()" not in callee_name and (
                "(" in callee_name or ")" in callee_name or " " in callee_name.strip())
            # Fix 118b (CVE-2026-42048 langflow): a callee name that STARTS
            # with a quote char is a STRING-LITERAL receiver — "', '.join",
            # '"{}".format'. The spaces live inside the literal; the call is
            # fully static, never a computed dispatch. Without this guard
            # every tainted ", ".join(list) / "...".format(...) expanded into
            # every framework-whitelisted method that exists in the graph
            # (CVI_7002 method_sinks 'execute') → phantom SQLi rows on
            # join/format lines (langflow task6479 kb:646/655). Expression
            # strings (ArrayOffset(...), Variable('a b')) never start with a
            # quote, so the dispatch detector loses no real target.
            if callee_name[:1] in ("'", '"'):
                _is_dyn_expr_name = False
            # Fix 149c (CVE-2026-63214): receiver-expression formatting is
            # NOT dynamic dispatch — only a computed METHOD-NAME segment is.
            # A static-property receiver renders as
            # "Variable('$helperObject').checkQuery" (the '(' and spaces live
            # in the receiver expression), which tripped the whole-string
            # expression test and expanded EVERY such call into all
            # framework sink names present in the graph — on the SuiteCRM
            # service layer that meant ~150 phantom 'query/limitQuery/
            # getOne' sink rows parked on check*/get_list call lines whose
            # only "sinkness" was Path D's whitelist expansion (task7377:
            # 203 rows, two thirds of them this artifact).  The dispatch
            # target is decided by the LAST dotted segment: a plain
            # identifier names a fixed method whatever the receiver looks
            # like.  Real computed dispatches keep their expression in the
            # final segment ("implementation.Variable('$method')" —
            # SugarRestJSON.php:100, "$mainobj->{$src_item['prop']}" —
            # CVE-2026-110895) and still expand.
            if _is_dyn_expr_name:
                _last_seg = callee_name.rsplit(".", 1)[-1].strip()
                if _last_seg and not any(
                        ch in _last_seg for ch in "()[]{}'\" "):
                    _is_dyn_expr_name = False
            if (not matched_name and _is_dyn_expr_name
                    and self._framework_method_sinks
                    and _vattr(v, "type", "") == OperatorType.METHOD_CALL.value):
                # Fix 42t: narrow the expansion to the RECEIVER's class
                # closure (its class + base-class chain via 'crg' edges).
                # `$h->{$t}($t)` where $h = new DataHolder can only reach
                # DataHolder(+'bases) methods — expanding all 13
                # whitelist names produces FPs (synthetic f42t site 1).
                # Escape hatch: when the closure defines __call/__callStatic
                # (PHP magic forwarding, sgx ApbdWpsModel::__call), any
                # name is reachable — keep the full expansion.
                _wl_names = self._framework_method_sinks
                _recv_classes = self._dyn_call_receiver_classes(v.index)
                if _recv_classes is not None:
                    _closure: set[str] = set()
                    _has_magic = False
                    # Union every same-named class node: the crg edge may
                    # land on a per-file STUB (phply emits one empty
                    # class node per `extends X` reference, L=0, no own
                    # children) while the real definition with __call/
                    # methods lives on another node of the same name.
                    _names: set[str] = set()
                    for _cvid in _recv_classes:
                        _cn = str(_vattr(self.graph.vs[_cvid], "name", "")
                                  or _vattr(self.graph.vs[_cvid], "fullname", "")
                                  or "").strip("'\"").lower()
                        if _cn:
                            _names.add(_cn)
                    _name_to_vids: dict[str, list[int]] = {}
                    for cv2 in self._nlbl.get(NodeLabel.CLASS.value, []):
                        _cn2 = str(_vattr(self.graph.vs[cv2], "name", "")
                                   or _vattr(self.graph.vs[cv2], "fullname", "")
                                   or "").strip("'\"").lower()
                        if _cn2 in _names:
                            _name_to_vids.setdefault(_cn2, []).append(cv2)
                    for _cvid in _recv_classes:
                        _cn = str(_vattr(self.graph.vs[_cvid], "name", "")
                                  or _vattr(self.graph.vs[_cvid], "fullname", "")
                                  or "").strip("'\"").lower()
                        _vids = _name_to_vids.get(_cn, [_cvid])
                        for _vid2 in _vids:
                            for e in self._edge_out(_vid2, "own"):
                                tv = self.graph.vs[e.target]
                                if _vattr(tv, "label", "") != NodeLabel.FUNCTION.value:
                                    continue
                                _fn = _vattr(tv, "fullname", "") or ""
                                _short = _fn.replace("::", ".").rsplit(".", 1)[-1].lower()
                                _closure.add(_short)
                                if _short in ("__call", "__callstatic"):
                                    _has_magic = True
                    if not _has_magic:
                        _wl_names = {
                            m for m in self._framework_method_sinks
                            if m in _closure}
                _fn_short: set[str] = set()
                try:
                    for fvid in self._nlbl.get(NodeLabel.FUNCTION.value, []):
                        _fn = _vattr(self.graph.vs[fvid], "fullname", "")
                        if _fn:
                            _fn_short.add(_fn.replace("::", ".").rsplit(".", 1)[-1].lower())
                except Exception:
                    _fn_short = set()
                _dyn_targets = sorted(
                    m for m in _wl_names if m in _fn_short)
                if _dyn_targets:
                    # Collect shared sink fields once
                    _base = {
                        "lineno": _vattr(v, "lineno", 0),
                        "file_path": _vattr(v, "file_path", "") or _vattr(v, "path", ""),
                        "type": _vattr(v, "type", ""),
                    }
                    _arg_vids = [
                        e.target for e in self._edge_out(v.index, "ast")
                        if _vattr(e, "role") == "arg"
                    ]
                    if not _arg_vids:
                        for de in self._edge_in(v.index, "dfg"):
                            if _vattr(self.graph.vs[de.source], "label", "") == NodeLabel.OPERATOR.value:
                                continue
                            _arg_vids.append(de.source)
                    for _m in _dyn_targets:
                        results.append({
                            "vid": v.index, "name": _m,
                            "dynamic_dispatch": True,
                            "arg_vids": list(_arg_vids),
                            **_base,
                        })
                # Path D fully handles this node — skip default emission below
                matched_name = None
                if _dyn_targets:
                    continue

            if not matched_name:
                continue
            # Fix 174 (CVE-2026-45568 zrok): a python BARE call whose name
            # matched a bare sink entry is NOT that library sink when the
            # name resolves to a corpus definition (same-file module-level
            # def/class, or `from <corpus module> import name`).  zrok's
            # `@dataclass class Environment` built at enable.py:81 /
            # root.py:214 was nominated as the jinja2 SSTI sink `Environment`
            # on the strength of the short name alone (rows 24082/24083,
            # task 9055).  Qualified matches (sqlalchemy.text via Fix 93,
            # `.from_string`, typed receivers) never reach this gate.
            if (self.language == "python"
                    and _is_bare_call
                    and "." not in matched_name and "::" not in matched_name
                    and self._python_bare_name_corpus_bound(v.index, matched_name)):
                continue
            # Fix 71f: db-probe provenance rides on the sink dict so the
            # scanner-side matcher (71b) binds ONLY probe-originated sinks
            # to the SQLi rules — framework-whitelist hits (CodeIgniter
            # '->query(' CVI 1004) keep their own rule binding.

            # Skip sinks inside dead-code branches (e.g. if (false) { ... })
            if self._is_in_dead_code(v.index):
                continue

            # Collect argument vids via ast[role=arg] edges
            arg_vids = [
                e.target for e in self._edge_out(v.index, "ast")
                if _vattr(e, "role") == "arg"
            ]
            # Only collect DFG sources if there are NO AST arg children.
            # When AST args exist (e.g., echo show($input)), DFG sources
            # may bypass safe function calls (show() → htmlspecialchars),
            # creating false positive taint chains. BFS from AST args will
            # correctly encounter the safe call node.
            if not arg_vids:
                for de in self._edge_in(v.index, "dfg"):
                    src = de.source
                    if src in arg_vids:
                        continue
                    src_label = _vattr(self.graph.vs[src], "label", "")
                    # Skip operator nodes: nested calls in the method chain
                    if src_label == NodeLabel.OPERATOR.value:
                        continue
                    # Skip identifier nodes matching the receiver name
                    if _vattr(v, "type") in (
                        OperatorType.METHOD_CALL.value,
                        OperatorType.STATIC_CALL.value,
                    ):
                        sink_op_name = _vattr(v, "name", "")
                        if "." in sink_op_name:
                            receiver_name = sink_op_name.split(".")[0]
                            src_name = _vattr(self.graph.vs[src], "name", "")
                            if src_name == receiver_name:
                                continue
                    arg_vids.append(src)
            results.append({
                "vid": v.index, "name": callee_name,
                "lineno": _vattr(v, "lineno", 0),
                "file_path": _vattr(v, "file_path", "") or _vattr(v, "path", ""),
                "type": _vattr(v, "type", ""),
                "arg_vids": arg_vids,
                # Fix 71f: probe provenance — True only when Path C admitted
                # this sink via the db-probe channel (not the framework
                # whitelist, not a rule-name match).  try/except instead of
                # a bare local: Path C sits in a sibling branch, so the name
                # is NOT always bound here (UnboundLocalError killed every
                # find_sinks call in subprocess scans when unbound).
                "via_db_probe": _via_db_probe if "_via_db_probe" in dir() else False,
            })

        # Fix 70 (Path E): sprintf SQL-literal-concat sentinel (PHP).
        # CVE-2026-115934 (Craft CMS craft.search): sprintf("(%s %s '%s')",
        # $key, $oper, $val) builds a SQL WHERE fragment with the value
        # interpolated inside single quotes with NO escaping — the classic
        # SQL string-literal concatenation shape, hidden inside a printf
        # template instead of a '.' concat.  Name-based matching can't see
        # it (sprintf is everywhere); the TEMPLATE carries the SQL shape.
        # Only fire when the 1006 (SQLi) sink set is requested and the
        # template literal matches a strong SQL-quote-interpolation
        # pattern; taint analysis on the non-template args filters
        # harmless sprintf uses (i18n/log formatting).
        if (self.language == "php"
                and any(_s in name_set or _s in normalized_set
                        for _s in ("sprintf", "sprintf#sql-sentinel", "1006"))):
            # Fix 70q: tightened shapes.  The bare "= '%s'" alternative
            # matched HTML attribute templates (sprintf("class='%s'", ...) —
            # osticket tasks-actions.tmpl FP).  Keep only strongly-SQL
            # shapes: printf double-interpolation (%s...'%s'), LIKE/= after
            # a SQL keyword context, VALUES(...), and MATCH...AGAINST.
            _sql_tmpl = re.compile(
                r"""%s[\s,]*'%s'|"""
                r"""(?:LIKE|SIMILAR\s+TO|POSIX|~)\s*'?%s'?|"""
                r"""VALUES?\s*\(\s*[^)]*'%s'|"""
                r"""MATCH\s*\([^)]*\)\s*AGAINST\s*\(\s*'%s'""", re.IGNORECASE)
            for vid in self._nlbl.get(NodeLabel.OPERATOR.value, []):
                v = self.graph.vs[vid]
                if _vattr(v, "type") not in (OperatorType.CALL.value,
                                             OperatorType.STATIC_CALL.value):
                    continue
                node_lang = _vattr(v, 'language', '')
                if node_lang and self.language and node_lang != self.language:
                    continue
                if _vattr(v, "name", "") not in ("sprintf", "\\sprintf"):
                    # sentinel probe mode: name arg is the sentinel
                    # pseudo-name; node filtering already handled by
                    # the caller's real-name knowledge.  Accept any
                    # sprintf call and let the template check decide.
                    if "sprintf#sql-sentinel" not in (sink_names or []):
                        continue
                arg_vids = [
                    e.target for e in self._edge_out(vid, "ast")
                    if _vattr(e, "role") == "arg"
                ]
                if not arg_vids:
                    continue
                tmpl_v = self.graph.vs[arg_vids[0]]
                tmpl = str(_vattr(tmpl_v, "name", "") or "")
                # Fix 70e: literal nodes are stored unquoted — no
                # startswith-quote check (see _sprintf_sql_template_guard).
                if "%s" not in tmpl:
                    continue
                if not _sql_tmpl.search(tmpl):
                    continue
                # Taint-relevant args = everything after the template.
                # rule_hint binds this sentinel sink directly to the SQLi rule
                # (1006) — no rule's vul_function lists 'sprintf', so the
                # scanner's name-based rule matching would drop it (Fix 42e
                # pattern: the sink fires only via this dedicated path).
                results.append({
                    "vid": vid, "name": "sprintf",
                    "lineno": _vattr(v, "lineno", 0),
                    "file_path": _vattr(v, "file_path", "") or _vattr(v, "path", ""),
                    "type": _vattr(v, "type", ""),
                    "arg_vids": arg_vids[1:],
                    "rule_hint": "1006",
                })

        # Fix 114b (Path F): URL-attribute escape sentinel (PHP).
        # CVE-2026-126451 (OpenEMR DocumentTemplateRender): an HTML-entity
        # escaper (htmlspecialchars / attr, ENT_QUOTES) neutralizes quote
        # breakout but NOT URI schemes — a `javascript:` value concatenated
        # into a URL-loading attribute literal (`src='`, `href='`, …)
        # stays executable, so the escape is NOT a repair in that context.
        # Shape: binary '.' concat whose LEFT operand is a const ending in a
        # URL-attr open-quote and whose RIGHT operand is a call the engine
        # already believes is a sanitizer (taint_type == 'safe') from the
        # HTML-entity escaper family.  The sink's taint args are the escaper
        # call's own args (the PRE-escape value) — the isolated sub-pass
        # re-runs parameters_back on them.
        # Fires ONLY on the sentinel pseudo-name request (never joined to
        # the shared sink loop — Fix 70k doctrine).
        if (self.language == "php"
                and "concat#url-attr-sentinel" in (sink_names or [])):
            _url_attr_open = re.compile(
                r"""(?:src|href|action|formaction|data|xlink:href)\s*=\s*['"]\s*$""",
                re.IGNORECASE)
            for vid in self._nlbl.get(NodeLabel.OPERATOR.value, []):
                v = self.graph.vs[vid]
                if _vattr(v, "type") != OperatorType.BINARY_OP.value:
                    continue
                if _vattr(v, "name", "") != ".":
                    continue
                node_lang = _vattr(v, 'language', '')
                if node_lang and self.language and node_lang != self.language:
                    continue
                _left = _right = None
                for e in self._edge_out(vid, "ast"):
                    _role = _vattr(e, "role", "")
                    if _role == "left":
                        _left = e.target
                    elif _role == "right":
                        _right = e.target
                if _left is None or _right is None:
                    continue
                lv = self.graph.vs[_left]
                if _vattr(lv, "label", "") != NodeLabel.CONST.value:
                    continue
                # literal names carry their own quotes — strip a matching
                # outer pair before testing the URL-attr-open tail
                lit = str(_vattr(lv, "name", "") or "")
                if len(lit) >= 2 and lit[0] in "'\"" and lit[-1] == lit[0]:
                    lit = lit[1:-1]
                if not _url_attr_open.search(lit):
                    continue
                rv = self.graph.vs[_right]
                if _vattr(rv, "type", "") not in _CALL_TYPES:
                    continue
                # gate 1: the engine must already consider this call a
                # sanitizer (enrich marked it safe via a repair set)
                if _vattr(rv, "taint_type", "") != "safe":
                    continue
                # gate 2: HTML-entity escaper family only — these encode
                # HTML-special chars and leave URI schemes intact.
                # Publicly-recognized encoding functions / their verified
                # thin wrappers (OpenEMR attr/text = htmlspecialchars).
                _short = _vattr(rv, "callee", "") or str(_vattr(rv, "name", "") or "")
                _short = _short.replace("::", ".").rsplit(".", 1)[-1]
                if _short not in _HTML_ENTITY_ESCAPERS:
                    continue
                esc_args = [
                    e.target for e in self._edge_out(_right, "ast")
                    if _vattr(e, "role") == "arg"
                ]
                if not esc_args:
                    continue
                results.append({
                    "vid": vid, "name": "concat",
                    "lineno": _vattr(v, "lineno", 0),
                    "file_path": _vattr(v, "file_path", "") or _vattr(v, "path", ""),
                    "type": _vattr(v, "type", ""),
                    "arg_vids": esc_args,
                    "rule_hint": "1000",
                })

        # Fix 159 (Path G): quoted-attribute no-quotes-escaper sentinel (PHP).
        # CVE-2026-103935 (OpenEMR transfer_summary/functional_cognitive_status
        # new.php): `value="<?php echo text($obj['code']) ?>"` — text() =
        # htmlspecialchars(ENT_NOQUOTES) kills < > & but leaves `"` intact, so
        # the stored value breaks out of the double-quoted attribute (upstream
        # fix d301444f switched these sites to attr() = ENT_QUOTES).  The
        # escape is NOT a repair in ANY quoted-attribute context.  Shape: an
        # echo/print op whose sole ast arg is a call the engine already
        # believes is a sanitizer from the no-quotes escaper family; the
        # sink's taint args are the escaper call's own args (the PRE-escape
        # value).  The raw-template attribute-context regex lives in the
        # scanner sub-pass (graph layer has no file-content access).
        # Fires ONLY on the sentinel pseudo-name request (never joined to the
        # shared sink loop — Fix 70k doctrine).
        if (self.language == "php"
                and "echo#attr-noquotes-sentinel" in (sink_names or [])):
            for vid in self._nlbl.get(NodeLabel.OPERATOR.value, []):
                v = self.graph.vs[vid]
                if _vattr(v, "name", "") not in ("echo", "print"):
                    continue
                node_lang = _vattr(v, 'language', '')
                if node_lang and self.language and node_lang != self.language:
                    continue
                echo_args = [
                    e.target for e in self._edge_out(v.index, "ast")
                    if _vattr(e, "role") == "arg"
                ]
                if len(echo_args) != 1:
                    continue
                rv = self.graph.vs[echo_args[0]]
                if _vattr(rv, "type", "") not in _CALL_TYPES:
                    continue
                # gate 1: the engine must already consider this call a
                # sanitizer (enrich marked it safe via a repair set)
                if _vattr(rv, "taint_type", "") != "safe":
                    continue
                # gate 2: no-quotes escaper family only — these leave both
                # quote characters literal (ENT_NOQUOTES family).
                _short = _vattr(rv, "callee", "") or str(_vattr(rv, "name", "") or "")
                _short = _short.replace("::", ".").rsplit(".", 1)[-1]
                if _short not in _NO_QUOTES_ESCAPERS:
                    continue
                esc_args = [
                    e.target for e in self._edge_out(echo_args[0], "ast")
                    if _vattr(e, "role") == "arg"
                ]
                if not esc_args:
                    continue
                results.append({
                    "vid": v.index, "name": "echo",
                    "lineno": _vattr(v, "lineno", 0),
                    "file_path": _vattr(v, "file_path", "") or _vattr(v, "path", ""),
                    "type": _vattr(v, "type", ""),
                    "arg_vids": esc_args,
                    "rule_hint": "1000",
                    # the escaper callee short name — the scanner's raw-line
                    # attribute-context regex anchors on it so a different
                    # echo island on the same line can never supply the
                    # context (textarea-body FPs, Fix 159b)
                    "escaper": _short,
                })

        # 第三轮：查找 import 类型节点（PHP include/require）
        # import 节点的 type 就是 include/require/include_once/require_once
        import_keywords = {"include", "require", "include_once", "require_once"}
        for vid in self._nlbl.get(NodeLabel.IMPORT.value, []):
            v = self.graph.vs[vid]
            # 只处理匹配当前分析器语言的节点
            node_lang = _vattr(v, 'language', '')
            if node_lang and self.language and node_lang != self.language:
                continue
            vtype = _vattr(v, "type", "")
            if vtype not in import_keywords:
                continue
            if vtype in name_set:
                matched_name = vtype
            else:
                continue
            # Collect argument vid via ast[role=arg] edge
            arg_vids = [
                e.target for e in self._edge_out(v.index, "ast")
                if _vattr(e, "role") == "arg"
            ]
            results.append({
                "vid": v.index, "name": matched_name,
                "lineno": _vattr(v, "lineno", 0),
                "file_path": _vattr(v, "file_path", "") or _vattr(v, "path", ""),
                "type": vtype,
                "arg_vids": arg_vids,
            })

        # 第二轮：查找 assign 类型节点中匹配 sink_name 的属性赋值
        # 例如 element.innerHTML = expr → innerHTML 是 sink
        assign_types = {OperatorType.ASSIGN.value, OperatorType.AUG_ASSIGN.value}
        for vid in self._nlbl.get(NodeLabel.OPERATOR.value, []):
            v = self.graph.vs[vid]
            if _vattr(v, "type") not in assign_types:
                continue
            # PHP: 属性赋值的属性名不应匹配 PHP 内置函数 sink
            # （如 $data->link = ... 中 link 不等于 PHP link() 硬链接函数）
            # Round 2 属性 sink 仅为 JS DOM XSS（innerHTML 等）
            if self.language == "php":
                continue
            # 查找 LHS 边
            lhs_vids = [
                e.target for e in self._edge_out(v.index, "ast")
                if _vattr(e, "role") == "lhs"
            ]
            lhs_name = None
            lhs_identifier_vid = None
            for lhs_vid in lhs_vids:
                lhs_v = self.graph.vs[lhs_vid]
                lhs_label = _vattr(lhs_v, "label", "")
                lhs_vname = _vattr(lhs_v, "name", "")
                if not isinstance(lhs_vname, str):
                    continue
                if lhs_label == "property":
                    # JS DOM property assignment (e.g. el.innerHTML = expr)
                    # Only property LHS qualifies — plain identifier LHS
                    # (e.g. Python `redirect = get_redirect(...)`) must NOT
                    # match, even if the variable name equals a sink name.
                    if lhs_vname in name_set:
                        lhs_name = lhs_vname
                        lhs_identifier_vid = lhs_vid
                        break
                elif lhs_label == "operator":
                    # LHS 是 operator（如 document.getElementById().innerHTML）
                    # 检查其 ast 子节点中是否有 identifier/property 匹配 sink
                    for ce in self._edge_out(lhs_vid, "ast"):
                        child = self.graph.vs[ce.target]
                        cl = _vattr(child, "label", "")
                        cn = _vattr(child, "name", "")
                        if cl in ("property", "identifier") and cn in name_set:
                            lhs_name = cn
                            lhs_identifier_vid = ce.target
                            break
                    if lhs_name:
                        break
            if not lhs_name:
                continue
            if lhs_name not in name_set:
                continue
            # 查找 RHS 边作为 arg_vids（被赋值的表达式）
            rhs_vids = [
                e.target for e in self._edge_out(v.index, "ast")
                if _vattr(e, "role") == "rhs"
            ]
            results.append({
                "vid": v.index,
                "name": lhs_name,
                "lineno": _vattr(v, "lineno", 0),
                "file_path": _vattr(v, "file_path", ""),
                "type": _vattr(v, "type", ""),
                "arg_vids": rhs_vids,
            })
        # Round 2b: JSX 属性 sink（React dangerouslySetInnerHTML）。
        # TSX 图形态: identifier 'dangerouslySetInnerHTML' ← jsx_expression
        # (object (pair key:__html value: <expr>))。属性名 identifier 匹配
        # name_set 时,取其值表达式(JSX expression 内的 identifier/operator)
        # 作为 arg_vids。React 的 dangerouslySetInnerHTML 语义等价于
        # innerHTML 赋值 — {{__html: tainted}} 直接注入原始 HTML。
        # Fix 51c: JSX 只存在于 JS/TS — 其他语言的 identifier 重名
        # (如 PHP 的 callee fputs identifier)不是 jsx_attribute sink。
        if self.language not in ("javascript", "typescript"):
            name_set = set()
        for vid in self._nlbl.get(NodeLabel.IDENTIFIER.value, []):
            v = self.graph.vs[vid]
            vname = _vattr(v, "name", "")
            if not isinstance(vname, str) or vname not in name_set:
                continue
            node_lang = _vattr(v, 'language', '')
            if node_lang and self.language and node_lang != self.language:
                continue
            # Fix 50-4: 属性名 identifier 的值表达式沿【出边 attr_value】
            # 直达(TS normalizer _walk_jsx_attribute 建 attr-name → value 边,
            # 属性名节点无父 jsx_attribute 节点 — walker 不 emit 容器)。
            # {{__html: expr}} 的 expr 可能是 identifier 或 operator;
            # 嵌套对象下探一层 attr_value(如 {{__html: obj.prop}} 的
            # member_expression operator)。
            arg_vids: list[int] = []
            for oe in self._edge_out(vid, "ast"):
                if _vattr(oe, "role", "") != "attr_value":
                    continue
                _t = self.graph.vs[oe.target]
                _tl = _vattr(_t, "label", "")
                if _tl in ("identifier", "operator"):
                    arg_vids.append(oe.target)
                else:
                    for oe2 in self._edge_out(oe.target, "ast"):
                        _t2 = self.graph.vs[oe2.target]
                        if _vattr(_t2, "label", "") in ("identifier", "operator"):
                            arg_vids.append(oe2.target)
            results.append({
                "vid": vid,
                "name": vname,
                "lineno": _vattr(v, "lineno", 0),
                "file_path": _vattr(v, "file_path", ""),
                "type": "jsx_attribute",
                "arg_vids": arg_vids,
            })
        # 第四轮：前缀标志匹配（a: 注解, r: return 节点）
        annotation_sinks = {sn for sn in name_set if sn.startswith('a:')}
        return_sinks = {sn for sn in name_set if sn.startswith('r:')}
        if annotation_sinks or return_sinks:
            # 收集所有 annotation 节点
            annotation_vids = set(self._nlbl.get('annotation', []))
            # 预建 annotation -> parent 映射（支持 class 和 function 两种 parent）
            # 方法级别注解（如 @ResponseBody）挂在 function 上
            # 类级别注解（如 @RestController）挂在 class 上
            anno_to_parent: dict[int, tuple[str, int]] = {}  # anno_vid -> (parent_label, parent_vid)
            for anno_vid in annotation_vids:
                for src in self._et(anno_vid, 'own'):
                    src_label = _vattr(self.graph.vs[src], 'label', '')
                    if src_label in (NodeLabel.CLASS.value, NodeLabel.FUNCTION.value):
                        anno_to_parent[anno_vid] = (src_label, src)
                        break
            # 预建 class -> function own 映射
            class_to_funcs: dict[int, list[int]] = {}
            for vid in self._nlbl.get(NodeLabel.CLASS.value, []):
                funcs = []
                for tgt in self._ef(vid, 'own'):
                    if _vattr(self.graph.vs[tgt], 'label') == NodeLabel.FUNCTION.value:
                        funcs.append(tgt)
                if funcs:
                    class_to_funcs[vid] = funcs

            for anno_vid, (parent_label, parent_vid) in anno_to_parent.items():
                anno_name = _vattr(self.graph.vs[anno_vid], 'name', '')
                # 匹配 a:AnnotationName
                for asink in annotation_sinks:
                    target_anno = asink[2:]  # strip 'a:'
                    if anno_name != target_anno:
                        continue
                    if parent_label == NodeLabel.FUNCTION.value:
                        # 方法级别注解：直接处理该 function 的 return 节点
                        func_vid = parent_vid
                        self._collect_annotation_return_sinks(
                            func_vid, asink, results
                        )
                    elif parent_label == NodeLabel.CLASS.value:
                        # 类级别注解：只传播到有 HTTP mapping 注解的方法。
                        # private 方法或非 controller 方法不应作为 HTTP response sink。
                        _http_mapping_annos = frozenset({
                            'GetMapping', 'PostMapping', 'PutMapping',
                            'DeleteMapping', 'PatchMapping', 'RequestMapping',
                        })
                        for func_vid in class_to_funcs.get(parent_vid, []):
                            has_mapping = False
                            for fe in self._edge_out(func_vid, "own"):
                                cn = _vattr(self.graph.vs[fe.target], 'name', '')
                                cl = _vattr(self.graph.vs[fe.target], 'label', '')
                                if cl == NodeLabel.ANNOTATION.value and cn in _http_mapping_annos:
                                    has_mapping = True
                                    break
                            if not has_mapping:
                                continue
                            self._collect_annotation_return_sinks(
                                func_vid, asink, results
                            )
                    break  # 每个 annotation 只匹配一次

            # r: 前缀：匹配所有 function 的 return 节点
            if return_sinks:
                for vid in self._nlbl.get(NodeLabel.RETURN.value, []):
                    # 只处理有 function-return scope own 边的 return 节点
                    has_func_scope = any(
                        _vattr(e, 'scope') == 'function-return' and _vattr(self.graph.vs[e.source], 'label') == NodeLabel.FUNCTION.value
                        for e in self._edge_in(vid, "own")
                    )
                    if not has_func_scope:
                        continue
                    ret_arg_vids = [
                        e.target for e in self._edge_out(v.index, "ast")
                        if _vattr(e, 'role') == 'value'
                    ]
                    results.append({
                        'vid': v.index,
                        'name': 'r:',
                        'lineno': _vattr(v, 'lineno', 0),
                        'file_path': _vattr(v, 'file_path', '') or _vattr(v, 'path', ''),
                        'type': 'return',
                        'arg_vids': ret_arg_vids,
                    })
        logger.debug("find_sinks found %d sink node(s)", len(results))
        return results

    _JSON_CT_PATTERNS = frozenset({
        'APPLICATION_JSON_VALUE', 'APPLICATION_JSON',
        'application/json', '"application/json"',
    })

    def _collect_annotation_return_sinks(self, func_vid: int, sink_name: str,
                                          results: list[dict]) -> None:
        """Collect return nodes of a function as annotation-driven sinks.

        Walks func → own(function-return) → return → ast[value] to build
        sink entries with the return expression as the controllable arg.

        For XSS-related sinks (a:ResponseBody), checks if the function declares
        a JSON content type (produces=application/json) and skips if so —
        JSON responses are not interpreted as HTML by browsers.
        """
        # @ResponseBody 默认通过 Jackson 序列化为 JSON（application/json），
        # 浏览器不会将 JSON 解析为 HTML，XSS 不成立。
        # 只有当方法显式声明 text/html Content-Type 时才 unsafe。
        is_json_ct = True
        for fe in self._edge_out(func_vid, "own"):
            child_name = _vattr(self.graph.vs[fe.target], 'name', '')
            for html_pat in ('TEXT_HTML_VALUE', 'text/html', '"text/html"'):
                if html_pat in child_name:
                    is_json_ct = False
                    break
            if not is_json_ct:
                break

        for fe in self._edge_out(func_vid, "own"):
            if _vattr(fe, 'scope') != 'function-return':
                continue
            ret_vid = fe.target
            ret_label = _vattr(self.graph.vs[ret_vid], 'label', '')
            if ret_label != NodeLabel.RETURN.value:
                continue
            ret_arg_vids = [
                e.target for e in self._edge_out(ret_vid, "ast")
                if _vattr(e, 'role') == 'value'
            ]
            results.append({
                'vid': ret_vid,
                'name': sink_name,
                'lineno': _vattr(self.graph.vs[ret_vid], 'lineno', 0),
                'file_path': (
                    _vattr(self.graph.vs[ret_vid], 'file_path', '')
                    or _vattr(self.graph.vs[ret_vid], 'path', '')
                ),
                'type': 'annotation-return',
                'func_vid': func_vid,
                'arg_vids': ret_arg_vids,
                'json_safe': is_json_ct,
            })

    # --- Controllability backtracking (core) ------------------------------

    def _arg_sanitized_inside_callee(self, arg_vid: int) -> bool:
        """Fix 26: the argument's owning call invokes a user-defined function
        whose body re-assigns a same-named variable with a repair function
        (e.g. html::category($catid,$page) doing $page = intval($page)).
        In that case the callee never uses the raw argument value, so the
        call-site argument is sanitized regardless of where it came from.
        Graph shape (probe /tmp/t_pc_probe): call --use--> function;
        function --own--> assign(name=arg name) --ast--> [lhs var, rhs call
        to an _is_repair_function callee]."""
        sv = self.graph.vs[arg_vid]
        a_name = _vattr(sv, "name", "")
        if not a_name:
            return False
        # owning call: ast parent that is a call node
        call_vid = None
        for pe in self._edge_in(arg_vid, "ast"):
            pv = self.graph.vs[pe.source]
            if _vattr(pv, "type", "") in ("call", "method_call", "static_call"):
                call_vid = pe.source
                break
        if call_vid is None:
            return False
        a_file = _vattr(sv, "file_path", "") or _vattr(sv, "path", "")
        # callee function definition via use edge
        fn_vids = [e.target for e in self.graph.es.select(
            _source=call_vid, label="use")
            if _vattr(self.graph.vs[e.target], "label") == "function"]
        # PHP normalizer often binds $obj->method() use edges to a
        # same-NAMED function in the caller's own file (phpcms probe:
        # $this->html->category(...) → create_html.php::category, while the
        # sanitizing definition lives in html.class.php).  Widen to all
        # same-name function nodes, mirroring the Rule 3a2 same-name lookup.
        if fn_vids:
            fname = _vattr(self.graph.vs[fn_vids[0]], "name", "")
            if fname:
                seen = set(fn_vids)
                # Fix 51h: one-shot (name → function vids) index instead of
                # a whole-graph vs.select per call — 8023 sinks × N args
                # after 51d's deeper pb recursion made this the hot path.
                _fn_idx = getattr(self, "_fname_fn_index", None)
                if _fn_idx is None:
                    _fn_idx = {}
                    try:
                        for fv in self.graph.vs.select(label=NodeLabel.FUNCTION.value):
                            _nm = _vattr(fv, "name", "")
                            if _nm:
                                _fn_idx.setdefault(_nm, []).append(fv.index)
                    except Exception:
                        pass
                    self._fname_fn_index = _fn_idx
                for _fvid2 in _fn_idx.get(fname, ()):
                    if _fvid2 not in seen:
                        seen.add(_fvid2)
                        fn_vids.append(_fvid2)
        for fvid in fn_vids:
            # walk the callee's own subtree for a sanitizing re-assign
            own_ids = [e.target for e in self.graph.es.select(
                _source=fvid, label="own")]
            for oid in own_ids:
                ov = self.graph.vs[oid]
                if _vattr(ov, "type", "") != "assign":
                    continue
                if (_vattr(ov, "name", "") or "") != a_name:
                    continue
                kids = [e.target for e in self.graph.es.select(
                    _source=oid, label="ast")]
                for k in kids:
                    kv = self.graph.vs[k]
                    if _vattr(kv, "type", "") in ("call", "method_call"):
                        callee = self._resolve_callee_name(k) or ""
                        base = callee.rsplit(".", 1)[-1]
                        if base and self._is_repair_function(base):
                            return True
        return False

    # Fix 129 (CVE-2026-111217 perf): bounded-resource semantics for the PB
    # cluster.  _SIG_WINDOW caps how much call-path context disambiguates
    # decision-cache keys (see _parameters_back_impl); _PB_WORK_BUDGET caps
    # total parameters_back invocations PER SINK (reset by the scanner's
    # sink loop) so pathological interprocedural enumeration degrades to
    # code=3 (inconclusive) instead of stalling the scan for hours.
    _SIG_WINDOW = 6
    # 500k: normal osticket sinks measure 1-111 invocations (Fix 129
    # telemetry, task 6675); pfSense's full 20-31 min scans imply no sink
    # above ~90k, so 500k keeps a 5x margin over the worst known-good sink
    # while capping pathological enumeration at ~3-4 min.
    _PB_WORK_BUDGET = 500_000

    def parameters_back(self, start_vid: int, context_vid: int | None = None,
                        max_depth: int = 50) -> AnalysisResult:
        """Public entry — runs the BFS impl, then applies Fix 20b two-pass
        redirect resolution."""
        # Fix 129: deterministic per-sink work budget (invocation count, not
        # wall-clock — reproducible across runs).  Trips only on pathological
        # enumeration (normal sinks: first 1000 osticket sinks averaged well
        # under 0.1 s / tens of thousands of invocations each).
        _wc = getattr(self, "_pb_work_count", 0) + 1
        self._pb_work_count = _wc
        if _wc > GraphAnalyzer._PB_WORK_BUDGET:
            if not getattr(self, "_pb_budget_tripped", False):
                self._pb_budget_tripped = True
                _tv = self.graph.vs[start_vid]
                logger.warning(
                    "[GRAPH] [FIX129] pb work budget tripped after %d "
                    "invocations (node %s:%s '%s') — remaining recursion "
                    "for this sink returns code=3",
                    _wc, _vattr(_tv, "file_path", "") or _vattr(_tv, "path", ""),
                    _vattr(_tv, "lineno", 0), _vattr(_tv, "name", ""))
            return AnalysisResult(
                code=3,
                reason="pb work budget exhausted (Fix 129)",
                chain=[{"step": "work_budget", "vid": start_vid, "code": 3}],
                path=[start_vid])
        # Fix 53-perf (v2): hard frame cap at the PUBLIC ENTRY.  The 52k/52s
        # internal caps can be bypassed when other call sites (analyze_function_return
        # at 4893, Rule 4c passthrough, etc.) recurse through this entry with
        # their own budgets — osticket still hit 1000+ frames.  A single
        # counter here bounds the whole mutual-recursion cluster.
        _pd = getattr(self, "_pb_frame_depth", 0)
        if _pd >= 24:
            return AnalysisResult(
                code=3,
                reason="pb frame-depth cap (Fix 53-perf v2)",
                chain=[{"step": "frame_cap", "vid": start_vid, "code": 3}],
                path=[start_vid])
        self._pb_frame_depth = _pd + 1
        try:
            return self._parameters_back_entry(start_vid, context_vid, max_depth)
        finally:
            self._pb_frame_depth = _pd

    def _155_branch_arg_arms(self, vid: int, depth: int = 0) -> list[int]:
        """Fix 155f (CVE-2026-61649): value arms of a ternary/conditional node.

        Returns the iftrue/iffalse/value ast children (nested branches
        recursed, depth-capped 3) — the data the conditional's evaluation
        actually yields.  A non-branch vid returns [vid] unchanged, so
        call-site bridges can pass any actual through this expander.
        """
        if _vattr(self.graph.vs[vid], "label", "") != NodeLabel.BRANCH.value:
            return [vid]
        if depth > 3:
            return []
        out: list[int] = []
        for role in (AstRole.IFTRUE.value, AstRole.IFFALSE.value,
                     AstRole.VALUE.value):
            for e in self._edge_out(vid, "ast"):
                if _vattr(e, "role", "") != role:
                    continue
                tgt = e.target
                if _vattr(self.graph.vs[tgt], "label", "") \
                        == NodeLabel.BRANCH.value:
                    out.extend(self._155_branch_arg_arms(tgt, depth + 1))
                else:
                    out.append(tgt)
        return out

    def _parameters_back_entry(self, start_vid: int, context_vid: int | None,
                               max_depth: int) -> AnalysisResult:
        # Fix 109 (CVE-2026-126482): call-site bridges (Fix 83/52t) bind a
        # callee param to the caller's arg TOP node — which may itself be a
        # sanitizing type cast (osticket scp/plugins.php:14:
        # getInstance((int)$_REQUEST['xid']) -> getInfoForPath -> @include
        # class.plugin.php:324 was reported as request-controlled RFI).
        # The mid-walk _TYPE_CAST_SAFE checks never see the START node, so
        # the walk pierced the cast to its operand. A walk that starts at a
        # safe cast must be sanitized, full stop: (int)/(float)/(bool)
        # destroy string content; there is no taint on the far side.
        _sv109 = self.graph.vs[start_vid]
        if (_vattr(_sv109, "type", "") == "type_cast"
                and _vattr(_sv109, "name", "") in _TYPE_CAST_SAFE):
            return self._cached(
                "pb_cast_start:%s" % start_vid,
                AnalysisResult(
                    code=2,
                    reason=("start node is a sanitizing type cast "
                            "(%s)" % _vattr(_sv109, "name", "")),
                    chain=[{"step": "cast_start", "vid": start_vid,
                            "name": _vattr(_sv109, "name", ""), "code": 2}],
                    path=[start_vid],
                    expr_lineno=_vattr(_sv109, "lineno", 0)))
        # Fix 191d (CVE-2025-67325): same for the START node being a PHP
        # arithmetic binary operator — the mid-walk check below never sees
        # the start node, and the walk would pierce ``$a + 1`` to $a.
        # Fix 191d2: only when the result is provably numeric (array union
        # keeps its element taint).
        if (self.language == "php"
                and _vattr(_sv109, "label", "") == NodeLabel.OPERATOR.value
                and _vattr(_sv109, "type", "") == "binary_op"
                and _vattr(_sv109, "name", "") in _PHP_ARITH_BINARY_OPS
                and self._php_arith_yields_number(start_vid)):
            return self._cached(
                "pb_arith_start:%s" % start_vid,
                AnalysisResult(
                    code=2,
                    reason=("start node is an arithmetic operator "
                            "(%s) — the result is a number"
                            % _vattr(_sv109, "name", "")),
                    chain=[{"step": "arith_start", "vid": start_vid,
                            "name": _vattr(_sv109, "name", ""), "code": 2}],
                    path=[start_vid],
                    expr_lineno=_vattr(_sv109, "lineno", 0)))
        # Fix 26: argument sanitized inside the callee (param re-assigned
        # Fix 26: argument sanitized inside the callee (param re-assigned
        # with a repair function in the function body) — no need to trace.
        # Fix 51e: memoize the (expensive, whole-graph vs.select) verdict
        # per start_vid — nested pb recursion re-enters this check for the
        # same arg on every frame (51d removed the concat-safe short-circuit
        # that previously pruned most of these recursions).
        try:
            _asc_cache = getattr(self, "_arg_sanitized_cache", None)
            if _asc_cache is None:
                _asc_cache = self._arg_sanitized_cache = {}
            _asc = _asc_cache.get(start_vid)
            if _asc is None:
                _asc = self._arg_sanitized_inside_callee(start_vid)
                _asc_cache[start_vid] = _asc
            if _asc:
                return self._cached(
                    "pb_sanitized_callee:%s" % start_vid,
                    AnalysisResult(
                        code=2,
                        reason="argument sanitized inside callee (repair re-assign)",
                        chain=[{"step": "callee_sanitize", "vid": start_vid,
                                "name": _vattr(self.graph.vs[start_vid], "name", ""),
                                "code": 2}],
                        path=[start_vid],
                        expr_lineno=_vattr(self.graph.vs[start_vid], "lineno", 0)))
        except Exception:
            pass
        self._redirect_pin_ctx = bool(self._start_is_redirect_sink(start_vid))
        self._redirect_pin_vids = set()
        self._redirect_pin_blocked = set()

        # Fix 21a: negated safe-predicate predecessor guard (CouchCMS
        # whitelist form). Checked once up-front at the sink: an if-branch
        # BEFORE the sink in the same function whose negated predicate
        # (!in_array($v, <const whitelist>) or !safe_pred($v)) terminates
        # means reaching the sink proves the predicate TRUE — the argument
        # variable is whitelist-constrained, not attacker-controlled.
        # Probed against the path-variables of the sink expression itself;
        # BFS path-variable names are discovered per-node below via the
        # cheap identifier probe instead (avoids name mismatch param vs
        # caller var).
        _sv = self.graph.vs[start_vid]
        if (int(_vattr(_sv, "lineno", 0) or 0) > 0
                and not getattr(self, "_f21a_guard_cache", None)):
            self._f21a_guard_cache = {}
        _f21a_guard_cache = getattr(self, "_f21a_guard_cache", None)

        # Fix 23: fixed-host URL guard for curl_setopt(CURLOPT_URL, ...).
        # When the URL argument traces back to a concat whose leftmost leaf
        # is a string literal containing a complete scheme://host prefix,
        # attacker-controlled taint can only reach the query component —
        # the request destination host is pinned by the literal, so this is
        # not server-side request forgery.  (xoops protector stopforumspam
        # client: "http://www.stopforumspam.com/api?" . $query.)
        # A literal of just "http://" does NOT qualify — the host chars must
        # appear inside the same literal, otherwise the host itself is the
        # tainted part (true SSRF stays reported).
        # Fix 48q: the Fix-23 guard's 5-level dfg walk is O(subgraph) per
        # entry and ran on EVERY pb call; Fix 47 concat descent multiplied pb
        # calls ~20x, making it 92% of pb cost on large corpora (phpIPAM
        # timeout).  The guard can only fire for entries whose neighborhood
        # reaches a curl_setopt call, so precompute that vid set ONCE by
        # walking outward from every curl_setopt call (mirroring the guard's
        # own ast-parent + bidirectional-dfg exploration).  Entries outside
        # the set skip the guard entirely (equivalent: they can never satisfy
        # it); entries inside run it with per-vid memoization.
        _f23 = False
        if self.language == "php":
            _rel = getattr(self, "_f23_relevant_vids", None)
            if _rel is None:
                _rel = self._f23_relevant_vids = self._precompute_f23_relevant()
            if start_vid in _rel:
                _f23_cache = getattr(self, "_f23_vid_cache", None)
                if _f23_cache is None:
                    _f23_cache = self._f23_vid_cache = {}
                if start_vid in _f23_cache:
                    _f23 = _f23_cache[start_vid]
                else:
                    _f23 = self._fixed_host_url_guard(start_vid)
                    _f23_cache[start_vid] = _f23
        self._f23_guard_cache = _f23

        r1 = self._parameters_back_impl(start_vid, context_vid=context_vid,
                                        max_depth=max_depth)
        # Fix 28: urlencoded output guard (XSS echo context).  When the
        # tainted variable's defining assign wraps EVERY tainted operand
        # in urlencode()/rawurlencode() (output charset: alnum -_.~% —
        # no quotes, angle brackets, spaces), the echoed value cannot
        # escape an HTML attribute or inject markup (browsers do not
        # URL-decode before protocol parsing, so `%6A%61va...` stays
        # inert).  osticket dynamic-form.inc.php:7
        # `?id=" . urlencode($_REQUEST['id'])` echoed into action=.
        if self.language == "php" and r1.code == 1:
            _ue_reason = self._urlencoded_output_guard(start_vid, r1)
            if _ue_reason:
                return AnalysisResult(
                    code=-1,
                    reason=_ue_reason,
                    chain=[{"step": "urlencoded_output_guard",
                            "vid": start_vid, "code": -1}],
                    path=list(r1.path), expr_lineno=_vattr(
                        self.graph.vs[start_vid], "lineno", 0))
        pinned_seen = getattr(self, "_redirect_pin_vids", set())
        # Fix 21a: negated safe-predicate predecessor guard (CouchCMS
        # whitelist form).  The superglobal member feeding this path is
        # guarded by a terminating !pred() branch earlier in the same
        # function, so reaching the sink proves pred()==true —
        # whitelist-constrained, not attacker-controlled.
        # Fix 23: fixed-host CURLOPT_URL — pin verdict before BFS verdict.
        if self.language == "php" and r1.code == 1 and getattr(
                self, "_f23_guard_cache", False):
            return AnalysisResult(
                code=-1,
                reason="fixed host URL: taint reaches only the query "
                       "component of a literal scheme://host target",
                chain=[{"step": "fixed_host_url_guard",
                        "vid": start_vid, "code": -1}],
                path=list(r1.path), expr_lineno=_vattr(
                    self.graph.vs[start_vid], "lineno", 0))
        _sv = self.graph.vs[start_vid]
        if self.language == "php" and r1.code == 1 and not getattr(
                self, "_pb_excluded_names", None):
            _guard_reason = self._negated_whitelist_guard_for_result(
                r1, sink_vid=start_vid, context_vid=context_vid)
            if _guard_reason:
                return AnalysisResult(
                    code=-1,
                    reason=_guard_reason,
                    chain=[{"step": "negated_whitelist_guard",
                            "vid": start_vid, "code": -1}],
                    path=list(r1.path), expr_lineno=_vattr(_sv, "lineno", 0))
        # Fix 21d: filesystem existence whitelist (getsimple theme-edit
        # form).  `if ($_GET[t] && is_dir(PREFIX . $_GET[t])) { $v =
        # $_GET[t]; } echo $v;` — the guard constrains the assigned value
        # to a REAL directory/file name under a constant prefix, so the
        # echo reflects a server-controlled name, not attacker input.
        if self.language == "php" and r1.code == 1:
            _ex_reason = self._existence_whitelist_guard_for_result(r1)
            if _ex_reason:
                return AnalysisResult(
                    code=-1,
                    reason=_ex_reason,
                    chain=[{"step": "existence_whitelist_guard",
                            "vid": start_vid, "code": -1}],
                    path=list(r1.path), expr_lineno=_vattr(_sv, "lineno", 0))
        # Fix 21f: XXE disabled by libxml_disable_entity_loader() (getsimple
        # api.php:19).  When a call to libxml_disable_entity_loader() precedes
        # an XML-parsing sink (simplexml_load_string/file, DOMDocument load,
        # xml_parse) earlier in the same file, external entity expansion is
        # off — the parsed content cannot dereference attacker file:// or
        # http:// entities, so the sink result is not an XXE vector.
        if self.language == "php" and r1.code == 1:
            _xxe_sink = None
            if (_vattr(_sv, "label") == NodeLabel.OPERATOR.value
                    and _vattr(_sv, "name", "") in self._XXE_SINK_FUNCS):
                _xxe_sink = start_vid
            else:
                # scanner typically enters parameters_back at the sink's
                # ARG node — find an XML-parse call this node feeds as an
                # ast argument (api.php:29 enters at '$_POST[data]').
                for pe in self._edge_in(start_vid, "ast"):
                    if _vattr(pe, "role", "") != "arg":
                        continue
                    pv = self.graph.vs[pe.source]
                    if (_vattr(pv, "label") == NodeLabel.OPERATOR.value
                            and _vattr(pv, "name", "") in self._XXE_SINK_FUNCS):
                        _xxe_sink = pe.source
                        break
            if _xxe_sink is not None and self._xxe_disabled_before(_xxe_sink):
                return AnalysisResult(
                    code=-1,
                    reason="xxe disabled: libxml_disable_entity_loader() "
                           "precedes XML sink in same file",
                    chain=[{"step": "xxe_disabled_guard",
                            "vid": start_vid, "code": -1}],
                    path=list(r1.path), expr_lineno=_vattr(_sv, "lineno", 0))

        # Fix 21h-2: dead code after unconditional die/exit (imcat
        # userc.php).  A bare die()/exit() top-level statement before the
        # sink's statement makes the sink unreachable — any superglobal
        # taint flowing to it is vacuous.
        if self.language == "php" and r1.code == 1:
            if self._unconditional_terminate_before(start_vid):
                return AnalysisResult(
                    code=-1,
                    reason="dead code: unconditional die/exit precedes "
                           "this statement in the same scope",
                    chain=[{"step": "unconditional_terminate_guard",
                            "vid": start_vid, "code": -1}],
                    path=list(r1.path), expr_lineno=_vattr(_sv, "lineno", 0))

        # Fix 21h-3: constructor property-write whitelist guard (osTicket
        # $report->end).  The sink reads $obj->prop on a `new`-created
        # object whose constructor whitelists the stored value via
        # array_key_exists/in_array — the read cannot yield attacker
        # content.  Also probe path nodes feeding this sink (scanner may
        # enter at a superglobal member arg instead of the property read).
        if self.language == "php" and r1.code == 1:
            if self._ctor_property_whitelist_guard(start_vid):
                return AnalysisResult(
                    code=-1,
                    reason="constructor whitelist guard constrains this "
                           "property's stored value",
                    chain=[{"step": "ctor_property_guard",
                            "vid": start_vid, "code": -1}],
                    path=list(r1.path), expr_lineno=_vattr(_sv, "lineno", 0))
            # Fix 21h-3c: the scanner may enter at the object VARIABLE
            # (sink arg extraction picks the base identifier of
            # `$obj->prop`), not the property node itself.  Run the same
            # guard on every property read reached via a member edge from
            # this variable (dashboard.inc.php:178 entry shape).
            # Fix 21h-3d: scanner may enter AT the sink operator itself
            # (echo L178 vid 211620 — PB-EXIT log evidence).  Run the ctor
            # guard on every ast-arg child of the sink call/echo.
            if (_vattr(_sv, "label") == NodeLabel.OPERATOR.value
                    and _vattr(_sv, "type", "") in _CALL_TYPES | {"echo"}):
                for _se in self.graph.es.select(
                        _source=start_vid, label="ast"):
                    if _vattr(_se, "role", "") != "arg":
                        continue
                    if self._ctor_property_whitelist_guard(_se.target):
                        return AnalysisResult(
                            code=-1,
                            reason="constructor whitelist guard constrains "
                                   "this property's stored value",
                            chain=[{"step": "ctor_property_guard",
                                    "vid": _se.target, "code": -1}],
                            path=list(r1.path),
                            expr_lineno=_vattr(_sv, "lineno", 0))
            for _me in self._edge_out(start_vid, "member"):
                if self._ctor_property_whitelist_guard(_me.target):
                    return AnalysisResult(
                        code=-1,
                        reason="constructor whitelist guard constrains this "
                               "property's stored value",
                        chain=[{"step": "ctor_property_guard",
                                "vid": _me.target, "code": -1}],
                        path=list(r1.path),
                        expr_lineno=_vattr(_sv, "lineno", 0))
            for _pe in self._edge_in(start_vid, "ast"):
                if _vattr(_pe, "role", "") != "arg":
                    continue
                _pv = self.graph.vs[_pe.source]
                if (_vattr(_pv, "label") == NodeLabel.OPERATOR.value
                        and _vattr(_pv, "type", "") in _CALL_TYPES):
                    continue
                if self._ctor_property_whitelist_guard(_pe.source):
                    return AnalysisResult(
                        code=-1,
                        reason="constructor whitelist guard constrains this "
                               "property's stored value",
                        chain=[{"step": "ctor_property_guard",
                                "vid": _pe.source, "code": -1}],
                        path=list(r1.path),
                        expr_lineno=_vattr(_sv, "lineno", 0))
            # Fix 21h-3b: entry IS a new-call arg (scanner's actual entry
            # for `new C($_POST[...], ...)` sites) — param i is stored via
            # a whitelist ternary, so taint through this arg is constrained.
            if self._new_arg_constrained_by_ctor(start_vid):
                return AnalysisResult(
                    code=-1,
                    reason="constructor parameter is whitelist-constrained "
                           "before storage",
                    chain=[{"step": "ctor_param_guard",
                            "vid": start_vid, "code": -1}],
                    path=list(r1.path), expr_lineno=_vattr(_sv, "lineno", 0))

        if not (self._redirect_pin_ctx and r1.code == 1 and pinned_seen):
            return r1
        # Pass 2: block pinned concats, see if a fully-controlled path survives
        self._redirect_pin_blocked = set(pinned_seen)
        try:
            # Invalidate pass-1 cache entries so pass 2 re-traverses
            for k in [k for k, v in self._decision_cache.items()
                      if getattr(v, "_redirect_pinned_seen", False)]:
                self._decision_cache.pop(k, None)
            self._decision_cache.pop((start_vid, context_vid), None)
            r2 = self._parameters_back_impl(
                start_vid, context_vid=context_vid, max_depth=max_depth)
        finally:
            self._redirect_pin_blocked = set()
        if r2 is not None and r2.code == 1:
            return r2
        return AnalysisResult(
            code=-1,
            reason="redirect target pinned to site-internal path by constant prefix",
            chain=[{"step": "redirect_pinned",
                    "vids": sorted(pinned_seen), "code": -1}],
            path=list(r1.path), expr_lineno=r1.expr_lineno)

    # -- Fix 21d: filesystem existence whitelist -----------------------------

    _FS_EXISTENCE_FUNCS = frozenset({"is_dir", "is_file", "file_exists"})

    def _ast_children_role(self, vid: int, role: str) -> list[int]:
        """Ast out-edges of vid with the given role."""
        out = []
        for e in self._edge_out(vid, "ast"):
            if (e["role"] or "") == role:
                out.append(e.target)
        return out

    def _subtree_contains_superglobal_member(
            self, root_vid: int, sg_name: str, prop_name: str,
            max_depth: int = 14) -> bool:
        """Does the subtree rooted at root_vid read <sg_name>[prop_name]?"""
        stack = [(root_vid, 0)]
        while stack:
            vid, depth = stack.pop()
            if depth > max_depth:
                continue
            v = self.graph.vs[vid]
            if (v["label"] == NodeLabel.IDENTIFIER.value
                    and _vattr(v, "name", "") == prop_name
                    and _vattr(v, "type", "") == "property"):
                for e in self._edge_in(vid, "member"):
                    src = self.graph.vs[e.source]
                    if (_vattr(src, "label", "") == NodeLabel.IDENTIFIER.value
                            and _vattr(src, "name", "") == sg_name):
                        return True
            for e in self._edge_out(vid, "ast"):
                stack.append((e.target, depth + 1))
        return False

    def _existence_whitelist_guard_for_result(self, result: AnalysisResult) -> str | None:
        """Fix 21d post-check: walk the result path; for a superglobal
        member read whose value was assigned inside a branch whose
        condition ran a filesystem existence check (is_dir/is_file/
        file_exists) over a path CONTAINING that same member, the
        assigned value is constrained to real filesystem entries under
        the checked prefix → reflect it = reflect a server-controlled
        name.  Returns a reason string when guarded, None otherwise.
        """
        if not result.path:
            return None
        for idx, pvid in enumerate(result.path):
            if not isinstance(pvid, int) or pvid >= self.graph.vcount():
                continue
            pv = self.graph.vs[pvid]
            if (_vattr(pv, "label", "") != NodeLabel.IDENTIFIER.value
                    or _vattr(pv, "type", "") != "property"):
                continue
            prop_name = _vattr(pv, "name", "")
            # superglobal owner of this property read
            sg_name = None
            for e in self._edge_in(pvid, "member"):
                src = self.graph.vs[e.source]
                n = _vattr(src, "name", "")
                if n.startswith("$") and n.upper() in (
                        "$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_SERVER"):
                    sg_name = n
                    break
            if sg_name is None:
                continue
            # climb ast to the assign op that wrote this value, then own
            # to the guarding branch
            cur = pvid
            assign_vid = None
            for _ in range(8):
                ups = [e.source for e in self._edge_in(cur, "ast")]
                if not ups:
                    break
                cur = ups[0]
                cv = self.graph.vs[cur]
                if (_vattr(cv, "label", "") == NodeLabel.OPERATOR.value
                        and _vattr(cv, "type", "") == "assign"):
                    assign_vid = cur
                    break
            if assign_vid is None:
                continue
            guarded = False
            for own_src in self._edge_in(assign_vid, "own"):
                bv = self.graph.vs[own_src.source]
                if _vattr(bv, "label", "") != NodeLabel.BRANCH.value:
                    continue
                for cond_vid in self._ast_children_role(own_src.source, "condition"):
                    # every call in the condition subtree
                    stack = [(cond_vid, 0)]
                    while stack:
                        cvid, depth = stack.pop()
                        if depth > 12:
                            continue
                        cv = self.graph.vs[cvid]
                        if (_vattr(cv, "label", "") == NodeLabel.OPERATOR.value
                                and _vattr(cv, "type", "") == "call"):
                            callees = self._ast_children_role(cvid, "callee")
                            cname = _vattr(self.graph.vs[callees[0]], "name", "") if callees else ""
                            if cname in self._FS_EXISTENCE_FUNCS:
                                for ae in self._ast_children_role(cvid, "arg"):
                                    if self._subtree_contains_superglobal_member(
                                            ae, sg_name, prop_name):
                                        guarded = True
                                        break
                            if guarded:
                                break
                        for e in self._edge_out(cvid, "ast"):
                            stack.append((e.target, depth + 1))
                    if guarded:
                        break
                if guarded:
                    break
            if guarded:
                return (f"existence whitelist: '{sg_name}[{prop_name}]' value "
                        f"constrained by filesystem check before assignment")
        return None

    # Fix 21f: XML parsers whose external-entity exposure is neutralized
    # by a preceding libxml_disable_entity_loader() call.
    _XXE_SINK_FUNCS: frozenset[str] = frozenset({
        "simplexml_load_string", "simplexml_load_file",
        "domdocument_load", "domdocument_loadxml", "domdocument::load",
        "domdocument::loadxml", "load", "loadxml", "loadxmlhtml",
        "xml_parse", "xml_parse_into_struct",
    })

    def _xxe_disabled_before(self, sink_vid: int) -> bool:
        """Fix 21f: libxml_disable_entity_loader() precedes an XML sink.

        Scans call nodes in the SAME FILE as the sink for
        libxml_disable_entity_loader on a strictly earlier line.  The
        libxml disable call is process-global once executed, so any
        earlier straight-line execution in the file suffices (getsimple
        api.php calls it at L19 before every request dispatch).
        """
        sv = self.graph.vs[sink_vid]
        s_file = _vattr(sv, "file_path", "") or _vattr(sv, "path", "")
        if not s_file:
            return False
        try:
            s_lineno = int(_vattr(sv, "lineno", 0) or 0)
        except (TypeError, ValueError):
            return False
        if s_lineno <= 0:
            return False
        for vid in range(self.graph.vcount()):
            v = self.graph.vs[vid]
            if _vattr(v, "label") != NodeLabel.OPERATOR.value:
                continue
            if _vattr(v, "name", "") != "libxml_disable_entity_loader":
                continue
            v_file = _vattr(v, "file_path", "") or _vattr(v, "path", "")
            if v_file != s_file:
                continue
            try:
                v_lineno = int(_vattr(v, "lineno", 0) or 0)
            except (TypeError, ValueError):
                continue
            if 0 < v_lineno < s_lineno:
                return True
        return False

    def _negated_whitelist_guard_for_result(self, result: AnalysisResult,
                                            sink_vid: int | None = None,
                                            context_vid: int | None = None) -> str | None:
        """Fix 21a post-check: walk the result path; for each tainted var
        name, ask whether a terminating negated whitelist guard on that
        name precedes the sink in the sink's function.  Returns a reason
        string when guarded, None otherwise.

        *sink_vid* is the actual sink node whose lineno orders the guard
        check.  The path often starts at nodes created BEFORE the guard
        (e.g. `$in` assigned at L31, guard at L35, sink echo at L43) —
        ordering each probe against the probe node itself would reject
        the very guard that protects the sink (Fix 21e: getsimple
        api.php).  Falls back to path[0] when sink_vid is unavailable.
        """
        start_vid = sink_vid
        if start_vid is None:
            start_vid = result.path[0] if result.path else None
        if start_vid is None:
            return None
        sink_lineno = int(_vattr(self.graph.vs[start_vid], "lineno", 0) or 0) or None
        seen_names = set()
        for pvid in result.path:
            if not isinstance(pvid, int) or pvid >= self.graph.vcount():
                continue
            pv = self.graph.vs[pvid]
            pname = _vattr(pv, "name", "")
            if (pname and pname.startswith("$")
                    and _vattr(pv, "label", "") == NodeLabel.IDENTIFIER.value):
                seen_names.add(pname)
        # also the member key form ($sResourceType guards $_GET['Type'] via
        # the caller-side variable; sink-side param names differ from
        # caller-side guarded names, so probe every $name on the path)
        for pname in seen_names:
            for probe_vid in result.path:
                if not isinstance(probe_vid, int) or probe_vid >= self.graph.vcount():
                    continue
                # sink_lineno only applies within the sink's OWN file: the
                # sink (basexml.php:57) can legitimately sit BEFORE a guard
                # living in another file (connector.php:61) of the same
                # call path — order each cross-file probe by its own
                # lineno (Fix 21e CouchCMS regression).
                probe_lineno = sink_lineno
                if probe_lineno is not None:
                    pv_file = _vattr(self.graph.vs[probe_vid], "file_path", "") \
                        or _vattr(self.graph.vs[probe_vid], "path", "")
                    sink_file = _vattr(self.graph.vs[start_vid], "file_path", "") \
                        or _vattr(self.graph.vs[start_vid], "path", "")
                    if pv_file != sink_file:
                        probe_lineno = None
                if self._negated_whitelist_guard_before(
                        probe_vid, pname, sink_lineno=probe_lineno):
                    # Fix 141c (CVE-2026-111216): a terminating guard on
                    # ONE path variable whitelists only THAT variable's
                    # content.  When the sink arg has another source path
                    # that avoids *pname* entirely, the veto is unsound
                    # (pfSense gwlb.inc: $gwifip — a sibling array member
                    # validated by !is_ipaddrv6() — must not sanitize the
                    # tainted ['monitor'] member flowing through the same
                    # array object).  Re-trace with *pname* excluded: a
                    # surviving controllable verdict means the guard does
                    # not constrain the sink's content, so no veto.
                    _f141c_cache = getattr(self, "_f141c_retrace_cache", None)
                    if _f141c_cache is None:
                        _f141c_cache = self._f141c_retrace_cache = {}
                    _f141c_key = (start_vid, context_vid, pname)
                    if _f141c_key in _f141c_cache:
                        if _f141c_cache[_f141c_key]:
                            continue
                        return (f"whitelist guard: '{pname}' constrained by "
                                f"terminating negated predicate before sink")
                    _excl_prev = getattr(self, "_pb_excluded_names", None)
                    self._pb_excluded_names = {pname}
                    try:
                        _r2 = self.parameters_back(
                            start_vid, context_vid=context_vid)
                    finally:
                        if _excl_prev is None:
                            self.__dict__.pop("_pb_excluded_names", None)
                        else:
                            self._pb_excluded_names = _excl_prev
                    _f141c_lift = bool(
                        _r2 is not None and getattr(
                            _r2, "is_controllable", False))
                    _f141c_cache[_f141c_key] = _f141c_lift
                    if _f141c_lift:
                        continue
                    return (f"whitelist guard: '{pname}' constrained by "
                            f"terminating negated predicate before sink")
        return None

    def _parameters_back_impl(self, start_vid: int, context_vid: int | None = None,
                              max_depth: int = 50) -> AnalysisResult:
        """BFS backward along dfg edges to determine controllability.

        Classification per upstream node:
        1. Superglobal source (``$_GET`` etc.) → code=1
        2. Repair function in chain → code=2
        3. Constant / literal → skip (not controllable)
        4. Function call → delegate to analyze_function_return
        5. Ordinary identifier → continue BFS
        6. Max depth / no more upstream → code=3
        """
        cache_key = (start_vid, context_vid)
        # Fix 83 (CVE-2026-32613): verdicts computed under an active AFR
        # call-site binding depend on WHICH call's args the params resolve
        # to — the same (vid, ctx) can be clean under one call site and
        # tainted under another.  Fold a binding-frame signature (call vid
        # per frame, innermost-last) into the cache key so nested traces
        # never share verdicts across call sites.
        _ab83 = getattr(self, "_afr_bindings", None)
        if _ab83:
            # Fix 129 (CVE-2026-111217 perf): context-sensitivity window.
            # Fix 124's corpus-wide return-value binding made the AFR
            # mutual recursion enumerate distinct interprocedural paths —
            # with the FULL binding-stack signature in the key, every path
            # prefix is a fresh cache key and shared subproblems are
            # recomputed combinatorially (osticket: one sink region ran
            # >90 min without finishing).  Only the innermost
            # _SIG_WINDOW binding frames now disambiguate the key; verdicts
            # for chains deeper than the window fall back to pre-Fix-83
            # context-insensitive sharing for the ancient frames (bindings
            # themselves stay active — only the cache key truncates).
            cache_key = (start_vid, context_vid,
                         tuple(_f83.get("__sig__", ()) for _f83 in _ab83[-GraphAnalyzer._SIG_WINDOW:]))
        _pb_excl = getattr(self, "_pb_excluded_names", None)
        if _pb_excl:
            # Fix 141c (CVE-2026-111216): whitelist-guard soundness
            # re-traces exclude one variable name; their verdicts must
            # never collide with normal-trace cache entries.
            cache_key = cache_key + (tuple(sorted(_pb_excl)),)
        if getattr(self, "_upload_dst_arg_depth", 0) > 0:
            # Fix 191c (CVE-2025-67325): a verdict computed inside an upload
            # DESTINATION-path walk can rest on $_FILES[...]['name'] being a
            # source; it must neither leak into normal-context traces (where
            # 'name' is a non-source) nor be pre-empted by a normal-context
            # entry cached earlier for the same (vid, ctx).
            cache_key = cache_key + ("__upload_dst__",)
        if cache_key in self._decision_cache:
            return self._decision_cache[cache_key]

        sv = self.graph.vs[start_vid]
        sname = _vattr(sv, "name", "")

        # 三元/条件节点的值来自 iftrue/iffalse 值分支，条件本身不进入结果。
        # 任一元可控即可判为可控；避免从 branch 节点直接走 BFS 无入边而空转。
        if _vattr(sv, "label", "") == NodeLabel.BRANCH.value:
            _arms = self._155_branch_arg_arms(start_vid)
            if _arms:
                _branch_fallback = None
                for _arm in _arms:
                    _arm_res = self.parameters_back(
                        _arm, context_vid=context_vid, max_depth=max_depth - 1)
                    if _arm_res is not None and _arm_res.is_controllable:
                        _arm_res.path = [start_vid] + (_arm_res.path or [])
                        return self._cached(cache_key, _arm_res)
                    if (_arm_res is not None and _branch_fallback is None
                            and not _arm_res.is_uncontrollable):
                        _branch_fallback = _arm_res
                if _branch_fallback is not None:
                    return self._cached(cache_key, _branch_fallback)
                return self._cached(cache_key, AnalysisResult(
                    code=3,
                    reason=f"branch '{sname}' has no controllable value arm",
                    chain=[{"step": "branch_arms", "vid": start_vid,
                            "name": sname, "code": 3}],
                    path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))

        # Fix 224b: negative-proof fallback — a resolved-pt call whose pt
        # args all trace clean proves the return is clean.  Initialized HERE
        # (not with the BFS fallbacks below) because the start-node
        # passthrough block records it before those inits execute.
        clean_call_fallback: AnalysisResult | None = None

        # Pre-check: if start node is a call to a safe function, return not controllable.
        # This catches cases where sink arg is a method_call like $field->show($input)
        # where show() is a user-defined sanitizer (marked safe by function_summary).
        if (_vattr(sv, "label") == NodeLabel.OPERATOR.value and
                _vattr(sv, "type", "") in _CALL_TYPES):
            start_lang = _vattr(sv, "language", "")
            for ue in self._edge_out(start_vid, "use"):
                tgt = self.graph.vs[ue.target]
                if _vattr(tgt, "label") != NodeLabel.FUNCTION.value:
                    continue
                tgt_lang = _vattr(tgt, "language", "")
                if tgt_lang and tgt_lang != self.language:
                    continue
                if not tgt_lang and start_lang and start_lang != self.language:
                    continue
                tgt_taint = _vattr(tgt, "taint_type", "")
                if not tgt_lang:
                    tgt_file = _vattr(tgt, "file_path", "") or _vattr(tgt, "path", "")
                    if not tgt_file:
                        # Fix 52z-12 (CVE-2026-110185): language-less,
                        # file-less STUB nodes still carry enrich-time
                        # passthrough knowledge (e.g. builtin trim, tp=[0]).
                        # The old hard continue skipped them, so the 52z-10
                        # start-point passthrough mapping never ran for
                        # stub-bound builtins and the chain mis-reported
                        # "unresolved method 'trim'".  Fall through ONLY for
                        # annotated passthrough stubs; unannotated stubs keep
                        # being skipped (cross-language guard intact).
                        _stub_tp = (_vattr(tgt, "taint_passthrough", [])
                                    or _vattr(tgt, "func_summary_pt", []))
                        _stub_taint = (tgt_taint
                                       or _vattr(tgt, "func_summary_type", ""))
                        if not (_stub_taint == "passthrough" and _stub_tp):
                            continue
                tgt_summary = _vattr(tgt, "func_summary_type", "")
                if tgt_taint == "safe" or tgt_summary == "safe":
                    # Fix 199b (CVE-2026-7873 / GT CVE-2026-10561): under the
                    # python bare-name fan-out a safe use target vetoes only
                    # when every real same-named def is safe (Fix 97
                    # unanimity); otherwise keep walking the use targets.
                    if (self.language == "python"
                            and not self._py_safe_veto_unanimous(start_vid)):
                        continue
                    return self._cached(cache_key, AnalysisResult(
                        code=-1,
                        reason=f"safe function '{_vattr(tgt, 'name', '')}' at sink arg",
                        chain=[{"step": "safe_func_precheck", "vid": start_vid,
                                "name": _vattr(tgt, "name", ""), "code": -1}],
                        path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))
                # Fix 52z-10 (CVE-2026-110185): start node is a call whose
                # callee is a builtin/annotated PASSTHROUGH (e.g. PHP trim —
                # KNOWLEDGE passthrough=[0]; Utility::getFilePath(trim($x))).
                # The generic BFS below never re-enters Rule 4c for the START
                # node, so the chain dead-ends in a loop back to the LHS
                # identifier and reports the wrong verdict.  The return value
                # of a passthrough call IS its mapped argument — recurse on
                # the positional args first.
                _pt_idx = (_vattr(tgt, "taint_passthrough", [])
                           or _vattr(tgt, "func_summary_pt", []))
                _pt_taint = tgt_taint or tgt_summary
                if _pt_taint == "passthrough" and _pt_idx:
                    _args_by_idx: dict[int, int] = {}
                    _ai_seq = 0
                    for _ae in self._edge_out(start_vid, "ast"):
                        if _vattr(_ae, "role", "") != "arg":
                            continue
                        # Fix 224b: arg position is 'arg_index' on PHP edges
                        # ('index' is empty there — the old int() crashed to 0
                        # and every arg collapsed onto index 0); sequential
                        # fallback when neither attr carries a position.
                        _ai52 = _vattr(_ae, "arg_index", "")
                        if _ai52 in (None, ""):
                            _ai52 = _vattr(_ae, "index", "")
                        try:
                            _ai52 = int(_ai52)
                        except (TypeError, ValueError):
                            _ai52 = _ai_seq
                        _ai_seq += 1
                        _args_by_idx[_ai52] = _ae.target
                    _pt52z_seen = 0
                    _pt52z_clean = True
                    _pt52z_unmapped = False
                    for _pi in _pt_idx:
                        if _pi == "all":
                            # Fix 93c: 无界元数透传 — 递归全部实参。
                            _pt52z_unmapped = True
                            for _tv in _args_by_idx.values():
                                _sub = self.parameters_back(
                                    _tv, context_vid=context_vid,
                                    max_depth=max_depth - 1)
                                if _sub is not None and _sub.is_controllable:
                                    _sub.path = [start_vid] + (_sub.path or [])
                                    return self._cached(cache_key, _sub)
                            continue
                        if isinstance(_pi, bool):
                            continue
                        if isinstance(_pi, int) and _pi in _args_by_idx:
                            _sub = self.parameters_back(
                                _args_by_idx[_pi], context_vid=context_vid,
                                max_depth=max_depth - 1)
                            if _sub is not None and _sub.is_controllable:
                                _sub.path = [start_vid] + (_sub.path or [])
                                return self._cached(cache_key, _sub)
                            _pt52z_seen += 1
                            if _sub is None or _sub.code not in (-1, 2):
                                _pt52z_clean = False
                        else:
                            _pt52z_unmapped = True
                    # Fix 224b: negative proof for START-node call shapes
                    # (`echo config_get_path(...)`): every pt arg exists and
                    # traced clean → the return is clean.  Plain calls only
                    # (receiver channel unmodeled here); source-summary
                    # callees must keep flowing (125c/72h stored-taint
                    # read-back is a real TP channel).
                    if (not _pt52z_unmapped
                            and _pt52z_seen
                            and _pt52z_clean
                            and clean_call_fallback is None
                            and _vattr(sv, "type", "") == "call"
                            and _pt_taint not in ("source", "source:user")):
                        clean_call_fallback = AnalysisResult(
                            code=-1,
                            reason=(f"call '{_vattr(tgt, 'name', '')}' return "
                                    f"derives only from clean pt args"),
                            chain=[{"step": "pt_clean_call", "vid": start_vid,
                                    "name": _vattr(tgt, "name", ""), "code": -1}],
                            path=[start_vid],
                            expr_lineno=_vattr(sv, "lineno", 0))
                break

        # Pre-check: branch constraint on start node
        if _vattr(sv, "label") == NodeLabel.IDENTIFIER.value and sname:
            branch_chain = self.get_branch_chain(start_vid)
            if branch_chain:
                # Check ALL branches in the chain, not just innermost/outermost.
                # A variable can be protected by a parent branch even if the
                # innermost branch doesn't constrain it.
                for branch_vid in branch_chain:
                    if self.check_branch_constraint(branch_vid, sname):
                        return self._cached(cache_key, AnalysisResult(
                            code=-1,
                            reason=f"branch constraint on '{sname}' in "
                                   f"{_vattr(self.graph.vs[branch_vid], 'type', '')} "
                                   f"('{_vattr(self.graph.vs[branch_vid], 'condition', '')}')",
                            chain=[{"step": "branch_constraint", "vid": branch_vid,
                                    "name": sname, "code": -1}],
                            path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))

        # Post-guard check: scan ALL branches in the same function for
        # guard functions (url_has_allowed_host_and_scheme, is_safe_url,
        # etc.) that reference this variable.  This catches patterns like:
        #   url = form.cleaned_data["url"]      # tainted
        #   if not url_has_allowed_host_and_scheme(url, ...):
        #       url = safe_default
        #   redirect(url)                       # guarded, but outside if
        if (_vattr(sv, "label") == NodeLabel.IDENTIFIER.value and sname
                and self.language in ("python", "php")):
            if self._has_function_level_guard(start_vid, sname):
                return self._cached(cache_key, AnalysisResult(
                    code=-1,
                    reason=f"post-guard: '{sname}' validated by guard function",
                    chain=[{"step": "post_guard", "vid": start_vid,
                            "name": sname, "code": -1}],
                    path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))

        # Quick checks on start node itself
        # $_SERVER as a whole is not a source — only specific keys are.
        # Specific keys are detected via the member-chain walk below, where
        # _SERVER_UNCONTROLLED_KEYS filters out server-config fields.
        if sname != "$_SERVER" and self._is_source_variable(sname):
            # Source-level guard check: before reporting a superglobal as
            # the taint source, verify it isn't guarded by a function-level
            # preg_match or type validation. This catches patterns like:
            #   if (preg_match('/^[a-z_]*$/', $_GET['page'])) {
            #       $x = load($_GET['page']);
            #   }
            #   echo $x;  ← $x derives from $_GET['page'], which is guarded
            # The guard fires even though $x itself is not in any branch.
            if self.language in ("python", "php"):
                # Extract the member key for superglobals (e.g. 'page' from $_GET['page'])
                _guard_name = sname
                _member_key = _vattr(sv, "member_key", "") or _vattr(sv, "name2", "")
                if not _member_key:
                    # PHP subscripts are member edges ($_POST --member--> key
                    # property node), not node attributes.
                    _member_key = self._extract_member_key(sv)
                if _member_key:
                    _guard_name = _member_key
                if self._has_function_level_guard(start_vid, _guard_name):
                    return self._cached(cache_key, AnalysisResult(
                        code=-1,
                        reason=f"source '{sname}' guarded by function-level validation",
                        chain=[{"step": "source_guard", "vid": start_vid,
                                "name": sname, "code": -1}],
                        path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))
            # If this node was sanitized by a safe-function reassignment,
            # its taint_type was changed from 'source' to 'safe' by enrich_taint.
            if _vattr(sv, "taint_type", "") == "safe":
                return self._cached(cache_key, AnalysisResult(
                    code=-1,
                    reason=f"superglobal '{sname}' sanitized by safe-function reassignment",
                    chain=[{"step": "sanitized_source", "vid": start_vid,
                            "name": sname, "code": -1}],
                    path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))
            # BRANCH nodes (if/ternary/while/etc.) have their condition text
            # as 'name'. Don't treat the condition text as a source variable —
            # the condition controls execution, its value doesn't flow to sink.
            if _vattr(sv, "label", "") != NodeLabel.BRANCH.value:
                return self._cached(cache_key, AnalysisResult(
                    code=1, reason=f"'{sname}' is a superglobal",
                    chain=[{"step": "source", "vid": start_vid, "name": sname, "code": 1}],
                    path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))

        # Fix 50-8: TS/TSX member_expression 基座判定。
        # TS normalizer 把 toolCall.command 压成 name='command' 的 identifier
        # (full_text 保留全名),并建 ast[operand] → 基座 identifier 的边。
        # Vue/React props(file-scoped source 标注)打在基座上 — pb 到达
        # member 节点时沿 operand 边查基座 taint_type。
        if _vattr(sv, "label") == NodeLabel.IDENTIFIER.value and \
                _vattr(sv, "raw_type", "") == "member_expression":
            for _oe in self._edge_out(start_vid, "ast"):
                if _vattr(_oe, "role", "") != "operand":
                    continue
                _bv = self.graph.vs[_oe.target]
                if _vattr(_bv, "label") == NodeLabel.IDENTIFIER.value and \
                        _vattr(_bv, "taint_type", "") == "source":
                    return self._cached(cache_key, AnalysisResult(
                        code=1,
                        reason=f"annotated source variable '{_vattr(_bv, 'name', '')}' via member base (file-scoped props)",
                        chain=[{"step": "source", "vid": _oe.target,
                                "name": _vattr(_bv, "name", ""), "code": 1},
                               {"step": "member", "vid": start_vid,
                                "name": sname, "code": 1}],
                        path=[start_vid, _oe.target],
                        expr_lineno=_vattr(sv, "lineno", 0)))

        # Quick check: field/property full_text (e.g., "process.argv" for node named "argv")
        if _vattr(sv, "label") == NodeLabel.IDENTIFIER.value:
            stype = _vattr(sv, "type", "")
            if stype in ("field", "property"):
                full_text = _vattr(sv, "full_text", "")
                if full_text and full_text != sname and self._is_source_variable(
                        full_text,
                        _vattr(sv, "file_path", "") or _vattr(sv, "path", "")):
                    if self._is_superglobal_member_blocked(start_vid):
                        pass
                    else:
                        # Guard check for property full_text superglobal source
                        if self.language in ("python", "php"):
                            _gname = sname.strip("'\"")
                            if self._has_function_level_guard(start_vid, _gname):
                                return self._cached(cache_key, AnalysisResult(
                                    code=-1,
                                    reason=f"source '{full_text}' guarded by function-level validation",
                                    chain=[{"step": "source_guard", "vid": start_vid,
                                            "name": full_text, "code": -1}],
                                    path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))
                        return self._cached(cache_key, AnalysisResult(
                            code=1, reason=f"'{full_text}' is a superglobal (via member '{sname}')",
                            chain=[{"step": "source", "vid": start_vid, "name": full_text, "code": 1}],
                            path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))

        if _vattr(sv, "label") == NodeLabel.CONST.value:
            # Ruby string interpolation: a const string with DFG edges from
            # interpolated variables (e.g. userInput → dfg → "User: #{userInput}").
            # Continue BFS through these incoming DFG edges instead of returning constant.
            has_dfg_in = False
            for e in self._edge_in(start_vid, "dfg"):
                has_dfg_in = True
                break
            if not has_dfg_in:
                return self._cached(cache_key, AnalysisResult(
                    code=-1, reason=f"'{sname}' is a constant",
                    chain=[{"step": "const", "vid": start_vid, "name": sname, "code": -1}],
                    path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))

        # Check member access on start node: $_GET['cmd'] / $obj->prop
        # Supports nested chains: $_FILES['uploaded']['tmp_name']
        if _vattr(sv, "type") in ("field", "property"):
            # If this property is nested inside a safe function call's
            # AST subtree (e.g. echo checkbox(..., $_COOKIE["x"], ...)),
            # it is sanitized — skip the member-chain source check.
            if self._is_inside_safe_call_ast(start_vid):
                return self._cached(cache_key, AnalysisResult(
                    code=-1, reason="member access inside safe function call",
                    chain=[{"step": "safe_call_member", "vid": start_vid,
                            "name": sname, "code": -1}],
                    path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))
            # Quick reject: if this member key itself is a known non-source key
            # of a superglobal (e.g., tmp_name for $_FILES), don't waste BFS cycles.
            # The parent variable may trace back to the superglobal via DFG, but
            # this specific member access returns a server-generated value.
            # Fix 106: tmp_name inside a file-content reader's path arg is an
            # uploaded-file source — fall through instead of rejecting.
            if sname in self._files_non_source_members() and not (
                    sname == "tmp_name" and self._file_read_arg_depth > 0):
                return self._cached(cache_key, AnalysisResult(
                    code=-1,
                    reason=f"member key '{sname}' is a non-source property (server-generated)",
                    chain=[{"step": "non_source_member", "vid": start_vid,
                            "name": sname, "code": -1}],
                    path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))
            # Fix 106: positive verdict for the tmp_name chain a file-content
            # reader's path arg addresses (uploaded-file content source).
            _uf106 = self._uploaded_file_tmp_name_source(start_vid)
            if _uf106:
                return self._cached(cache_key, AnalysisResult(
                    code=1,
                    reason=(f"uploaded file path '{_uf106}' — file content "
                            f"is attacker-controlled"),
                    chain=[{"step": "uploaded_file_source", "vid": start_vid,
                            "name": _uf106, "code": 1}],
                    path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))
            cur_member = start_vid
            chain_names_start: list[str] = [sname]
            for _ in range(10):
                member_edges = list(self._edge_in(cur_member, "member"))
                if not member_edges:
                    break
                obj_vid = member_edges[0].source
                obj_v = self.graph.vs[obj_vid]
                obj_name = _vattr(obj_v, "name", "")
                obj_label = _vattr(obj_v, "label", "")
                obj_type = _vattr(obj_v, "type", "")
                if obj_name and obj_name != chain_names_start[-1]:
                    chain_names_start.append(obj_name)
                if self._is_source_variable(obj_name):
                    # $_SERVER has mixed controllability — skip server-config keys
                    # $_FILES has mixed controllability — skip non-source sub-keys
                    # Use the generalized _is_superglobal_member_blocked which
                    # properly walks the member chain and checks all keys.
                    if self._is_superglobal_member_blocked(start_vid):
                        return self._cached(cache_key, AnalysisResult(
                            code=-1,
                            reason=f"superglobal member blocked (non-source key)",
                            chain=[{"step": "non_source_member", "vid": start_vid,
                                    "name": sname, "code": -1}],
                            path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))
                    elif self._is_subscript_key_of_non_superglobal(obj_vid):
                        # Superglobal (e.g., $_GET['format']) appears as an
                        # array-offset subscript of a non-superglobal variable
                        # (e.g., $export_formats[$_GET['format']]). It selects
                        # a predefined value, so it is NOT a direct data source.
                        pass
                    else:
                        # If this node was sanitized by a safe-function
                        # reassignment, its taint_type was changed from
                        # 'source' to 'safe' by enrich_taint.
                        if _vattr(obj_v, "taint_type", "") == "safe":
                            pass
                        # Function-level guard: the superglobal member may be
                        # validated by a whitelist guard (is_version,
                        # preg_match, ...) in an enclosing branch.  Without
                        # this check the member-access path bypassed the
                        # source-level guard entirely.
                        elif self.language in ("python", "php"):
                            _gname = (self._extract_member_key(obj_vid)
                                      or obj_name).strip("'\"")
                            if self._has_function_level_guard(start_vid, _gname):
                                return self._cached(cache_key, AnalysisResult(
                                    code=-1,
                                    reason=f"source '{obj_name}[{_gname}]' guarded by function-level validation",
                                    chain=[{"step": "source_guard", "vid": obj_vid,
                                            "name": obj_name, "code": -1}],
                                    path=[start_vid, obj_vid],
                                    expr_lineno=_vattr(obj_v, "lineno", 0)))
                            # Interprocedural path-traversal jail (Fix 19b):
                            # caller file probed this member with strpos('../')
                            # + die. Values flowing on cannot traverse out.
                            if self._has_path_jail_guard(obj_vid, _gname):
                                return self._cached(cache_key, AnalysisResult(
                                    code=-1,
                                    reason=(f"source '{obj_name}[{_gname}]' jailed by "
                                            f"path-traversal blacklist guard (strpos+die)"),
                                    chain=[{"step": "path_jail", "vid": obj_vid,
                                            "name": obj_name, "code": -1}],
                                    path=[start_vid, obj_vid],
                                    expr_lineno=_vattr(obj_v, "lineno", 0)))
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=f"superglobal '{obj_name}' via member access",
                                chain=[{"step": "member_source", "vid": obj_vid,
                                        "name": obj_name, "code": 1}],
                                path=[start_vid, obj_vid],
                                expr_lineno=_vattr(obj_v, "lineno", 0)))
                        else:
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=f"superglobal '{obj_name}' via member access",
                                chain=[{"step": "member_source", "vid": obj_vid,
                                        "name": obj_name, "code": 1}],
                                path=[start_vid, obj_vid],
                                expr_lineno=_vattr(obj_v, "lineno", 0)))
                if obj_label == NodeLabel.IDENTIFIER.value and obj_type in ("field", "property"):
                    cur_member = obj_vid
                else:
                    break

            # Fix 42: cross-file property store→load chaining.
            #
            # PHP plugin architecture (Support Genix CVE-2026-110895 shape):
            # the parent class file assigns a request-sourced value to an
            # instance property —
            #     class Apbd_Wps_APIBase {          // APIBase.php
            #         function LoadPayload() {
            #             self::$payload_obj = json_decode($_POST['payload'], true);
            #             $this->payload = &self::$payload_obj;   // WRITE
            #     } }
            # and a DIFFERENT file reads it —
            #     class ApbdWpsAPI_Ticket extends Apbd_Wps_APIBase {  // Ticket.php
            #         function grid() {
            #             $x = $this->payload['sort_by'][0]['prop'];   // READ
            #     } }
            #
            # The graph builder creates separate property nodes per file and
            # the dfg builder deliberately skips self/this member edges
            # (field-insensitivity FPs), so the store in APIBase.php has no
            # out-edge and the load in Ticket.php has no dfg in-edge — the
            # taint chain is severed at the file boundary.
            #
            # Fallback: when the member-chain walk above terminated without
            # finding a source, look for same-name property WRITE nodes
            # (assign lhs) in other files whose class is in an extends
            # relationship with the reader's class (either direction), and
            # trace the stored value with _trace_dfg_direct (bounded, no
            # recursion into parameters_back).
            if _vattr(sv, "type") in ("field", "property"):
                _r42 = self._cross_file_property_source(start_vid, sname)
                if _r42 is not None:
                    return self._cached(cache_key, _r42)
                # Fix 43: stored-XSS DB table bridge.  Property reads on
                # DB row objects ($h->nama where $h came from
                # db->get('t')->result()) trace to nothing (the DB is
                # outside the graph).  Bridge to db->insert('t', $data)
                # sites whose data array has the SAME key stored from a
                # superglobal.
                _r43 = self._db_table_bridge_source(start_vid, sname)
                if _r43 is not None:
                    return self._cached(cache_key, _r43)

        if _vattr(sv, "label") == NodeLabel.OPERATOR.value \
                and _vattr(sv, "type") in _CALL_TYPES:
            callee = self._qualify_callee(start_vid, self._resolve_callee_name(start_vid))
            # Fix 169e (CVE-2024-44065): framework request-source accessor
            # call.  See _framework_source_callee for why the registry hit
            # is invisible to the member-chain lookup at a call operator.
            if callee and self._framework_source_callee(callee):
                return self._cached(cache_key, AnalysisResult(
                    code=1, reason=f"framework source member '{callee}' (Fix 169e)",
                    chain=[{"step": "framework_source_member", "vid": start_vid,
                            "name": callee, "code": 1}],
                    path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))
            if callee and self._is_repair_function(callee):
                return self._cached(cache_key, AnalysisResult(
                    code=2, reason=f"calls repair '{callee}'",
                    chain=[{"step": "repair", "vid": start_vid, "name": callee, "code": 2}],
                    path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))
            # Format-string sanitizers: sprintf('%d', ...) with a constant
            # numeric-only format destroys string payload — result is clean.
            # %s/%f formats pass taint through — fall through to normal tracing.
            if callee and callee in _FORMAT_STRING_SANITIZERS:
                fmt_const = self._format_string_arg0(start_vid)
                if fmt_const is not None and not re.search(
                        r'''%s''' % (chr(39)) if False else r"%[-+ 0#]*[.]?\d*[sfeEgGu]", fmt_const):
                    return self._cached(cache_key, AnalysisResult(
                        code=2,
                        reason=f"format-string sanitizer '{callee}({fmt_const!r})' — numeric-only format",
                        chain=[{"step": "format_sanitizer", "vid": start_vid,
                                "name": callee, "code": 2}],
                        path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))

        # Start-node passthrough: when the starting arg itself is a call
        # operator annotated as passthrough (by enrich_taint), its arguments
        # flow into it via ast[arg] edges (not dfg).  Recursively trace each
        # passthrough-marked argument to find controllable sources.
        if _vattr(sv, "label") == NodeLabel.OPERATOR.value \
                and _vattr(sv, "type") in _CALL_TYPES:
            node_taint = _vattr(sv, "taint_type", "")
            if node_taint == "passthrough":
                tp = _vattr(sv, "taint_passthrough", [])
                pt_indices: set[int] = set(
                    int(i) for i in tp if isinstance(i, int)
                )
                # Fix 93c: 'all' = 无界元数透传（str.format）——每个实参
                # 都流入返回值，不做索引过滤。
                pt_all = "all" in tp
                if pt_indices or pt_all:
                    arg_counter = 0
                    for ae in self.graph.es.select(
                        _source=start_vid, label="ast"
                    ):
                        if _vattr(ae, "role") != "arg":
                            continue
                        idx = _vattr(ae, "index")
                        actual_idx = int(idx) if idx else arg_counter
                        if actual_idx in pt_indices or pt_all:
                            r = self.parameters_back(
                                ae.target,
                                max_depth=max_depth - 1,
                                context_vid=context_vid,
                            )
                            if r is not None and r.is_controllable:
                                return self._cached(cache_key, r)
                        arg_counter += 1

        # BFS backward along dfg edges
        visited: set[int] = {start_vid}
        queue: deque[tuple[int, int, list[int]]] = deque()
        queue.append((start_vid, 0, [start_vid]))
        # Fix 48g: concat operand identifiers hang off the binary_op chain via
        # ast edges only (no dfg), so a pure-dfg BFS never reaches them.  Seed
        # the queue with the ast leaf operands of any binary_op '.' on the
        # start path — mirrors Fix 47's concat-chain semantics (linear string
        # concatenation is not nested structure).
        def _concat_ast_leaves(vid: int, depth: int = 0, out=None, seen=None) -> list[int]:
            if out is None:
                out, seen = [], set()
            if vid in seen or depth > 24:
                return out
            seen.add(vid)
            v = self.graph.vs[vid]
            if (_vattr(v, "label", "") == "operator"
                    and _vattr(v, "type", "") == "binary_op"
                    and _vattr(v, "name", "") == "."):
                for _le in self._edge_out(vid, "ast"):
                    if _vattr(_le, "role", "") in ("left", "right", "arg"):
                        _t = _le.target
                        _tv = self.graph.vs[_t]
                        if (_vattr(_tv, "label", "") == "operator"
                                and _vattr(_tv, "type", "") == "binary_op"):
                            _concat_ast_leaves(_t, depth + 1, out, seen)
                        elif _vattr(_tv, "label", "") != "const":
                            out.append(_t)
            return out
        for _leaf in _concat_ast_leaves(start_vid):
            if _leaf not in visited:
                visited.add(_leaf)
                queue.append((_leaf, 1, [start_vid, _leaf]))
        # Fix 48h: a call sink's concat ARG is reachable via dfg (call <- dfg -
        # concat), but the concat's variable operands are only reachable via
        # ast.  When the BFS pops a concat node, splice its ast leaves into
        # the frontier (same linear-chain semantics as Fix 47/48g).
        _spliced_concat_leaves: set[int] = set()

        # Pre-check: if start_vid itself is a property in a member chain,
        # walk the chain to find a source variable (e.g., $_FILES['uploaded']['tmp_name'])
        start_label = _vattr(sv, "label", "")
        start_type = _vattr(sv, "type", "")
        if start_label == NodeLabel.IDENTIFIER.value and start_type in ("field", "property"):
            # Quick reject: if this member key itself is a known non-source key
            # of a superglobal (e.g., tmp_name for $_FILES), don't waste BFS cycles.
            # The parent variable may trace back to the superglobal via DFG, but
            # this specific member access returns a server-generated value.
            # Fix 106: tmp_name inside a file-content reader's path arg is an
            # uploaded-file source — fall through instead of rejecting.
            if sname in self._files_non_source_members() and not (
                    sname == "tmp_name" and self._file_read_arg_depth > 0):
                return self._cached(cache_key, AnalysisResult(
                    code=-1,
                    reason=f"member key '{sname}' is a non-source property (server-generated)",
                    chain=[{"step": "non_source_member", "vid": start_vid,
                            "name": sname, "code": -1}],
                    path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))
            # Fix 106: positive verdict for the tmp_name chain a file-content
            # reader's path arg addresses (uploaded-file content source).
            _uf106 = self._uploaded_file_tmp_name_source(start_vid)
            if _uf106:
                return self._cached(cache_key, AnalysisResult(
                    code=1,
                    reason=(f"uploaded file path '{_uf106}' — file content "
                            f"is attacker-controlled"),
                    chain=[{"step": "uploaded_file_source", "vid": start_vid,
                            "name": _uf106, "code": 1}],
                    path=[start_vid], expr_lineno=_vattr(sv, "lineno", 0)))
            cur_member = start_vid
            chain_names_pre: list[str] = [sname]
            for _ in range(10):
                member_edges = list(self._edge_in(cur_member, "member"))
                if not member_edges:
                    break
                obj_vid = member_edges[0].source
                obj_v = self.graph.vs[obj_vid]
                obj_name = _vattr(obj_v, "name", "")
                obj_label = _vattr(obj_v, "label", "")
                obj_type = _vattr(obj_v, "type", "")
                if obj_name and obj_name != chain_names_pre[-1]:
                    chain_names_pre.append(obj_name)
                if self._is_source_variable(obj_name):
                    # $_SERVER has mixed controllability — skip server-config keys
                    # $_FILES has mixed controllability — skip non-source sub-keys
                    # Check ALL names in the member chain (not just start node),
                    # so that $_FILES['x']['tmp_name'][$n] is correctly rejected:
                    # 'tmp_name' is a non-source member even though $n is not.
                    # Fix 106: but inside a file-content reader's path arg the
                    # tmp_name chain IS an uploaded-file content source.
                    _files_ns = [n for n in chain_names_pre
                                 if n in self._files_non_source_members()]
                    _files_blocked = (obj_name == "$_FILES" and _files_ns)
                    if (_files_blocked and obj_name == "$_FILES"
                            and self._file_read_arg_depth > 0
                            and set(_files_ns) == {"tmp_name"}):
                        _files_blocked = False
                    if (obj_name == "$_SERVER" and any(n in _SERVER_UNCONTROLLED_KEYS for n in chain_names_pre)) \
                            or _files_blocked:
                        pass
                    elif self._is_subscript_key_of_non_superglobal(obj_vid):
                        pass
                    else:
                        # If this node was sanitized by a safe-function
                        # reassignment, its taint_type was changed from
                        # 'source' to 'safe' by enrich_taint.
                        if _vattr(obj_v, "taint_type", "") == "safe":
                            pass
                        # Function-level guard: the superglobal member may be
                        # validated by a whitelist guard (is_version,
                        # preg_match, ...) in an enclosing branch.  Without
                        # this check the member-access path bypassed the
                        # source-level guard entirely.
                        elif self.language in ("python", "php"):
                            _gname = (self._extract_member_key(obj_vid)
                                      or obj_name).strip("'\"")
                            if self._has_function_level_guard(start_vid, _gname):
                                return self._cached(cache_key, AnalysisResult(
                                    code=-1,
                                    reason=f"source '{obj_name}[{_gname}]' guarded by function-level validation",
                                    chain=[{"step": "source_guard", "vid": obj_vid,
                                            "name": obj_name, "code": -1}],
                                    path=[start_vid, obj_vid],
                                    expr_lineno=_vattr(obj_v, "lineno", 0)))
                            # Interprocedural path-traversal jail (Fix 19b):
                            # caller file probed this member with strpos('../')
                            # + die. Values flowing on cannot traverse out.
                            if self._has_path_jail_guard(obj_vid, _gname):
                                return self._cached(cache_key, AnalysisResult(
                                    code=-1,
                                    reason=(f"source '{obj_name}[{_gname}]' jailed by "
                                            f"path-traversal blacklist guard (strpos+die)"),
                                    chain=[{"step": "path_jail", "vid": obj_vid,
                                            "name": obj_name, "code": -1}],
                                    path=[start_vid, obj_vid],
                                    expr_lineno=_vattr(obj_v, "lineno", 0)))
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=f"superglobal '{obj_name}' via member access",
                                chain=[{"step": "member_source", "vid": obj_vid,
                                        "name": obj_name, "code": 1}],
                                path=[start_vid, obj_vid],
                                expr_lineno=_vattr(obj_v, "lineno", 0)))
                        else:
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=f"superglobal '{obj_name}' via member access",
                                chain=[{"step": "member_source", "vid": obj_vid,
                                        "name": obj_name, "code": 1}],
                                path=[start_vid, obj_vid],
                                expr_lineno=_vattr(obj_v, "lineno", 0)))
                if obj_label == NodeLabel.IDENTIFIER.value and obj_type in ("field", "property"):
                    cur_member = obj_vid
                else:
                    break

        # ── Fix 43j: CI view bridge, EARLY (pre-BFS) ──────────────────
        # Same predicate as the exhausted-tail bridge (Fix 43c) but fired
        # BEFORE the 50-hop BFS: a view-file variable with no DFG in-edge
        # can only resolve through the loader bridge, and running the full
        # BFS first costs O(sinks × 50 hops) for a guaranteed dead end.
        if self.language == "php":
            _sfp0 = _vattr(sv, "file_path", "") or _vattr(sv, "path", "")
            if (_sfp0 and "/views/" in _sfp0.replace("\\", "/")
                    and _vattr(sv, "label", "") == NodeLabel.IDENTIFIER.value
                    and _vattr(sv, "type", "") == "variable"
                    and not self._get_dfg_sources(start_vid)
                    and not getattr(self, "_in_view_bridge", False)):
                _v43j = self._ci_view_bridge_source(start_vid, _vattr(sv, "name", ""))
                if _v43j is not None and _v43j.code == 1:
                    return self._cached(cache_key, _v43j)

        # Pre-compute branch chain for the sink arg (start_vid).
        # Branch constraints protect the sink location, not intermediate
        # trace nodes.  A variable assigned before a match/case but used
        # inside a specific case body must be checked against that case
        # constraint, not against the assignment's location.
        sink_branch_chain = self.get_branch_chain(start_vid)
        sink_branch_set: set[int] = set(sink_branch_chain)
        # Fallback: if BFS exhausts but visited a parameter node,
        # treat it as entry point (code=4).  This handles the case where
        # _analyze_parameter_passing creates cross-file arg→param DFG
        # edges (e.g. test file caller → source file parameter), making
        # the parameter appear "defined" even though it's still a function
        # boundary entry.
        param_fallback: AnalysisResult | None = None
        inconclusive_fallback: AnalysisResult | None = None
        # Fix 21b-2: a proven sanitation stop (tt='safe' re-assign) — used
        # as the exhausted-fallback result when no route reaches a source.
        repaired_result: AnalysisResult | None = None
        crossed_function_boundary: bool = False
        # Fix 20b: pin-collection state is owned by the public driver
        # (parameters_back); recursive/impl invocations reuse whatever the
        # driver set.  Only collect pinned concats when the driver armed
        # the redirect context (avoids duplicate _start_is_redirect_sink
        # walks on every recursive call).
        _redirect_ctx = getattr(self, "_redirect_pin_ctx", False)
        if getattr(self, "_redirect_pin_vids", None) is None:
            self._redirect_pin_vids = set()

        while queue:
            cur_vid, depth, path = queue.popleft()
            # Fix 37a: Java this.<field> READ reached during backward trace
            # -- bridge to the constructor/method WRITE points of the same
            # field (field-load propagation).  Only fires for java
            # this.<name> method_call reads with a same-class field decl
            # hub; PHP/JS member chains are handled by the member-access
            # pre-check above.
            if (self.language == "java" and depth < max_depth - 1
                    and _vattr(self.graph.vs[cur_vid], "type", "") in ("method_call", "static_call")):
                # Fix 38: accumulator read (toString/build/...) -- bridge
                # to same-receiver write args (write/append/...).
                _frag = self._java_accum_read_sources(cur_vid)
                for _arg_vid, _wctx in _frag:
                    _fsub = self.parameters_back(_arg_vid, context_vid=_wctx,
                                                 max_depth=max_depth - depth - 1)
                    if _fsub is not None and _fsub.is_controllable:
                        _fsub.path = path + [cur_vid] + (_fsub.path or [])
                        return self._cached(cache_key, _fsub)
                _stores = self._java_field_store_sources(cur_vid)
                for _rhs_vid, _wctx in _stores:
                    _sub = self.parameters_back(_rhs_vid, context_vid=_wctx,
                                                max_depth=max_depth - depth - 1)
                    if _sub is not None and _sub.is_controllable:
                        _sub.path = path + [cur_vid] + (_sub.path or [])
                        return self._cached(cache_key, _sub)
                    # Fix 37a-2: stored value depends on the writer
                    # function's params (e.g. constructor param f in
                    # this.fld = f) -- resolve through the writer's call
                    # sites' actual args.
                    if (_sub is not None and _wctx is not None
                            and (_sub.has_deps
                                 or (_sub.code in (-1, 4)
                                     and "entry parameter" in (_sub.reason or "")))):
                        _dep_names = list(_sub.deps or [])
                        if not _dep_names and "entry parameter" in (_sub.reason or ""):
                            import re as _re37
                            _m37 = _re37.search(r"entry parameter '([^']+)'", _sub.reason or "")
                            if _m37:
                                _dep_names = [_m37.group(1)]
                        _resolved = self._resolve_java_param_deps(_dep_names, _wctx,
                                                                  max_depth - depth - 1)
                        if _resolved is not None:
                            _resolved.path = path + [cur_vid] + (_resolved.path or [])
                            return self._cached(cache_key, _resolved)
                    if _sub is not None and _sub.code == 3:
                        if inconclusive_fallback is None:
                            inconclusive_fallback = _sub
            # Check if cur_vid is an assign LHS identifier whose RHS is a
            # repair/safe function call. If so, taint stops here.
            if (_vattr(self.graph.vs[cur_vid], "label", "") == NodeLabel.IDENTIFIER.value
                    and not self._get_dfg_sources(cur_vid)):
                _rhs = self._find_assign_rhs_call(cur_vid)
                if _rhs is not None:
                    _rhs_callee = self._qualify_callee(
                        _rhs, self._resolve_callee_name(_rhs))
                    if _rhs_callee and self._is_repair_function(_rhs_callee):
                        # Fix 34c: record the sanitation proof and CONTINUE
                        # the BFS instead of returning immediately.  This
                        # stop fires on any identifier whose assignment RHS
                        # is a repair call -- including sub-expressions of a
                        # larger concatenation.  CVE-2026-108970: in
                        # addNewUser, "INSERT ... VALUES('$username',...,
                        # $time, $branch)" concat contains $time=time();
                        # the $time route dead-ended here and returned
                        # safe for the WHOLE concat, hiding the unquoted
                        # $branch route.  Sibling routes must keep tracing;
                        # the proof is only returned if ALL routes end
                        # clean (exhausted fallback, same as Fix 21b-2).
                        if repaired_result is None:
                            repaired_result = AnalysisResult(
                                code=2, reason=f"assign RHS repair '{_rhs_callee}'",
                                chain=[{"step": "repair", "vid": _rhs,
                                        "name": _rhs_callee, "code": 2}],
                                path=path + [_rhs],
                                expr_lineno=_vattr(self.graph.vs[cur_vid], "lineno", 0))
                        continue
                    # Also check if RHS is a safe function call (sanitizer).
                    # When DFG cleanup has removed the safe function's
                    # arg→return edge, the LHS identifier has no DFG sources,
                    # and we can detect the sanitizer here.
                    if self._is_safe_function_call(_rhs):
                        return self._cached(cache_key, AnalysisResult(
                            code=-1, reason=f"assign RHS safe function '{_rhs_callee or _rhs}'",
                            chain=[{"step": "safe_rhs", "vid": _rhs,
                                    "name": _rhs_callee or "", "code": -1}],
                            path=path + [_rhs],
                            expr_lineno=_vattr(self.graph.vs[cur_vid], "lineno", 0)))
                    # Fix 191i (CVE-2025-67325): context-neutralised extractor.
                    # ``enrich_taint`` is svid-blind, so the pathinfo call is
                    # marked taint=safe at graph-enrich time and the DFG
                    # builder drops the call→LHS edge; the LHS identifier
                    # (``$ext``) is left with no upstream at all, which is why
                    # the destination path of the upload sink fell back to the
                    # sibling arithmetic leg.  Inside an upload DESTINATION
                    # walk the extractor is a passthrough of its arg0 (Fix
                    # 191f), so bridge the missing edge explicitly: seed arg0
                    # and let the ordinary walk decide its verdict.
                    if self._is_upload_dst_filename_extractor(_rhs_callee):
                        for _ae191i in self._edge_out(_rhs, "ast"):
                            if _vattr(_ae191i, "role", "") != "arg":
                                continue
                            _ai191i = _vattr(_ae191i, "arg_index", 0)
                            try:
                                _ai191i = int(_ai191i)
                            except (TypeError, ValueError):
                                _ai191i = 0
                            if _ai191i != 0:
                                continue
                            queue.append((_ae191i.target, depth + 1,
                                          path + [_rhs, _ae191i.target]))
                        continue
            # Fix 49d-v3: JS/TS member-chain operator (e.g. operator
            # 'settings.dataset.name') typically has NO dfg in-edges — its
            # value flows from the chain's base identifier.  When the BFS
            # pops such an operator with no dfg upstream, seed the base
            # identifier of the incoming member chain as an equivalent
            # upstream node so the trace continues to the annotated source.
            if not self._get_dfg_sources(cur_vid):
                _cv = self.graph.vs[cur_vid]
                # Fix 76: PHP $this->property LOAD with no dfg upstream —
                # bridge to same-file writer assignments (constructor or
                # method writes $this->prop = rhs).  PHP counterpart of the
                # java Fix 37a field-load propagation.  CVE-2026-41229:
                # froxlor ApiParameter::__construct stores $params into
                # $this->cmd_params; getParam() reads it back — without the
                # bridge every API getParam chain dead-ends at the property
                # read.  Scoped: same file, same property name, $this-rooted
                # read, and the read must not itself be an assign LHS.
                if (self.language == "php"
                        and _vattr(_cv, "label", "") == NodeLabel.IDENTIFIER.value
                        and _vattr(_cv, "type", "") in ("field", "property")):
                    _this_read = any(
                        (_vattr(self.graph.vs[_me.source], "name", "") or "") == "$this"
                        for _me in self._edge_in(cur_vid, "member"))
                    _is_lhs = any(
                        _vattr(_le, "role", "") == "lhs"
                        for _le in self._edge_in(cur_vid, "ast"))
                    if _this_read and not _is_lhs:
                        _reader_cls76 = self._php_enclosing_class_name(cur_vid)
                        for _rhs_vid, _wctx in self._php_property_store_sources(cur_vid):
                            # Fix 76d: when the stored RHS is a formal
                            # parameter of a __construct writer, the generic
                            # parameters_back entry-param resolution binds
                            # `new` sites of EVERY subclass of the writer's
                            # class — but sibling instances never execute the
                            # reader's code (osticket: new
                            # AttachmentChunkedData($f) polluted OneSix
                            # Attachments' $this->meta reads).  Route ctor-
                            # param stores exclusively through the closure-
                            # restricted resolver; when the reader's instance
                            # set has no qualifying `new` site, the store is
                            # untainted FOR THIS READER — no generic fallback.
                            if (_wctx is not None
                                    and self._php_is_ctor_param_store(_rhs_vid, _wctx)):
                                _r76 = self._resolve_php_ctor_param_deps(
                                    _wctx, max(max_depth - depth - 1, 12),
                                    reader_class_name=_reader_cls76)
                                if _r76 is not None and _r76.is_controllable:
                                    _r76.path = (path or []) + [cur_vid] + (_r76.path or [])
                                    return self._cached(cache_key, _r76)
                                continue
                            _sub = self.parameters_back(
                                _rhs_vid, context_vid=_wctx,
                                max_depth=max(max_depth - depth - 1, 12))
                            if _sub is not None and _sub.is_controllable:
                                _sub.path = (path or []) + [cur_vid] + (_sub.path or [])
                                return self._cached(cache_key, _sub)
                            # Fix 76b: the stored value is the writer's own
                            # (constructor) parameter — resolve it through
                            # `new` call sites of the writer class or any
                            # subclass (froxlor: new MysqlServer(...) feeds
                            # ApiParameter::__construct's $params).
                            if (_sub is not None and _wctx is not None
                                    and _sub.code == -1
                                    and "entry parameter" in (_sub.reason or "")):
                                _r76 = self._resolve_php_ctor_param_deps(
                                    _wctx, max(max_depth - depth - 1, 12),
                                    reader_class_name=self._php_enclosing_class_name(cur_vid))
                                if _r76 is not None and _r76.is_controllable:
                                    _r76.path = (path or []) + [cur_vid] + (_r76.path or [])
                                    return self._cached(cache_key, _r76)
                # Fix 50-10: TS member_expression identifier(压平形态,
                # raw_type=member_expression, ast operand → 基座)。
                # 到达此节点且无 dfg 上游时,直接判基座标注(React/Vue
                # file-scoped props 打在基座 identifier 上)。
                if (_vattr(_cv, "label", "") == NodeLabel.IDENTIFIER.value
                        and _vattr(_cv, "raw_type", "") == "member_expression"):
                    for _oe in self._edge_out(cur_vid, "ast"):
                        if _vattr(_oe, "role", "") != "operand":
                            continue
                        _bv = self.graph.vs[_oe.target]
                        if (_vattr(_bv, "label", "") == NodeLabel.IDENTIFIER.value
                                and _vattr(_bv, "taint_type", "") == "source"):
                            _bn = _vattr(_bv, "name", "")
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=f"annotated source variable '{_bn}' via member base (file-scoped props)",
                                chain=[{"step": "annotated_source", "vid": _oe.target,
                                        "name": _bn, "code": 1},
                                       {"step": "member", "vid": cur_vid,
                                        "name": _vattr(_cv, "name", ""), "code": 1}],
                                path=path + [_oe.target],
                                expr_lineno=_vattr(_cv, "lineno", 0)))
                if (_vattr(_cv, "label", "") == NodeLabel.OPERATOR.value
                        and _vattr(_cv, "type", "") in ("method_call", "static_call")
                        and "." in str(_vattr(_cv, "name", ""))):
                    _mc = cur_vid
                    for _ in range(10):
                        _mins = list(self._edge_in(_mc, "member"))
                        if not _mins:
                            break
                        _mc = _mins[0].source
                        _mv = self.graph.vs[_mc]
                        if (_vattr(_mv, "label", "") == NodeLabel.IDENTIFIER.value):
                            # Fix 49d-v4: judge the base right here — the
                            # queue's pop path never applies the up_vid rule
                            # set to seeded nodes.  Annotated file-scoped
                            # source (Vue props) or same-file same-name
                            # annotated twin → controllable.
                            _bn = _vattr(_mv, "name", "")
                            _bt = _vattr(_mv, "taint_type", "")
                            if _bn and _bt != "safe" and (
                                    _bt == "source"
                                    or self._file_scoped_source_named(_mc, _bn)):
                                return self._cached(cache_key, AnalysisResult(
                                    code=1,
                                    reason=f"annotated source variable '{_bn}' (member-chain base, file-scoped)",
                                    chain=[{"step": "annotated_source", "vid": _mc,
                                            "name": _bn, "code": 1}],
                                    path=path + [_mc],
                                    expr_lineno=_vattr(_mv, "lineno", 0)))
                            # Not a source — still enqueue for further dfg
                            # tracing (e.g. base is a local var assigned
                            # from a request somewhere).
                            if _mc not in visited:
                                visited.add(_mc)
                                queue.append((_mc, depth + 1, path + [_mc]))
                            break

            for up_vid in self._get_dfg_sources(cur_vid):
                if up_vid in visited:
                    continue
                # Fix 224b: a call node's dfg in-edges are its return-value
                # derivations — when the callee has a resolved pt summary,
                # only pt-position args (and the receiver) may flow through.
                _pt_keep224 = self._call_pt_keep_set(cur_vid)
                if _pt_keep224 is not None and up_vid not in _pt_keep224:
                    continue
                if up_vid in self._dfg_binding_drop_set(cur_vid):
                    continue
                # Fix 198b (CVE-2026-45744 Termix): never walk the INDEX of a
                # TypeScript `obj[key]` upward (see _ts_subscript_index_vids);
                # weak walker shares the main BFS verdict (Fix 105 discipline).
                if up_vid in self._ts_subscript_index_vids(cur_vid):
                    continue
                # Skip DFG edges marked as branch-safe (pre-processed).
                # (cur_vid) shares a branch scope with the sink.  Cross-scope
                # branch-safe marks should not block BFS traversal — e.g.
                # vid=28 (cmd in if-A) is marked branch-safe, but BFS from
                # vid=38 (cmd in if-B) must still traverse through vid=28
                # to reach the true source (argv).
                if self._is_dfg_branch_safe(up_vid, cur_vid):
                    cur_bc = self.get_branch_chain(cur_vid)
                    # Fix 34e: only trust the intersection when a shared
                    # branch actually has a condition.  Empty-condition
                    # branches (normalizer never filled type/condition --
                    # e.g. register()'s if-blocks in CVE-2026-108970) carry
                    # no constraint evidence; intersecting on their vids
                    # alone silently dropped the cross-function arg->param
                    # route and hid the SQL injection.
                    _shared_bc = set(cur_bc) & sink_branch_set
                    if cur_bc and _shared_bc and any(
                            _vattr(self.graph.vs[_b], 'condition', '')
                            for _b in _shared_bc):
                        continue
                # Fix 141c (CVE-2026-111216): during a whitelist-guard
                # soundness re-trace, identifier reads of the guarded
                # name are opaque — the tributary flowing through that
                # variable is exactly what the guard covers; every OTHER
                # tributary must still be explored.  (pfSense gwlb.inc:
                # `if (!is_ipaddrv6($gwifip)) continue;` whitelists the
                # sibling ['gwifip'] array member — it must not sanitize
                # the tainted ['monitor'] member riding the same array.)
                if _pb_excl and _vattr(
                        self.graph.vs[up_vid], "label", "") == NodeLabel.IDENTIFIER.value \
                        and _vattr(self.graph.vs[up_vid], "name", "") in _pb_excl:
                    continue
                visited.add(up_vid)
                uv = self.graph.vs[up_vid]
                # Safe node — taint propagation stops here
                up_taint = _vattr(uv, "taint_type", "")
                if up_taint == "safe":
                    # Fix 48c/48e/48f/48i: enrich-time safe marks come from
                    # the svid-blind global set (_enrich_repair_calls /
                    # _propagate_safe_taint).  When the sink svid is set, the
                    # per-svid registry is authoritative.  Two node shapes
                    # carry the propagated mark:
                    #   a) the sanitizer CALL node itself — its callee name is
                    #      the registry key (48f);
                    #   b) the assigned LHS identifier — resolve the assigning
                    #      RHS callee (48e).
                    # If the registry knows that function but does not bind it
                    # to this sink's svid, the mark is NOT a sanitizer here:
                    # veto the safe short-circuit entirely (48i) so the node
                    # is processed as an ordinary one and the BFS keeps
                    # expanding its dfg upstream (e.g. $town(def) → trim call
                    # → strip_tags call → $_POST member).
                    _vetoed = False
                    # Fix 52f: a safe-marked CALL nested as an ARGUMENT of
                    # a non-safe outer call must not short-circuit the BFS.
                    # (trim inside Utility::getFilePath — the outer
                    # passthrough returns arg-derived data, so the inner
                    # sanitize does not decide the outer return value.)
                    if (_vetoed is False
                            and _vattr(uv, "label", "") == NodeLabel.OPERATOR.value
                            and _vattr(uv, "type", "") in ("call", "method_call", "static_call")):
                        for _pe in self._edge_in(up_vid, "ast"):
                            if _vattr(_pe, "role", "") != "arg":
                                continue
                            _outer = self.graph.vs[_pe.source]
                            if (_vattr(_outer, "label", "") == NodeLabel.OPERATOR.value
                                    and _vattr(_outer, "type", "") in ("call", "method_call", "static_call")
                                    and _vattr(_outer, "taint_type", "") != "safe"
                                    and _pe.source != up_vid):
                                _vetoed = True
                                break
                    # Fix 52e: an LHS identifier's propagated safe mark is
                    # only meaningful when the assigning RHS ROOT call is
                    # itself a sanitizer (esc_attr-style).  When the RHS
                    # root is a passthrough/unresolved call, the nested
                    # safe call (trim inside Utility::getFilePath) cannot
                    # decide the LHS — drop the short-circuit and keep
                    # tracing (paired with knowledge_bridge Fix 52d).
                    if _vattr(uv, "label", "") == NodeLabel.IDENTIFIER.value:
                        _r52e = self._find_assign_rhs_call(up_vid)
                        if _r52e is not None and _vattr(
                                self.graph.vs[_r52e], "taint_type", "") != "safe":
                            _r52e_t = _vattr(self.graph.vs[_r52e], "type", "")
                            if _r52e_t in ("call", "method_call", "static_call"):
                                _vetoed = True
                    if self._sink_svid is not None and not _vetoed:
                        _up_clean = ""
                        if _vattr(uv, "label", "") == "operator":
                            _up_clean = (self._resolve_callee_name(up_vid) or "")
                        else:
                            _rhs_call = self._find_assign_rhs_call(up_vid)
                            _up_clean = (self._resolve_callee_name(_rhs_call)
                                         if _rhs_call is not None else "")
                        if _up_clean:
                            _up_clean = _up_clean.lstrip("\\").replace("::", ".")
                            if "." in _up_clean:
                                _up_clean = _up_clean.rsplit(".", 1)[-1]
                            if self._registry_safe_for_sink(_up_clean) is False:
                                _vetoed = True
                    if not _vetoed:
                        # Fix 21b-2: remember the sanitation proof.  If ALL
                        # routes dead-end clean, the result is repaired
                        # (code=2), not inconclusive.  Only trust safe marks
                        # that a call node with a safe resolver backs
                        # (enrich_taint sets 'safe' exactly for safe-call
                        # reassignments).
                        if repaired_result is None:
                            repaired_result = AnalysisResult(
                                code=2,
                                reason=f"'{sname}' sanitized by safe reassignment "
                                       f"(vid={up_vid})",
                                chain=[{"step": "safe_reassign", "vid": up_vid,
                                        "name": _vattr(uv, "name", ""), "code": 2}],
                                path=path + [up_vid],
                                expr_lineno=_vattr(uv, "lineno", 0))
                        continue
                # Fix 14: type cast operators also sanitize taint.
                # (int), (float), (bool) etc. destroy string content.
                if _vattr(uv, "type", "") == "type_cast" and _vattr(uv, "name", "") in _TYPE_CAST_SAFE:
                    continue
                # Fix 191d (CVE-2025-67325): PHP arithmetic operators yield a
                # number — prune like a sanitizer.  ``$key + 1`` must not
                # carry the foreach key's taint into a path / query.
                # Fix 191d2: only with numeric-literal evidence; array
                # union (``array(...) + $cdata``) keeps its element taint.
                if (self.language == "php"
                        and _vattr(uv, "type", "") == "binary_op"
                        and _vattr(uv, "name", "") in _PHP_ARITH_BINARY_OPS
                        and self._php_arith_yields_number(up_vid)):
                    if repaired_result is None:
                        repaired_result = AnalysisResult(
                            code=2,
                            reason=(f"arithmetic operator "
                                    f"'{_vattr(uv, 'name', '')}' — the result is a number"),
                            chain=[{"step": "arith_op", "vid": up_vid,
                                    "name": _vattr(uv, "name", ""), "code": 2}],
                            path=path + [up_vid],
                            expr_lineno=_vattr(uv, "lineno", 0))
                    continue
                # Format-string sanitizer call node on the BFS path
                # (e.g. echo sprintf('%d', $x)): prune like a sanitizer when
                # the constant format is numeric-only.
                if (_vattr(uv, "label", "") == NodeLabel.OPERATOR.value
                        and _vattr(uv, "type", "") in _CALL_TYPES):
                    _fc = self._resolve_callee_name(up_vid)
                    if _fc and _fc in _FORMAT_STRING_SANITIZERS:
                        _ff = self._format_string_arg0(up_vid)
                        if _ff is not None and not re.search(
                                r"%[-+ 0#]*[.]?\d*[sfeEgGu]", _ff):
                            if repaired_result is None:
                                repaired_result = AnalysisResult(
                                    code=2,
                                    reason=f"format-string sanitizer '{_fc}({_ff!r})' — numeric-only format",
                                    chain=[{"step": "format_sanitizer", "vid": up_vid,
                                            "name": _fc, "code": 2}],
                                    path=path + [up_vid],
                                    expr_lineno=_vattr(uv, "lineno", 0))
                            continue
                uname = _vattr(uv, "name", "")
                ulabel = _vattr(uv, "label", "")
                utype = _vattr(uv, "type", "")
                new_path = path + [up_vid]

                # Rule 0: function parameter (entry point)
                if ulabel == "parameter":
                    crossed_function_boundary = True
                    # Python/Ruby: 'self' / 'this' parameter is the class
                    # instance, not user input. Skip it to avoid false
                    # positives where BFS traces self.attribute → self →
                    # request → POST.
                    if uname in ("self", "this") and self.language in ("python", "ruby"):
                        if param_fallback is None:
                            param_fallback = AnalysisResult(
                                code=-1,
                                reason=f"instance parameter '{uname}'",
                                chain=[{"step": "entry_param", "vid": up_vid,
                                        "name": uname, "code": -1}],
                                path=new_path, expr_lineno=_vattr(uv, "lineno", 0))
                        continue
                    # Check for taint_type="source" annotation on parameter
                    # nodes (set by enrich_taint for framework-injected request
                    # objects like PHP $request, Python request, etc.).
                    node_taint = _vattr(uv, "taint_type", "")
                    if node_taint == "source":
                        logger.debug(
                            "entry parameter '%s' vid=%d has taint_type=source → controllable",
                            uname, up_vid,
                        )
                        return self._cached(cache_key, AnalysisResult(
                            code=1,
                            reason=f"tainted parameter '{uname}'",
                            chain=[{"step": "source", "vid": up_vid,
                                    "name": uname, "code": 1}],
                            path=new_path,
                            expr_lineno=_vattr(uv, "lineno", 0)))
                    # Fix 83 (CVE-2026-32613 anchor FP root-cause):
                    # context-sensitive parameter binding.  When this BFS
                    # runs inside analyze_function_return's inline return
                    # trace, the formal param reached here belongs to a
                    # callee whose value AT THIS CALL SITE is the mapped
                    # actual arg — NOT the merged dfg in-edges of every
                    # caller in the graph (the `__()` translation-hub
                    # family: one caller passing $_POST polluted the param
                    # node, and every `__('literal')` call site in
                    # osticket then inherited XSS taint ×152).  Redirect to
                    # this call's arg; never expand the param's cross-caller
                    # dfg in-edges while a binding is active.
                    _bind = None
                    for _frm83 in reversed(getattr(self, "_afr_bindings", ()) or ()):
                        if up_vid in _frm83:
                            _bind = _frm83[up_vid]
                            break
                    if _bind is not None:
                        _arg83, _call83 = _bind
                        _al83 = _vattr(self.graph.vs[_arg83], "label", "")
                        if _al83 == NodeLabel.CONST.value:
                            if param_fallback is None:
                                param_fallback = AnalysisResult(
                                    code=-1,
                                    reason=f"entry parameter '{uname}' (bound to constant at this call)",
                                    chain=[{"step": "afr_binding", "vid": up_vid,
                                            "name": uname, "code": -1}],
                                    path=new_path,
                                    expr_lineno=_vattr(uv, "lineno", 0))
                            continue
                        try:
                            self._pb_frame_depth = getattr(self, "_pb_frame_depth", 0) + 1
                            _bres83 = self.parameters_back(
                                _arg83, context_vid=_call83,
                                max_depth=max(max_depth - depth, 12))
                        finally:
                            self._pb_frame_depth -= 1
                        if _bres83 is not None and _bres83.is_controllable:
                            _bres83.path = new_path + (_bres83.path or [])
                            return self._cached(cache_key, _bres83)
                        if param_fallback is None:
                            param_fallback = AnalysisResult(
                                code=-1,
                                reason=f"entry parameter '{uname}' (call-bound arg not controllable)",
                                chain=[{"step": "afr_binding", "vid": up_vid,
                                        "name": uname, "code": -1}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0))
                        continue
                    # Fix 224e: no AFR frame — derive the call-site binding
                    # from the walk path (see _path_callsite_binding).  Without
                    # it Rule 0 falls through to the cross-caller expansion and
                    # call B's tainted actual leaks into call A's verdict.
                    _b24e = self._path_callsite_binding(up_vid, path, context_vid)
                    if _b24e is not None:
                        _kept24e, _call24e = _b24e
                        # Fix 224e (leak channel #4): the kept-arg sub-pb
                        # restarts its walk path — when the kept arg resolves
                        # into a param of the function CONTAINING the call
                        # (nested lookup family: fx_arr_get's '$def' actual →
                        # fx_cfg_get's own '$def' formal), Rule 0 can no
                        # longer derive the outer call site from the
                        # truncated path/context (the context is the INNER
                        # call node, which is not a call of the outer
                        # function) and falls back to the cross-caller merge
                        # (fixture :21 leaked :41's $_POST['d'] this way).
                        # Push a Fix 83-style binding frame for the enclosing
                        # function's params at its own call site (derived
                        # from the FULL current path) around the sub-pbs.
                        _frm24e = self._build_callsite_frame(
                            self._get_enclosing_func_vid(_call24e),
                            _call24e, path, context_vid)
                        cache_key = cache_key + (("224e", _call24e,
                                                   _frm24e.get("__sig__", (None, None))[1]
                                                   if _frm24e else None),)
                        if _frm24e is not None:
                            self._afr_bindings.append(_frm24e)
                        try:
                            _clean24e = True
                            for _s24e in _kept24e:
                                if _vattr(self.graph.vs[_s24e], "label", "") == NodeLabel.CONST.value:
                                    continue
                                try:
                                    self._pb_frame_depth = getattr(self, "_pb_frame_depth", 0) + 1
                                    _r24e = self.parameters_back(
                                        _s24e, context_vid=_call24e,
                                        max_depth=max(max_depth - depth, 12))
                                finally:
                                    self._pb_frame_depth -= 1
                                if _r24e is not None and _r24e.is_controllable:
                                    _r24e.path = new_path + (_r24e.path or [])
                                    return self._cached(cache_key, _r24e)
                                if _r24e is None or getattr(_r24e, "code", None) not in (-1, 2):
                                    _clean24e = False
                        finally:
                            if _frm24e is not None:
                                self._afr_bindings.pop()
                        if _clean24e:
                            if param_fallback is None:
                                param_fallback = AnalysisResult(
                                    code=-1,
                                    reason=f"entry parameter '{uname}' (bound to call-site args at this call)",
                                    chain=[{"step": "callsite_bind", "vid": up_vid,
                                            "name": uname, "code": -1}],
                                    path=new_path,
                                    expr_lineno=_vattr(uv, "lineno", 0))
                        elif inconclusive_fallback is None:
                            inconclusive_fallback = AnalysisResult(
                                code=3,
                                reason=f"entry parameter '{uname}' (call-site arg inconclusive at this call)",
                                chain=[{"step": "callsite_bind", "vid": up_vid,
                                        "name": uname, "code": 3}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0))
                        continue
                    # For Go: *http.Request etc. are user-controlled sources
                    # Checked here (after taint_type=source, before Java type checks)
                    # so Go source types are recognized without needing enrich_taint annotations.
                    if self.language == "go":
                        go_type = _vattr(uv, "go_type", "")
                        if go_type in _GO_SOURCE_TYPES:
                            logger.debug(
                                "entry parameter '%s' vid=%d (Go source type '%s', controllable)",
                                uname, up_vid, go_type,
                            )
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=f"Go source type '{go_type}'",
                                chain=[{"step": "source_type", "vid": up_vid,
                                        "name": uname, "code": 1}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0)))
                    # Fix 149b (CVE-2026-63214): PHP legacy REST/SOAP RPC
                    # entry methods.  SugarRestJSON::serve dispatches
                    # `$this->implementation->{$_REQUEST['method']}(
                    # ...array_values($json->decode($_REQUEST['rest_data'])))`
                    # — a tainted-method-name dynamic dispatch whose receiver
                    # is built via `new $implementationClass()` (string class
                    # name), so no CG edge can ever bind args to params.
                    # Framework-level semantics: every PUBLIC method of a
                    # registered rpc_entry_class receives network input in
                    # its parameters (mirrors Java Fix 135a callback params).
                    if self.language == "php" and self._source_registry is not None:
                        _rpc149 = self._is_rpc_entry_method_param(up_vid)
                        if _rpc149 is not None:
                            logger.debug(
                                "entry parameter '%s' vid=%d (framework RPC endpoint %s, controllable)",
                                uname, up_vid, _rpc149,
                            )
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=(f"framework RPC entry parameter '{uname}' "
                                        f"({_rpc149}, legacy REST dispatch)"),
                                chain=[{"step": "rpc_entry_source", "vid": up_vid,
                                        "name": uname, "code": 1}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0)))
                    # Fix 165a (CVE-2026-44181 Jupyter Enterprise Gateway):
                    # kernel-launch env passthrough.  Params named kwargs/env
                    # of the kernel-launch entry methods in classes whose
                    # extends closure reaches RemoteKernelManager /
                    # RemoteProcessProxy carry the request body's KERNEL_*
                    # env (forwarded by the EXTERNAL jupyter_client, so no
                    # CG edge from scanned code can ever bind them — mirrors
                    # Java Fix 135a callback-interface params).  Armed only
                    # by the jupyter_kernel_env registry flag (project
                    # marker), so non-jupyter scans never see it.
                    if (self.language == "python"
                            and self._source_registry is not None
                            and getattr(self._source_registry,
                                        "jupyter_kernel_env", False)):
                        _jeg165 = self._is_jupyter_kernel_env_param(up_vid)
                        if _jeg165 is not None:
                            logger.debug(
                                "entry parameter '%s' vid=%d (jupyter kernel-launch entry %s, controllable)",
                                uname, up_vid, _jeg165,
                            )
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=(f"kernel-launch env parameter '{uname}' "
                                        f"({_jeg165}, jupyter gateway entry)"),
                                chain=[{"step": "jupyter_kernel_env_source",
                                        "vid": up_vid, "name": uname,
                                        "code": 1}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0)))
                    # Fix 167a (CVE-2026-32871 FastMCP): OpenAPI-provider
                    # MCP tool-call arguments.  The ``arguments`` param of
                    # OpenAPITool.run (and subclasses) carries the MCP
                    # client's tool-call payload — request data entering at
                    # the framework dispatch boundary, where no CG edge from
                    # scanned code can ever bind it (mirrors 165a / Java
                    # Fix 135a callback params).  Armed only by the
                    # fastmcp_openapi_tool registry flag (project marker),
                    # so non-fastmcp scans never see it.
                    if (self.language == "python"
                            and self._source_registry is not None
                            and getattr(self._source_registry,
                                        "fastmcp_openapi_tool", False)):
                        _fm167 = self._is_fastmcp_tool_run_param(up_vid)
                        if _fm167 is not None:
                            logger.debug(
                                "entry parameter '%s' vid=%d (fastmcp OpenAPI tool-call entry %s, controllable)",
                                uname, up_vid, _fm167,
                            )
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=(f"MCP tool-call arguments parameter "
                                        f"'{uname}' ({_fm167}, OpenAPI "
                                        f"provider entry)"),
                                chain=[{"step": "fastmcp_tool_arg_source",
                                        "vid": up_vid, "name": uname,
                                        "code": 1}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0)))
                    # Fix 194c (CVE-2026-5366 Prefect): deployment pull-step
                    # arguments.  The parameters of the pull-step functions
                    # (``deployments/steps/*.py``: git_clone,
                    # set_working_directory, ...) carry the tenant's
                    # deployment configuration — ``run_step`` imports the
                    # function by its dotted name from the stored
                    # ``pull_steps`` and calls it with ``**inputs``, a
                    # data-driven dispatch where no CG edge from scanned
                    # code can ever bind them (mirrors 165a / 167a).
                    # Armed only by the prefect_pull_steps registry flag
                    # (project marker), so non-prefect scans never see it.
                    if (self.language == "python"
                            and self._source_registry is not None
                            and getattr(self._source_registry,
                                        "prefect_pull_steps", False)):
                        _pf194 = self._is_prefect_pull_step_param(up_vid)
                        if _pf194 is not None:
                            logger.debug(
                                "entry parameter '%s' vid=%d (Prefect deployment pull-step entry %s, controllable)",
                                uname, up_vid, _pf194,
                            )
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=(f"deployment pull-step parameter "
                                        f"'{uname}' ({_pf194}, Prefect "
                                        f"step entry)"),
                                chain=[{"step": "prefect_pull_step_source",
                                        "vid": up_vid, "name": uname,
                                        "code": 1}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0)))
                    # Fix 196a (CVE-2026-39305 PraisonAI <=4.5.112): LLM
                    # agent tool-factory entry params.  The parameters of
                    # the nested tool closures a factory returns by name
                    # (``return [acp_create_file, ...]``) carry the
                    # MODEL-generated tool-call arguments — a data-driven
                    # dispatch where no CG edge from scanned code can ever
                    # bind them (mirrors 165a / 167a / 194c).  Armed only
                    # by the agent_tool_factories registry flag (project
                    # marker), so a non-agent project never sees it.
                    if (self.language == "python"
                            and self._source_registry is not None
                            and getattr(self._source_registry,
                                        "agent_tool_factories", False)):
                        _atf196 = self._is_agent_tool_factory_param(up_vid)
                        if _atf196 is not None:
                            logger.debug(
                                "entry parameter '%s' vid=%d (agent tool-factory entry %s, controllable)",
                                uname, up_vid, _atf196,
                            )
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=(f"agent tool-call parameter "
                                        f"'{uname}' ({_atf196}, LLM tool "
                                        f"factory entry)"),
                                chain=[{"step": "agent_tool_factory_source",
                                        "vid": up_vid, "name": uname,
                                        "code": 1}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0)))
                    # Fix 152 (CVE-2026-97377): PHP nusoap SOAP-registered
                    # entry functions.  soap.php builds `$server = new
                    # soap_server;` and every included file registers
                    # handlers via `$server->register('portal_get_entry_
                    # list', ...)`; at request time nusoap parses the POST
                    # body and invokes the named plain function with
                    # client-supplied args, so those parameters are network
                    # input.  The receiver is a cross-file global with no
                    # dfg link to the constructor site, so pairing is
                    # project-scoped: a soap_server/nusoap_server
                    # instantiation anywhere in the scan + a method call
                    # `->register('<literal>', ...)` marks that named
                    # top-level function as an endpoint.
                    if self.language == "php":
                        _soap152 = self._soap_registered_function_param(up_vid)
                        if _soap152 is not None:
                            logger.debug(
                                "entry parameter '%s' vid=%d (SOAP endpoint %s, controllable)",
                                uname, up_vid, _soap152,
                            )
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=(f"SOAP entry parameter '{uname}' "
                                        f"({_soap152}, nusoap dispatch)"),
                                chain=[{"step": "soap_entry_source", "vid": up_vid,
                                        "name": uname, "code": 1}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0)))
                    # Fix 162b (CVE-2026-62643): Roundcube washtml
                    # sanitization callbacks.  rcube_washtml washes attacker
                    # e-mail HTML and dispatches registered handlers via
                    # call_user_func($callback, $tagName, wash_attribs($node),
                    # dumpHtml($node), $this) — the first three parameters
                    # carry attacker mail content (tag, attribute string,
                    # inner HTML).  Pairing: ->add_callback('link',
                    # 'Class::method') arg1 string literal + an rcube_washtml
                    # class in the scan (roundcube only).
                    if self.language == "php":
                        _wash162b = self._washtml_callback_param(up_vid)
                        if _wash162b is not None:
                            logger.debug(
                                "entry parameter '%s' vid=%d (washtml callback %s, controllable)",
                                uname, up_vid, _wash162b,
                            )
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=(f"washtml callback parameter '{uname}' "
                                        f"({_wash162b}, attacker mail content)"),
                                chain=[{"step": "washtml_callback_source", "vid": up_vid,
                                        "name": uname, "code": 1}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0)))
                    # Check for user-controlled annotations (Spring/JAX-RS) first,
                    # regardless of DFG upstream.  Parameters annotated with
                    # @RequestParam, @PathVariable, @RequestBody etc. are
                    # user-controlled HTTP input sources.
                    if self.language in ("java", "kotlin"):
                        if self._has_user_controlled_annotation(up_vid):
                            logger.debug(
                                "entry parameter '%s' vid=%d has user-controlled annotation → controllable",
                                uname, up_vid,
                            )
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=f"user-controlled annotation on '{uname}'",
                                chain=[{"step": "source", "vid": up_vid,
                                        "name": uname, "code": 1}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0)))
                        # Fix 53: network stream-typed entry parameters are
                        # remote-peer sources (IIOP InputStream → readParams
                        # pre-auth deserialization, CVE-2026-15564).
                        _stream_t53 = _vattr(uv, "java_type", "")
                        if _stream_t53 in _JAVA_STREAM_SOURCE_TYPES:
                            logger.debug(
                                "entry parameter '%s' vid=%d (network stream type '%s', controllable)",
                                uname, up_vid, _stream_t53,
                            )
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=f"network stream parameter '{uname}' (type: {_stream_t53})",
                                chain=[{"step": "source_type", "vid": up_vid,
                                        "name": uname, "code": 1}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0)))
                        # Fix 135a (CVE-2026-90436): entry parameter of a
                        # method implementing a known framework CALLBACK
                        # interface is a remote-content source — the Axis
                        # deserialization framework hands setValue(value,
                        # hint) the freshly parsed inbound-SOAP-XML element
                        # content (pre-authentication), so every implementer
                        # receives attacker XML (see
                        # _JAVA_CALLBACK_SOURCE_INTERFACES).
                        _cb135 = self._is_framework_callback_param(up_vid)
                        if _cb135 is not None:
                            # Fix 177a: SAX adapter bases report themselves as
                            # the contract holder (DefaultHandler2.startElement);
                            # the content there is the parsed XML document,
                            # not an Axis deserialized value.
                            _cb_kind135 = ("SAX-parsed document content"
                                           if _cb135[0] in _JAVA_SAX_HANDLER_BASES
                                           else "deserialized XML content")
                            logger.debug(
                                "entry parameter '%s' vid=%d (framework callback %s.%s, controllable)",
                                uname, up_vid, _cb135[0], _cb135[1],
                            )
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=(f"framework callback parameter '{uname}' "
                                        f"({_cb135[0]}.{_cb135[1]}, {_cb_kind135})"),
                                chain=[{"step": "callback_source", "vid": up_vid,
                                        "name": uname, "code": 1}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0)))
                        # Fix 172d (CVE-2024-57521 RuoYi): un-annotated
                        # parameter of a Spring handler method (@PostMapping/
                        # @GetMapping/... on the method) is an implicit
                        # @RequestParam / @ModelAttribute — HTTP input.
                        _sp172d = (self._spring_handler_param_source(up_vid)
                                   if self.language == "java" else None)
                        if _sp172d is not None:
                            logger.debug(
                                "entry parameter '%s' vid=%d (Spring handler %s param, controllable)",
                                uname, up_vid, _sp172d,
                            )
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=f"Spring handler parameter '{uname}' (@{_sp172d} request binding)",
                                chain=[{"step": "spring_handler_source", "vid": up_vid,
                                        "name": uname, "code": 1}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0)))
                        # Check java_type: numeric primitive/wrapper types cannot
                        # carry injection payloads (Long, Integer, int, etc.).
                        # Even if upstream data is user-controlled, the type system
                        # restricts the value to non-injectable forms.
                        _NUMERIC_JAVA_TYPES = frozenset({
                            "int", "long", "float", "double", "short", "byte",
                            "Integer", "Long", "Float", "Double", "Short", "Byte",
                            "BigInteger", "BigDecimal", "Number",
                        })
                        # Collection types (List, Set, Map, etc.) cannot be directly
                        # used as injection payloads. In MyBatis ${param} with a
                        # List param produces "[1, 2, 3]" which is not valid SQL.
                        # The normalizer doesn't extract generic params, so
                        # java_type is just "List" without "<Long>".
                        _COLLECTION_JAVA_TYPES = frozenset({
                            "List", "Set", "Map", "Collection",
                            "ArrayList", "LinkedList", "HashSet", "TreeSet",
                            "HashMap", "TreeMap", "LinkedHashMap",
                            "Queue", "Deque", "Stack", "Vector",
                            "Iterator", "Iterable", "Enumeration",
                        })
                        _NON_INJECTABLE_JAVA_TYPES = _NUMERIC_JAVA_TYPES | _COLLECTION_JAVA_TYPES
                        param_java_type = _vattr(uv, "java_type", "")
                        if param_java_type in _NON_INJECTABLE_JAVA_TYPES:
                            logger.debug(
                                "parameter '%s' vid=%d (java_type='%s', numeric — not injectable)",
                                uname, up_vid, param_java_type,
                            )
                            # Record as fallback but continue BFS — other DFG paths
                            # may still reach a controllable source.
                            if param_fallback is None:
                                param_fallback = AnalysisResult(
                                    code=-1,
                                    reason=f"parameter '{uname}' (numeric java_type: {param_java_type})",
                                    chain=[{"step": "entry_param", "vid": up_vid,
                                            "name": uname, "code": -1}],
                                    path=new_path,
                                    expr_lineno=_vattr(uv, "lineno", 0))
                            # Fix 79 (CVE-2026-32613): NUMERIC types terminate —
                            # a copied int/long can never carry a payload. But
                            # COLLECTION types (Map/List/Set...) are references
                            # whose CONTENTS flow in from the caller's argument
                            # (dfg arg→param edge, e.g. transformMap(artifactMap)
                            # receiving user-authored pipeline maps evaluated as
                            # SpEL). The old blanket `continue` cut the
                            # cross-call-boundary taint path at every collection
                            # parameter; only numeric types may stop the BFS.
                            if param_java_type in _NUMERIC_JAVA_TYPES:
                                continue
                    # Fix 52s: constructor entry-param bridge.  A ctor
                    # parameter with no DFG upstream gets its value from the
                    # CALL SITE (new ClassName($arg)) — trace the matching
                    # actual argument instead of concluding entry-parameter.
                    if not list(self._get_dfg_sources(up_vid)):
                        _own_in = [e.source for e in self._edge_in(up_vid, "own")
                                   if _vattr(self.graph.vs[e.source], "label", "")
                                   == NodeLabel.FUNCTION.value]
                        # Fix 52s v2/v3/v4 + 52t/52t-2 (consolidated):
                        # non-ctor functions use the 52t callsite bridge below;
                        # ctors keep the new-call bridge (52s), extended with
                        # the dual-node stub strip (52s-4): use-edge targets
                        # are file-only stubs whose names carry quotes.
                        _ctor_fn = None
                        _is_ctor = False
                        if _own_in:
                            _nm = str(_vattr(self.graph.vs[_own_in[0]], "name", "")) \
                                .rsplit(".", 1)[-1]
                            _is_ctor = (_nm == "__construct")
                            if _is_ctor:
                                _ctor_fn = _own_in[0]
                        # Fix 52z-11 (CVE-2026-110185): the 52t call-site
                        # bridge below must run for NON-ctor functions, but
                        # this guard read _ctor_fn — which is only assigned
                        # for ctors — so the bridge was dead code and every
                        # static-call formal (FlowToolsFactory::createFlowTool
                        # $currentNodeInfo ← FlowNodeTestController L146
                        # $nodeData) dead-ended as "unresolved entry
                        # parameter".  Use the owning function node directly.
                        _bridge_fn = _ctor_fn if _is_ctor else (_own_in[0] if _own_in else None)
                        if _bridge_fn is not None and not _is_ctor:
                            # 52t: regular function/method — call-site bridge.
                            _fparams = [
                                pe.target for pe in
                                sorted(self._edge_out(_bridge_fn, "own"), key=lambda e: e.target)
                                if _vattr(self.graph.vs[pe.target], "label", "")
                                == NodeLabel.PARAMETER.value]
                            # Fix 167f (CVE-2026-32871 FastMCP): python
                            # method formals include the receiver `self` as
                            # param[0], but the call-site ast children with
                            # role=arg EXCLUDE it (the receiver rides its own
                            # role=receiver edge).  Binding by raw position
                            # was off-by-one: RequestDirector.build(route,
                            # flat_args, base_url) called as
                            # self._director.build(self._route, arguments,
                            # base_url) bound route↔arguments and
                            # flat_args↔base_url — every python method param
                            # trace could inherit the WRONG caller arg's
                            # taint (FastMCP fixed tree: route (clean spec
                            # object) inherited the tainted `arguments`,
                            # defeating the urllib.parse.quote sanitizer).
                            # Python-only: PHP/JS/Java/Ruby never declare the
                            # receiver as a formal param, so their binding
                            # stays positional as before.
                            _lead_recv_167f = False
                            if (_fparams and self.language == "python"):
                                _p0_nm = str(_vattr(self.graph.vs[_fparams[0]],
                                                    "name", "") or "")
                                if _p0_nm in ("self", "this", "cls"):
                                    _lead_recv_167f = True
                            try:
                                _fpos = _fparams.index(up_vid)
                            except ValueError:
                                _fpos = -1
                            if _fpos >= 0:
                                _sites = [ue.source for ue in self._edge_in(_bridge_fn, "use")]
                                if not _sites:
                                    # 52t-2: static calls have no use edges —
                                    # scan same-name call nodes (memoized).
                                    _short = str(_vattr(self.graph.vs[_bridge_fn], "name", "")
                                                 ).rsplit(".", 1)[-1].strip(chr(39) + chr(34))
                                    _memo2 = getattr(self, "_callsite_memo", None)
                                    if _memo2 is None:
                                        _memo2 = {}
                                        self._callsite_memo = _memo2
                                    if _short in _memo2:
                                        _sites = list(_memo2[_short])
                                    else:
                                        _sites = [
                                            v2.index for v2 in self.graph.vs
                                            if _vattr(v2, "label", "") == "operator"
                                            and str(_vattr(v2, "name", "")).rsplit(".", 1)[-1]
                                                .strip(chr(39) + chr(34)) == _short
                                            and _vattr(v2, "type", "") in _CALL_TYPES]
                                        # Memo keeps the UNFILTERED same-name
                                        # site list: the Fix 172c owner filter
                                        # below is per bridge function, and two
                                        # functions sharing a short name
                                        # (A.create / B.create) must each see
                                        # the full list — a filtered list in
                                        # the memo would hide B's real call
                                        # sites whenever A was traced first.
                                        _memo2[_short] = list(_sites)
                                    # Fix 172c (CVE-2024-57521 RuoYi): java
                                    # class-qualified call sites must name
                                    # the OWNER class.  ``GenController.create
                                    # (String sql)`` has no use-edge call
                                    # sites (Spring dispatches it), and the
                                    # bare-name scan bound
                                    # ``WorkbookFactory.create(is)`` (ExcelUtil
                                    # :334) onto it — the ExcelUtil InputStream
                                    # parameter then "proved" the controller's
                                    # ``sql`` controllable (a fabricated source;
                                    # the direct PB returned code=1 "network
                                    # stream parameter 'is'").  A Capitalized
                                    # receiver segment is a class/static
                                    # qualifier by Java convention, and a
                                    # static-qualified call can only target a
                                    # method of THAT class — a different
                                    # class name is a structural mismatch, never
                                    # a call site of this function.  ``this.``/
                                    # ``super.`` qualifiers and lowercase
                                    # variable receivers keep the legacy
                                    # name-only binding.
                                    if self.language == "java" and _sites:
                                        _owner172 = ""
                                        for _oe in self._edge_in(_bridge_fn, "own"):
                                            if _vattr(self.graph.vs[_oe.source], "label", "") == "class":
                                                _owner172 = str(_vattr(self.graph.vs[_oe.source], "name", "") or "").strip("'\"")
                                                break
                                        if not _owner172:
                                            _fn172 = str(_vattr(self.graph.vs[_bridge_fn], "fullname", "") or "")
                                            if "." in _fn172:
                                                _owner172 = _fn172.rsplit(".", 1)[0].rsplit(".", 1)[-1]
                                        if _owner172:
                                            _keep172 = []
                                            for _sv in _sites:
                                                _onm = str(_vattr(self.graph.vs[_sv], "name", "") or "")
                                                if "." in _onm:
                                                    _pre = _onm.rsplit(".", 1)[0].rsplit(".", 1)[-1].strip("'\"()")
                                                    if (_pre and _pre[0].isupper()
                                                            and _pre != _owner172):
                                                        continue
                                                _keep172.append(_sv)
                                            _sites = _keep172
                                    # (memo already holds the unfiltered list)
                                for _csite in _sites:
                                    _cargs = [
                                        ae.target for ae in
                                        sorted(self._edge_out(_csite, "ast"), key=lambda e: e.target)
                                        if _vattr(ae, "role", "") == "arg"]
                                    # Fix 167f: offset the formal position by
                                    # the receiver slot when THIS call site is
                                    # a receiver-style method call and the
                                    # formals declare the receiver.  Static
                                    # call sites against a self-bearing
                                    # formals list keep the raw position.
                                    _bind_pos_167f = _fpos
                                    if (_lead_recv_167f and _fpos >= 0
                                            and any(
                                                _vattr(_re167, "role", "") == "receiver"
                                                for _re167 in
                                                self._edge_out(_csite, "ast"))):
                                        _bind_pos_167f = _fpos - 1
                                    if _bind_pos_167f < 0 or len(_cargs) <= _bind_pos_167f:
                                        continue
                                    # Fix 53-perf: same frame-cap as the 52k
                                    # dep recursion — the 52s callsite bridge
                                    # recursed with max_depth-depth which does
                                    # not shrink across frames; osticket hit
                                    # 900+ frames here.  Reuse _pb_dep_depth.
                                    _pd52s = getattr(self, "_pb_dep_depth", 0)
                                    if _pd52s > 4:
                                        continue
                                    self._pb_dep_depth = _pd52s + 1
                                    # Fix 224c: this sub-pb asks whether the
                                    # actual flows into the callee's BODY — the
                                    # bridge call site itself must not swallow
                                    # its own actuals as "sanitized" (see
                                    # _is_inside_safe_call_ast).
                                    _ex224 = getattr(self, "_safe_call_exempt_vids", None)
                                    if _ex224 is None:
                                        _ex224 = self._safe_call_exempt_vids = set()
                                    _ex224.add(_csite)
                                    try:
                                        _res = self.parameters_back(
                                            _cargs[_bind_pos_167f], context_vid=None,
                                            max_depth=max_depth - depth)
                                    finally:
                                        _ex224.discard(_csite)
                                        self._pb_dep_depth = _pd52s
                                    if _res is not None and _res.is_controllable:
                                        return self._cached(cache_key, _res)
                        if _own_in and _is_ctor and _ctor_fn is not None:
                            _ctor_fn2 = _ctor_fn
                            _cname = str(_vattr(self.graph.vs[_ctor_fn2], "fullname", "")) \
                                .rsplit(".", 1)[0]
                            _pidx = _vattr(uv, "index", 0)
                            try:
                                _pidx = int(_pidx)
                            except (TypeError, ValueError):
                                _pidx = 0
                            # Fix 155e (CVE-2026-61649): PHP param NODES carry
                            # no index attribute — the position lives on the
                            # ctor→param own edge ('index': '0'/'1').  Reading
                            # the node attr made _pidx ALWAYS 0, so the bridge
                            # matched the FIRST actual at every site
                            # (probeA2: RSSDashlet ctor $def ← arg0 $id
                            # instead of arg1 $opts — the only reason the
                            # static harness detected was that its $id was
                            # itself request-tainted).  Own-edge index first,
                            # then 52t-style declaration order of the ctor's
                            # param children.
                            if self.language == "php":
                                _pidx155 = None
                                for _oe155 in self._edge_in(up_vid, "own"):
                                    _oi155 = _vattr(_oe155, "index", "")
                                    if _oi155 not in ("", None):
                                        try:
                                            _pidx155 = int(_oi155)
                                        except (TypeError, ValueError):
                                            _pidx155 = None
                                        break
                                if _pidx155 is None:
                                    _fp155 = [
                                        pe.target for pe in
                                        sorted(self._edge_out(_ctor_fn2, "own"),
                                               key=lambda e: e.target)
                                        if _vattr(self.graph.vs[pe.target],
                                                  "label", "")
                                        == NodeLabel.PARAMETER.value]
                                    try:
                                        _pidx155 = _fp155.index(up_vid)
                                    except ValueError:
                                        _pidx155 = 0
                                _pidx = _pidx155
                            # sibling new-calls of the same class
                            # Fix 52s-4: class keys can carry quotes (dual-node
                            # stub form 'ClassName'); strip and retry.
                            _argv = None
                            _coc = self._esrc.get("call_of_ctor") \
                                if isinstance(self._esrc.get("call_of_ctor"), dict) else {}
                            _sites52s = list(_coc.get(_cname, []))
                            if not _sites52s:
                                _sites52s = list(_coc.get(_cname.strip(chr(39) + chr(34)), []))
                            # Fix 52s-3: also union the ctor's own use-edge
                            # callers (new-call binds use → CLASS node; when
                            # the use target is this ctor's class, its ast args
                            # are the actuals).
                            for _ue5 in self._edge_in(_ctor_fn2, "use"):
                                if _ue5.source not in _sites52s:
                                    _sites52s.append(_ue5.source)
                            # Fix 52z-14 (CVE-2026-110185): the
                            # "call_of_ctor" edge label does not exist in the
                            # graph schema — _sites52s was empty for every
                            # project whose new-calls bind use → QUOTED
                            # dual-node class stub (e.g. new ImageHelperTool:
                            # use → "'ImageHelperTool'"), never to the ctor.
                            # Fall back to a memoized scan: new-call
                            # operators whose use-target name (quotes
                            # stripped) equals the ctor's class name have
                            # matching actuals.
                            if not _sites52s:
                                _cls_short = _cname.strip(chr(39) + chr(34))
                                _memo3 = getattr(self, "_newcall_memo", None)
                                if _memo3 is None:
                                    _memo3 = {}
                                    self._newcall_memo = _memo3
                                if _cls_short in _memo3:
                                    _sites52s = list(_memo3[_cls_short])
                                else:
                                    _found = []
                                    for v2 in self._nlbl.get(
                                            NodeLabel.OPERATOR.value, []):
                                        v2n = _vattr(self.graph.vs[v2], "type", "")
                                        if v2n != "new":
                                            continue
                                        for _ue6 in self._edge_out(v2, "use"):
                                            _t6 = self.graph.vs[_ue6.target]
                                            if _vattr(_t6, "label", "") != NodeLabel.FUNCTION.value:
                                                continue
                                            _t6n = str(_vattr(_t6, "name", "")) \
                                                .strip(chr(39) + chr(34))
                                            if _t6n == _cls_short:
                                                _found.append(v2)
                                                break
                                    _memo3[_cls_short] = list(_found)
                                    _sites52s = list(_found)
                            # Fix 155d (CVE-2026-61649): PHP dynamic-new
                            # ctor sites.  `new $cls(...)` — the class
                            # EXPRESSION is data (op name starts with '$') —
                            # never resolves a class, so its use edge binds a
                            # '$cls' stub that matches no ctor and the site
                            # is invisible to every 52s lookup: each ctor
                            # param of each class dead-ends as an unresolved
                            # entry parameter.  A dynamic new can construct
                            # ANY corpus class, so union ALL dynamic-new
                            # sites into the candidate set (sound
                            # over-approximation mirroring the Fix 155c
                            # receiver-dispatch fan).  php only; the site
                            # list is memoized once; capped to bound fan-out
                            # on dynamic-new-heavy corpora.
                            if self.language == "php":
                                _dyn155 = getattr(self, "_dynnew_sites", None)
                                if _dyn155 is None:
                                    _dyn155 = []
                                    for v3 in self._nlbl.get(
                                            NodeLabel.OPERATOR.value, []):
                                        if _vattr(self.graph.vs[v3],
                                                  "type", "") != "new":
                                            continue
                                        if str(_vattr(self.graph.vs[v3],
                                                      "name", "")).startswith("$"):
                                            _dyn155.append(v3)
                                    self._dynnew_sites = _dyn155
                                if _dyn155:
                                    for _dv in _dyn155[:64]:
                                        if _dv not in _sites52s:
                                            _sites52s.append(_dv)
                            for _nv in _sites52s:
                                # Fix 155e (CVE-2026-61649): the actual's
                                # position is the ast-arg edge's 'arg_index'
                                # ('0'/'1'); the edge's 'index' attr is EMPTY
                                # on php ast args, so the old read made _ai 0
                                # and the bridge always took the FIRST arg.
                                # Fallback: positional order among the site's
                                # arg edges (52t-style, sorted by vid).
                                _aedges155 = [
                                    ae for ae in
                                    sorted(self._edge_out(_nv, "ast"),
                                           key=lambda e: e.target)
                                    if _vattr(ae, "role", "") == "arg"]
                                for _aepos155, _ae in enumerate(_aedges155):
                                    _ai155 = _vattr(_ae, "arg_index", "")
                                    if _ai155 in ("", None):
                                        _ai155 = _vattr(_ae, "index", "")
                                    try:
                                        _ai = int(_ai155)
                                    except (TypeError, ValueError):
                                        _ai = _aepos155
                                    if _ai == _pidx:
                                        _argv = _ae.target
                                        break
                                if _argv is not None:
                                    break
                            if _argv is not None:
                                # Fix 155f (CVE-2026-61649): a ternary/
                                # conditional actual (`new $cls($id,
                                # isset(...) ? $x : array())`, MySugar.php:168)
                                # is a BRANCH node with no dfg in-edges —
                                # tracing from the branch itself dead-ends.
                                # Expand to the branch's VALUE arms
                                # (iftrue/iffalse; the guard condition is
                                # excluded — it never flows into the result)
                                # and trace each arm; a plain actual passes
                                # through unchanged.
                                _argvs155 = self._155_branch_arg_arms(_argv)
                                for _av155 in _argvs155:
                                    _res = self.parameters_back(
                                        _av155, context_vid=None,
                                        max_depth=max_depth - depth)
                                    if _res is not None and _res.is_controllable:
                                        return self._cached(cache_key, _res)
                                # fall through to entry-param fallback below
                    if not list(self._get_dfg_sources(up_vid)):
                        # For Java/Kotlin: check if this is a framework-injected
                        # parameter type (e.g. Authentication, HttpServletRequest).
                        # These are NOT user-controlled and should be treated as
                        # uncontrollable to avoid false positives.
                        if self.language in ("java", "kotlin"):
                            java_type = _vattr(uv, "java_type", "")
                            if java_type in _FRAMEWORK_INJECTED_TYPES:
                                logger.debug(
                                    "entry parameter '%s' vid=%d (framework type '%s', uncontrollable)",
                                    uname, up_vid, java_type,
                                )
                                # Record as fallback but continue BFS — other
                                # DFG paths (e.g. sink arguments independent of
                                # this DI receiver) may still reach a source.
                                if param_fallback is None:
                                    param_fallback = AnalysisResult(
                                        code=-1,
                                        reason=f"entry parameter '{uname}' (framework type: {java_type})",
                                        chain=[{"step": "entry_param", "vid": up_vid,
                                                "name": uname, "code": -1}],
                                        path=new_path,
                                        expr_lineno=_vattr(uv, "lineno", 0))
                                continue
                            # Check parameter-level annotations for
                            # framework-injected identity markers (e.g. @CurrentUsername).
                            safe_ann = self._check_safe_param_annotation(up_vid)
                            if safe_ann:
                                logger.debug(
                                    "entry parameter '%s' vid=%d (safe annotation '%s')",
                                    uname, up_vid, safe_ann,
                                )
                                if param_fallback is None:
                                    param_fallback = AnalysisResult(
                                        code=-1,
                                        reason=f"entry parameter '{uname}' (safe annotation: {safe_ann})",
                                        chain=[{"step": "entry_param", "vid": up_vid,
                                                "name": uname, "code": -1}],
                                        path=new_path,
                                        expr_lineno=_vattr(uv, "lineno", 0))
                                continue
                        logger.debug(
                            "unresolved entry parameter '%s' vid=%d (no DFG upstream → recording as fallback, continue BFS)",
                            uname, up_vid,
                        )
                        # Don't return immediately — other DFG paths from the
                        # same sink may still reach a controllable source.
                        # E.g. jdbcTemplate.queryForObject(sql, rowMapper):
                        #   jdbcTemplate → DI bean (uncontrollable receiver)
                        #   sql → built from user input (controllable argument)
                        # We must continue BFS to check the argument path.
                        if param_fallback is None:
                            param_fallback = AnalysisResult(
                                code=-1,
                                reason=f"unresolved entry parameter '{uname}'",
                                chain=[{"step": "entry_param", "vid": up_vid,
                                        "name": uname, "code": -1}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0))
                        continue
                    # Parameter has DFG upstream — continue BFS.
                    # Record as fallback entry point — if BFS exhausts without
                    # reaching a source, treat as uncontrollable (not all function
                    # parameters come from tainted callers).
                    if param_fallback is None:
                        param_fallback = AnalysisResult(
                            code=-1,
                            reason=f"unresolved entry parameter '{uname}'",
                            chain=[{"step": "entry_param", "vid": up_vid,
                                    "name": uname, "code": -1}],
                            path=new_path,
                            expr_lineno=_vattr(uv, "lineno", 0))

                # Fix 42: property node reached mid-BFS — the member-access
                # pre-check at parameters_back entry never ran for it (the
                # trace started at a plain variable).  Run the cross-file
                # property store→load search here so `$q = ... $this->payload[...]`
                # chains resolve when BFS walks var -> property.
                if (_vattr(uv, "label", "") == NodeLabel.IDENTIFIER.value
                        and _vattr(uv, "type", "") in ("field", "property")
                        and uname):
                    _r42b = self._cross_file_property_source(up_vid, uname)
                    if _r42b is not None:
                        _r42b.path = (path + [cur_vid]
                                      + (_r42b.path or []))
                        return self._cached(cache_key, _r42b)

                # Rule 1: superglobal
                # Fix 49d: node-level source annotation (enrich_taint 3z) —
                # file-scoped source variables (Vue props, JS/TS).  The BFS
                # never consumed identifier taint_type, so a 'settings' prop
                # standing right on the source node was reported Inconclusive.
                # 49d-v2: sink 所指实例可能不是被标注的那个(文件内同名标识符
                # 多个实例)—— 本节点无标注时回退查「同文件同名」的标注。
                if ulabel == NodeLabel.IDENTIFIER.value and uname:
                    _nt = _vattr(uv, "taint_type", "")
                    if _nt == "safe":
                        pass  # 显式安全标注优先
                    elif _nt == "source" or self._file_scoped_source_named(up_vid, uname):
                        return self._cached(cache_key, AnalysisResult(
                            code=1,
                            reason=f"annotated source variable '{uname}' (file-scoped)",
                            chain=[{"step": "annotated_source", "vid": up_vid,
                                    "name": uname, "code": 1}],
                            path=new_path, expr_lineno=_vattr(uv, "lineno", 0)))
                if (self.language == "php" and uname == "$GLOBALS"
                        and ulabel == NodeLabel.IDENTIFIER.value):
                    # Fix 149a companion: `$GLOBALS['X']['key']` used directly
                    # as a value (arg-position form — the dfg anchors at the
                    # $GLOBALS base, member children hang off ast/member
                    # edges).  Consult the global-snapshot store through the
                    # first member child; non-snapshot globals fall through.
                    _g149name = None
                    for _e149 in self._edge_out(up_vid, "member"):
                        _cn149 = _vattr(self.graph.vs[_e149.target], "name", "")
                        if _cn149 and self._global_snapshot_store_source(_cn149):
                            _g149name = _cn149
                            break
                    if _g149name:
                        return self._cached(cache_key, AnalysisResult(
                            code=1,
                            reason=(f"global-snapshot store '$GLOBALS[{_g149name}]' "
                                    f"(superglobal snapshot, PHP global reference)"),
                            chain=[{"step": "global_snapshot_source", "vid": up_vid,
                                    "name": f"$GLOBALS.{_g149name}", "code": 1}],
                            path=new_path,
                            expr_lineno=_vattr(uv, "lineno", 0)))
                if self._is_source_variable(uname):
                    # $_SERVER/$_FILES have mixed controllability per key — check if all
                    # member children in this file are non-source keys
                    if self._is_superglobal_only_non_source_members(up_vid):
                        logger.debug("superglobal blocked: all member keys non-source, vid=%d", up_vid)
                        continue
                    # $_FILES bare form is an array, not a scalar source.
                    if uname == "$_FILES":
                        logger.debug("$_FILES blocked: bare form not a scalar source, vid=%d", up_vid)
                        continue
                    # Superglobal used as array-offset subscript key of a
                    # non-superglobal (e.g., $export_formats[$_GET['format']]).
                    # It selects a predefined value, not a direct data source.
                    if self._is_subscript_key_of_non_superglobal(up_vid):
                        continue
                    # Branch constraint check on the source variable itself.
                    # Even though the sink arg may have a different name, the
                    # source variable (e.g. $_GET['page']) might be directly
                    # constrained by an enclosing if(preg_match(...)) branch.
                    if uname and _vattr(uv, "label") == NodeLabel.IDENTIFIER.value:
                        src_branch_chain = self.get_branch_chain(up_vid)
                        if src_branch_chain:
                            for sbvid in src_branch_chain:
                                if self.check_branch_constraint(sbvid, uname):
                                    logger.debug(
                                        "source '%s' vid=%d blocked by branch constraint in %s('%s')",
                                        uname, up_vid,
                                        _vattr(self.graph.vs[sbvid], "type", ""),
                                        _vattr(self.graph.vs[sbvid], "condition", ""),
                                    )
                                    # This DFG path is safe — skip it, but
                                    # continue BFS in case other paths reach
                                    # an unconstrained source.
                                    break
                            else:
                                # No branch constraint blocked this source
                                # Function-level guard check (preg_match, etc.)
                                if self.language in ("python", "php") and uname.startswith("$"):
                                    _gname = self._extract_member_key(up_vid) or uname
                                    _gname = _gname.strip("'\"")
                                    if self._has_function_level_guard(up_vid, _gname):
                                        return self._cached(cache_key, AnalysisResult(
                                            code=-1,
                                            reason=f"source '{uname}' guarded by function-level validation",
                                            chain=[{"step": "source_guard", "vid": up_vid,
                                                    "name": uname, "code": -1}],
                                            path=new_path, expr_lineno=_vattr(uv, "lineno", 0)))
                                # If this node was sanitized by a safe-function
                                # reassignment, its taint_type was changed from
                                # 'source' to 'safe' by enrich_taint.
                                if _vattr(uv, "taint_type", "") == "safe":
                                    pass
                                else:
                                    logger.debug("source found '%s' vid=%d", uname, up_vid)
                                    return self._cached(cache_key, AnalysisResult(
                                        code=1, reason=f"superglobal '{uname}'",
                                        chain=[{"step": "dfg", "vid": up_vid, "name": uname, "code": 1}],
                                        path=new_path, expr_lineno=_vattr(uv, "lineno", 0)))
                        else:
                            # Function-level guard check (preg_match, etc.)
                            if self.language in ("python", "php") and uname.startswith("$"):
                                _gname = self._extract_member_key(up_vid) or uname
                                _gname = _gname.strip("'\"")
                                if self._has_function_level_guard(up_vid, _gname):
                                    return self._cached(cache_key, AnalysisResult(
                                        code=-1,
                                        reason=f"source '{uname}' guarded by function-level validation",
                                        chain=[{"step": "source_guard", "vid": up_vid,
                                                "name": uname, "code": -1}],
                                        path=new_path, expr_lineno=_vattr(uv, "lineno", 0)))
                            # If this node was sanitized by a safe-function
                            # reassignment, its taint_type was changed from
                            # 'source' to 'safe' by enrich_taint.
                            if _vattr(uv, "taint_type", "") == "safe":
                                pass
                            else:
                                logger.debug("source found '%s' vid=%d", uname, up_vid)
                                return self._cached(cache_key, AnalysisResult(
                                    code=1, reason=f"superglobal '{uname}'",
                                    chain=[{"step": "dfg", "vid": up_vid, "name": uname, "code": 1}],
                                    path=new_path, expr_lineno=_vattr(uv, "lineno", 0)))

                # Rule 1b: member/field identifier — check full_text and member
                # chain for source (e.g., environ → os.environ → source)
                if ulabel == NodeLabel.IDENTIFIER.value and utype in ("field", "property"):
                    # Fix 106 (CVE-2026-126482): BFS reached a $_FILES member
                    # node mid-walk (e.g. past a `?? null` wrapper — dfg
                    # attaches to the mid-chain node, the tmp_name leaf is a
                    # member-OUT child). The pb-entry pre-check never ran for
                    # it. Judge the uploaded-file tmp_name chain HERE.
                    _uf106 = self._uploaded_file_tmp_name_source(up_vid)
                    if _uf106:
                        return self._cached(cache_key, AnalysisResult(
                            code=1,
                            reason=(f"uploaded file path '{_uf106}' — file "
                                    f"content is attacker-controlled"),
                            chain=[{"step": "uploaded_file_source",
                                    "vid": up_vid, "name": _uf106, "code": 1}],
                            path=new_path,
                            expr_lineno=_vattr(uv, "lineno", 0)))
                    full_text = _vattr(uv, "full_text", "")
                    if full_text and full_text != uname:
                        if self._is_source_variable(
                                full_text,
                                _vattr(uv, "file_path", "") or _vattr(uv, "path", "")):
                            # Respect taint_type=safe from enrich_taint
                            if _vattr(uv, "taint_type", "") == "safe":
                                pass
                            elif self._get_member_chain_parent_taint(up_vid) == "safe":
                                pass
                            elif self._is_superglobal_member_blocked(up_vid):
                                pass
                            else:
                                logger.debug("source found via full_text '%s' vid=%d", full_text, up_vid)
                                return self._cached(cache_key, AnalysisResult(
                                    code=1, reason=f"superglobal '{full_text}' (via member '{uname}')",
                                    chain=[{"step": "dfg", "vid": up_vid,
                                            "name": full_text, "code": 1}],
                                    path=new_path, expr_lineno=_vattr(uv, "lineno", 0)))
                    # Reconstruct member chain (a.b.c → check "a.b.c", "a.b", "a")
                    chain_name = self._is_source_via_member_chain(up_vid, uname)
                    if chain_name:
                        # Respect taint_type=safe from enrich_taint.
                        # Check both this node and its superglobal parent.
                        if _vattr(uv, "taint_type", "") == "safe":
                            pass
                        elif self._get_member_chain_parent_taint(up_vid) == "safe":
                            pass
                        # $_SERVER/$_FILES have mixed controllability — check member chain
                        elif self._is_superglobal_member_blocked(up_vid):
                            pass
                        else:
                            logger.debug("source found via member chain '%s' vid=%d", chain_name, up_vid)
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=f"superglobal '{chain_name}' (via member chain from '{uname}')",
                                chain=[{"step": "dfg", "vid": up_vid,
                                        "name": chain_name, "code": 1}],
                                path=new_path, expr_lineno=_vattr(uv, "lineno", 0)))

                # Rule 2: constant — skip, keep searching
                if ulabel == NodeLabel.CONST.value:
                    # Fix 85b (CVE-2026-44566 Open WebUI): a CONST node that
                    # HAS dfg in-edges is a string-interpolation template
                    # (python f-string/JoinedStr: the normalizer links each
                    # interpolated expression into the const node via dfg).
                    # The old unconditional skip made every f-string a taint
                    # dead-end — `f"{DIR}/{file.filename}"` never traced back
                    # to its placeholders. A pure literal has NO dfg in-edges
                    # and stays terminal. Only enqueue the interpolated parts;
                    # the const itself is never a source.
                    _f85 = [s for s in self._get_dfg_sources(up_vid)
                            if s not in visited]
                    if _f85 and depth + 1 < max_depth:
                        for _f85v in _f85:
                            visited.add(_f85v)
                            queue.append((_f85v, depth + 1, new_path + [_f85v]))
                    continue

                # Rule 2b: binary_op / subscript / call / statement (e.g., sys.argv[0],
                # arr[key], obj.method(), echo expr) — check ast children for source
                # variable (the object being indexed/called).  DFG only flows
                # from the operator to its result; the indexed/called object is
                # connected via ast edges, not dfg.
                # Fix 68: framework method-call sources (Java) — the call's
                # own dotted name (request.getInputStream) IS the source.
                # Rule 2b below (a) only fires for binary_op/subscript/call
                # types (static_call misses it) and (b) only checks ast
                # children (the receiver identifier 'request'), so bare
                # receiver names miss member-registered sources.  Check the
                # call node's own name first, for every call form.
                # Fix 69: PHP framework method-call sources too.  A bare
                # method-call op node ('get') never carries the receiver; the
                # registry knows '$wp_query.get'.  Reconstruct $recv.method
                # from the ast callee + dfg receiver and consult the registry.
                if (ulabel == NodeLabel.OPERATOR.value
                        and utype in _CALL_TYPES
                        and self.language == 'php'):
                    _meth69 = ""
                    for _e69 in self._edge_out(up_vid, "ast"):
                        if _vattr(_e69, "role", "") == "callee":
                            _meth69 = _vattr(self.graph.vs[_e69.target], "name", "")
                            break
                    if _meth69:
                        _recv69 = ""
                        for _e69r in self._edge_in(up_vid, "dfg"):
                            _rv = self.graph.vs[_e69r.source]
                            if (_vattr(_rv, "label", "") == NodeLabel.IDENTIFIER.value
                                    and str(_vattr(_rv, "name", "")).startswith("$")):
                                _recv69 = _vattr(_rv, "name", "")
                                break
                        if _recv69:
                            _n69 = f"{_recv69}.{_meth69}"
                            if self._is_source_variable(_n69):
                                return self._cached(cache_key, AnalysisResult(
                                    code=1,
                                    reason=f"framework call source '{_n69}' (Fix 69)",
                                    chain=[{"step": "call_source", "vid": up_vid,
                                            "name": _n69, "code": -1}],
                                    path=[start_vid, up_vid],
                                    expr_lineno=_vattr(sv, "lineno", 0)))
                if (self.language == 'java'
                        and ulabel == NodeLabel.OPERATOR.value
                        and utype in _CALL_TYPES):
                    _c68 = _vattr(self.graph.vs[up_vid], "name", "")
                    if _c68 and "." in _c68 and self._is_java_call_source(_c68):
                        return self._cached(cache_key, AnalysisResult(
                            code=1,
                            reason=f"framework call source '{_c68}' (Fix 68)",
                            chain=[{"step": "call_source", "vid": up_vid,
                                    "name": _c68, "code": -1}],
                            path=[start_vid, up_vid],
                            expr_lineno=_vattr(sv, "lineno", 0)))
                # Fix 201a (CVE-2026-133677 Apache OFBiz 24.09): reads of an
                # OFBiz service method's Map parameter are request-parameter
                # sources.  The call's own dotted name alone proves nothing
                # ('context.get' collides with every Map.get); the proof is
                # graph-local — the enclosing function has a DispatchContext-
                # typed parameter and the receiver is one of its Map-typed
                # parameters (_ofbiz_service_context_call_source).
                if (self.language == 'java'
                        and ulabel == NodeLabel.OPERATOR.value
                        and utype in _CALL_TYPES):
                    _ob201 = self._ofbiz_service_context_call_source(up_vid)
                    if _ob201:
                        return self._cached(cache_key, AnalysisResult(
                            code=1,
                            reason=_ob201,
                            chain=[{"step": "ofbiz_service_context_source",
                                    "vid": up_vid,
                                    "name": _vattr(self.graph.vs[up_vid],
                                                   "name", ""),
                                    "code": 1}],
                            path=[start_vid, up_vid],
                            expr_lineno=_vattr(self.graph.vs[up_vid],
                                               "lineno", 0)))
                    # Fix 202 (CVE-2026-133731): an OFBiz entity query return
                    # (GenericValue) on a request-bound writable entity is an
                    # attacker-set store — the entity-auto service mapped
                    # request parameters onto those fields by name
                    # (_ofbiz_entity_query_return_source).
                    _ob202 = self._ofbiz_entity_query_return_source(up_vid)
                    if _ob202:
                        return self._cached(cache_key, AnalysisResult(
                            code=1,
                            reason=_ob202,
                            chain=[{"step": "ofbiz_entity_query_source",
                                    "vid": up_vid,
                                    "name": _vattr(self.graph.vs[up_vid],
                                                   "name", ""),
                                    "code": 1}],
                            path=[start_vid, up_vid],
                            expr_lineno=_vattr(self.graph.vs[up_vid],
                                               "lineno", 0)))
                # Fix 93 (CVE-2026-29080): python member-chain receiver
                # sources — `request.args.get('k')` is the canonical Flask
                # idiom, semantically `request.args['k']`.  The method-call op
                # node's name is only the bare method ('get') and the receiver
                # ('request.args') connects via a dfg edge, not ast — so Rule
                # 2b's ast-children scan below can never see it.  Rebuild the
                # receiver's member chain and consult the registry: an
                # accessor call on a source container returns source data.
                # Scoped to python (php has Fix 69 registry reconstruction).
                if (self.language == "python"
                        and ulabel == NodeLabel.OPERATOR.value
                        and utype == "method_call"):
                    for _e93 in self._edge_in(up_vid, "dfg"):
                        _rv93 = self.graph.vs[_e93.source]
                        if _vattr(_rv93, "label", "") != NodeLabel.IDENTIFIER.value:
                            continue
                        _rn93 = _vattr(_rv93, "name", "")
                        if not _rn93:
                            continue
                        if _vattr(_rv93, "taint_type", "") == "safe":
                            continue
                        _chain93 = self._is_source_via_member_chain(_e93.source, _rn93)
                        if _chain93:
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=f"superglobal '{_chain93}' via member-chain accessor call",
                                chain=[{"step": "member_chain_source", "vid": _e93.source,
                                        "name": _chain93, "code": 1}],
                                path=new_path + [_e93.source],
                                expr_lineno=_vattr(sv, "lineno", 0)))
                if (ulabel == NodeLabel.OPERATOR.value and utype in (
                    "binary_op", "subscript", "call",
                )):
                    # Fix 20b: redirect target pinned by constant prefix.
                    # './user.php?id=' . $_GET['id'] → only the query string
                    # is attacker-controlled; the Location base is a site-
                    # internal relative path.  Record the pinned node instead
                    # of returning immediately: suppression happens in the
                    # instance-level _cached gate, which path-checks every
                    # code=1 result — sinks with a fully-controlled sibling
                    # caller stay code=1 (path-sensitive).
                    if (_redirect_ctx and utype == "binary_op"
                            and self._redirect_base_pinned_by_const(up_vid)):
                        if up_vid in self._redirect_pin_blocked:
                            # Pass 2: this concat is pinned — taint must NOT
                            # travel through it.  Skip this upstream entirely
                            # so only independent fully-controlled paths can
                            # produce a code=1 on the re-run.
                            continue
                        self._redirect_pin_vids.add(up_vid)
                    # When tracing into a call's arguments, respect builtin_knowledge
                    # passthrough: only trace args that are in the passthrough list.
                    # This prevents false taint from non-data args (e.g. apply_filters
                    # hook name in arg0 when only arg1 flows to return).
                    _bk_passthrough = None
                    _is_safe_call = False
                    # Fix 191f (CVE-2025-67325): inside an upload DESTINATION
                    # walk, extension/filename extractors are NOT sanitizers —
                    # the extension they return IS the client-chosen payload.
                    # ``$ext = pathinfo($file['rename'], PATHINFO_EXTENSION);
                    #  $imgPath = $dir.($key+1).'.'.$ext;`` must stay tainted
                    # (QloApps qlohotelreview GT); outside this context both
                    # keep the builtin_knowledge safe=True verdict.
                    _extract191 = False
                    if utype == "call":
                        _callee = self._resolve_callee_name(up_vid)
                        if _callee:
                            _bk = self._load_builtin_knowledge(self.language)
                            if _bk and _callee in _bk:
                                _entry = _bk[_callee]
                                if isinstance(_entry, dict):
                                    _extract191 = self._is_upload_dst_filename_extractor(_callee)
                                    if _extract191:
                                        _bk_passthrough = {0}
                                    elif _entry.get("safe"):
                                        _is_safe_call = True
                                    elif not _entry.get("safe"):
                                        _bk_passthrough = set(_entry.get("passthrough", []))
                        # Also check function summary (user-defined functions
                        # whose return value was determined safe by
                        # build_function_summaries, e.g. checkbox→h→htmlspecialchars)
                        if not _is_safe_call and not _extract191:
                            _up_taint = _vattr(uv, "taint_type", "")
                            if _up_taint == "safe":
                                _is_safe_call = True
                            else:
                                # Check func_summary_type via use edge
                                for _ue in self._edge_out(up_vid, "use"):
                                    _fvid = _ue.target
                                    if _fvid < self.graph.vcount():
                                        _fv = self.graph.vs[_fvid]
                                        if _vattr(_fv, "func_summary_type", "") == "safe":
                                            # Fix 199b: python bare-name
                                            # fan-out needs unanimity.
                                            if (self.language == "python"
                                                    and not self._py_safe_veto_unanimous(up_vid)):
                                                break
                                            _is_safe_call = True
                                            break
                    for ae in self._edge_out(up_vid, "ast"):
                        # If this call's callee is a known safe function (sanitizer),
                        # skip all AST children — the return value is not tainted.
                        if _is_safe_call:
                            break
                        # Skip args not in passthrough when builtin_knowledge constrains flow
                        if _bk_passthrough is not None:
                            _role = _vattr(ae, "role", "")
                            _arg_idx = _vattr(ae, "arg_index", None)
                            if _role == "arg" and _arg_idx is not None and _arg_idx not in _bk_passthrough:
                                continue
                        child_vid = ae.target
                        # Fix 198b (CVE-2026-45744 Termix): TypeScript
                        # `obj[key]` — the index only SELECTS a value of
                        # obj; it is not a value source of the lookup result
                        # (`hosts[req.params.id]` is a table row).
                        if child_vid in self._ts_subscript_index_vids(up_vid):
                            continue
                        cv = self.graph.vs[child_vid]
                        child_name = _vattr(cv, "name", "")
                        child_type = _vattr(cv, "type", "")
                        child_label = _vattr(cv, "label", "")
                        # Skip safe function call children — their arguments
                        # are sanitized, so $_GET inside them is not a source.
                        if child_label == NodeLabel.OPERATOR.value and child_type in ("call", "method_call", "static_call"):
                            if self._is_safe_function_call(child_vid):
                                continue
                        # Direct name check
                        if self._is_source_variable(child_name):
                            # Respect taint_type=safe from enrich_taint
                            if _vattr(cv, "taint_type", "") == "safe":
                                continue
                            if self._is_superglobal_member_blocked(child_vid):
                                pass
                            else:
                                # Guard check for direct superglobal subscript source
                                if self.language in ("python", "php"):
                                    _gname = child_name.rsplit(".", 1)[-1] if "." in child_name else child_name
                                    _gname = _gname.strip("'\"")
                                    # For bare superglobals (e.g. "$_GET"), try to
                                    # extract the subscript key from member children
                                    # so the guard matches by key name (e.g. "dl").
                                    if _gname.startswith("$"):
                                        _member_key = self._extract_member_key(child_vid)
                                        if _member_key:
                                            _gname = _member_key
                                    if self._has_function_level_guard(child_vid, _gname):
                                        return self._cached(cache_key, AnalysisResult(
                                            code=-1,
                                            reason=f"source '{child_name}' guarded by function-level validation",
                                            chain=[{"step": "source_guard", "vid": child_vid,
                                                    "name": child_name, "code": -1}],
                                            path=new_path + [child_vid],
                                            expr_lineno=_vattr(cv, "lineno", 0)))
                                return self._cached(cache_key, AnalysisResult(
                                    code=1,
                                    reason=f"superglobal '{child_name}' via subscript",
                                    chain=[{"step": "subscript_source", "vid": child_vid,
                                            "name": child_name, "code": 1}],
                                    path=new_path + [child_vid],
                                    expr_lineno=_vattr(cv, "lineno", 0)))
                        # Member chain check (e.g., argv → sys.argv)
                        if child_label == NodeLabel.IDENTIFIER.value and child_type in ("field", "property"):
                            chain_name = self._is_source_via_member_chain(child_vid, child_name)
                            if chain_name:
                                # Respect taint_type=safe from enrich_taint.
                                # Check both the child (property) and the
                                # superglobal parent it chains to — enrich_taint
                                # marks the $_GET node as safe, not the property.
                                if _vattr(cv, "taint_type", "") == "safe":
                                    continue
                                _sg_parent_taint = self._get_member_chain_parent_taint(child_vid)
                                if _sg_parent_taint == "safe":
                                    continue
                                if self._is_superglobal_member_blocked(child_vid):
                                    pass
                                else:
                                    # Guard check: verify this superglobal member
                                    # isn't validated by a function-level preg_match
                                    # or type validation before reporting it as source.
                                    if self.language in ("python", "php"):
                                        # Extract member key from chain_name (e.g. "page" from "$_GET.page")
                                        _gname = chain_name.rsplit(".", 1)[-1] if "." in chain_name else chain_name
                                        _gname = _gname.strip("'\"")
                                        if self._has_function_level_guard(child_vid, _gname):
                                            return self._cached(cache_key, AnalysisResult(
                                                code=-1,
                                                reason=f"source '{chain_name}' guarded by function-level validation",
                                                chain=[{"step": "source_guard", "vid": child_vid,
                                                        "name": chain_name, "code": -1}],
                                                path=new_path + [child_vid],
                                                expr_lineno=_vattr(cv, "lineno", 0)))
                                    return self._cached(cache_key, AnalysisResult(
                                        code=1,
                                        reason=f"superglobal '{chain_name}' via subscript member chain",
                                        chain=[{"step": "subscript_source", "vid": child_vid,
                                                "name": chain_name, "code": 1}],
                                        path=new_path + [child_vid],
                                        expr_lineno=_vattr(cv, "lineno", 0)))

                # Rule 2c: operator(method_call/static_call) — JS-style member
                # chain where operator name IS the full dotted path
                # (e.g., "process.env.INPUT", "req.query.cmd").
                # The operator's name may directly match source_registry, or
                # we can reconstruct parent chain via incoming member edges.
                if ulabel == NodeLabel.OPERATOR.value and utype in (
                    "method_call", "static_call",
                ):
                    # Direct name check — operator name may be "process.env.INPUT"
                    if self._is_source_variable(uname):
                        return self._cached(cache_key, AnalysisResult(
                            code=1,
                            reason=f"superglobal '{uname}' (operator member chain)",
                            chain=[{"step": "dfg", "vid": up_vid,
                                    "name": uname, "code": 1}],
                            path=new_path,
                            expr_lineno=_vattr(uv, "lineno", 0)))
                    # Member chain reconstruction from operator
                    chain_name = self._is_source_via_member_chain(up_vid, uname)
                    if chain_name:
                        return self._cached(cache_key, AnalysisResult(
                            code=1,
                            reason=f"superglobal '{chain_name}' (operator member chain)",
                            chain=[{"step": "dfg", "vid": up_vid,
                                    "name": chain_name, "code": 1}],
                            path=new_path,
                            expr_lineno=_vattr(uv, "lineno", 0)))

                # Fix 78j (CVE-2026-41478): JS/TS property READ.  The JS
                # normalizer folds every MemberExpression into an operator
                # typed method_call — including pure reads like
                # `syncInfo.maxLoadedId` (no call parens).  Distinguisher:
                # a real call carries ast[arg] children, a read does not.
                # Without this guard the call rules (3/3b/4) treat the read
                # as an unresolved method call, record an inconclusive
                # fallback and skip its DFG upstream — every
                # tainted-property-read chain died at the read site.  Reads
                # must fall through to the generic BFS continuation and
                # Rule 5 member handling (base object via member edge).
                _js_prop_read = (
                    ulabel == NodeLabel.OPERATOR.value
                    and utype in _CALL_TYPES
                    and not any(
                        _vattr(_ae, "role", "") == "arg"
                        for _ae in self._edge_out(up_vid, "ast"))
                    and (_vattr(uv, "language", "")
                         or self.language or "") in (
                        "javascript", "typescript", "nodejs", "js")
                    and _vattr(uv, "raw_type", "") in (
                        "MemberExpression", "StaticMemberExpression",
                        "ComputedMemberExpression")
                )

                # Rule 3: repair function
                if ulabel == NodeLabel.OPERATOR.value and utype in _CALL_TYPES \
                        and not _js_prop_read:
                    callee = self._qualify_callee(
                        up_vid, self._resolve_callee_name(up_vid))
                    # Fix 169e (CVE-2024-44065): framework request-source
                    # accessor call — see _framework_source_callee.
                    if callee and self._framework_source_callee(callee):
                        return self._cached(cache_key, AnalysisResult(
                            code=1, reason=f"framework source member '{callee}' (Fix 169e)",
                            chain=[{"step": "framework_source_member", "vid": up_vid,
                                    "name": callee, "code": 1}],
                            path=new_path, expr_lineno=_vattr(uv, "lineno", 0)))
                    # Fix 52g: a repair call nested as an ARG of a non-safe
                    # outer call does not decide the outer return value
                    # (same semantics as the 52f safe short-circuit veto).
                    if callee and self._is_repair_function(callee):
                        _nested_arg = False
                        for _pe in self._edge_in(up_vid, "ast"):
                            if _vattr(_pe, "role", "") != "arg":
                                continue
                            _outer = self.graph.vs[_pe.source]
                            if (_vattr(_outer, "label", "") == NodeLabel.OPERATOR.value
                                    and _vattr(_outer, "type", "") in ("call", "method_call", "static_call")
                                    and _vattr(_outer, "taint_type", "") != "safe"
                                    and _pe.source != up_vid):
                                _nested_arg = True
                                break
                        if not _nested_arg:
                            # Fix 74: a repair verdict on ONE operand of a
                            # multi-source merge (concat operand, or an
                            # identifier with several assignments) must not
                            # decide the whole trace — sibling routes may
                            # still reach a source.  CVE-2026-41228:
                            # dirname(__DIR__, 2) . sprintf(..., $iso) —
                            # dirname was judged repair and returned code=2
                            # for the entire concat before the sprintf/$iso
                            # side was ever visited.  Record the proof and
                            # CONTINUE (same semantics as Fix 34c for
                            # assign-RHS repair); it only becomes the result
                            # at exhaustion, when every route ends clean.
                            _sib_sources = [
                                s for s in self._get_dfg_sources(cur_vid)
                                if s != up_vid]
                            if _sib_sources:
                                if repaired_result is None:
                                    repaired_result = AnalysisResult(
                                        code=2, reason=f"repair '{callee}' (sibling operands present)",
                                        chain=[{"step": "dfg", "vid": up_vid, "name": callee, "code": 2}],
                                        path=new_path, expr_lineno=_vattr(uv, "lineno", 0))
                                continue
                            return self._cached(cache_key, AnalysisResult(
                                code=2, reason=f"repair '{callee}'",
                                chain=[{"step": "dfg", "vid": up_vid, "name": callee, "code": 2}],
                                path=new_path, expr_lineno=_vattr(uv, "lineno", 0)))

                # Rule 3b: superglobal method call (e.g., request.GET.get() in Python)
                if ulabel == NodeLabel.OPERATOR.value and utype in _CALL_TYPES \
                        and not _js_prop_read:
                    # Rule 3a2: call to function with func_summary_type="safe"
                    # or taint_type="safe" on the function definition node.
                    # This catches user-defined sanitizer functions (e.g.,
                    # stripinput() that wraps htmlspecialchars) that were
                    # marked safe by build_function_summaries.
                    call_lang = _vattr(self.graph.vs[up_vid], "language", "")
                    # Fix 99 (CVE-2026-29080): source-receiver veto for the
                    # bare-name safe lookups below. `request.args.get('k')`
                    # binds the bare method name 'get' via its use edge to an
                    # unrelated same-language `def get()` marked safe
                    # (bare-name hijack, the FP/FP-blindness mirror of the
                    # sink short-name ban) — the safe verdict then kills the
                    # chain at its FIRST hop. An accessor call whose dfg
                    # receiver is a registry source container returns source
                    # data and can never be safe. Mirrors the repair-side
                    # source-registry veto (_is_repair_function).
                    _src_recv_99 = None
                    if (self.language == "python"
                            and ulabel == NodeLabel.OPERATOR.value
                            and utype == "method_call"):
                        for _e99 in self._edge_in(up_vid, "dfg"):
                            _rv99 = self.graph.vs[_e99.source]
                            if _vattr(_rv99, "label", "") != NodeLabel.IDENTIFIER.value:
                                continue
                            _rn99 = _vattr(_rv99, "name", "")
                            if not _rn99 or _vattr(_rv99, "taint_type", "") == "safe":
                                continue
                            _c99 = self._is_source_via_member_chain(_e99.source, _rn99)
                            if _c99:
                                _src_recv_99 = _c99
                                break
                    # Fix 131 (CVE-2026-111217 anchor W1): a safe-callee route
                    # must NOT terminate the whole walk when other routes are
                    # still pending.  Http::redirect($url)'s param node carries
                    # dfg in-edges from 13 call-site bindings; the BFS popped
                    # thread_actions.php:472's getCreateTicketUrl() (safe
                    # summary) before main.inc.php:43's tainted $_SERVER
                    # concat, so the first examined binding masked the tainted
                    # one — order-dependent blindness (osticket
                    # class.http.php:79 anchor row).  Defer the proof into
                    # repaired_result (Fix 34c exhausted-fallback family) and
                    # skip to the next queue item WITHOUT descending into the
                    # safe call's arguments (its params are sanitized by
                    # definition — walking them would FP every safe wrapper).
                    _route_safe_131 = False
                    for ue in self._edge_out(up_vid, "use"):
                        tgt = self.graph.vs[ue.target]
                        if _vattr(tgt, "label", "") != NodeLabel.FUNCTION.value:
                            continue
                        # In multi-language graphs, skip functions from
                        # other languages to prevent cross-language taint
                        # pollution (e.g. JS app.get safe blocking Python get).
                        tgt_lang = _vattr(tgt, "language", "")
                        if tgt_lang and tgt_lang != self.language:
                            continue
                        if not tgt_lang and call_lang and call_lang != self.language:
                            continue
                        # Skip functions with no file_path in multi-lang graphs;
                        # they are often cross-language ghost nodes (e.g. JS app.get
                        # linked to Python request.GET.get via name matching).
                        if not tgt_lang:
                            tgt_file = _vattr(tgt, "file_path", "") or _vattr(tgt, "path", "")
                            if not tgt_file:
                                continue
                        tgt_taint = _vattr(tgt, "taint_type", "")
                        tgt_summary = _vattr(tgt, "func_summary_type", "")
                        if (tgt_taint == "safe" or tgt_summary == "safe") \
                                and not _src_recv_99:
                            # Fix 142h: a different-class safe def on a
                            # python method_call that has a same-class def
                            # among its use targets is a bare-name hijack —
                            # the veto may not stand (and must not even
                            # defer this route); keep walking the
                            # remaining use targets.
                            _hj_142h = self._safe_veto_hijack_pred(up_vid, utype == "method_call")
                            if _hj_142h is not None and _hj_142h(ue.target):
                                continue
                            # Fix 199b (CVE-2026-7873 / GT CVE-2026-10561):
                            # the same identity question for the untyped /
                            # no-same-class-def shape — a safe use target
                            # defers this route only when every real
                            # same-named python def is safe.
                            if (self.language == "python"
                                    and not self._py_safe_veto_unanimous(up_vid)):
                                continue
                            # Fix 131: defer (see comment above) — stash the
                            # sanitation proof, keep walking sibling routes.
                            if repaired_result is None:
                                repaired_result = AnalysisResult(
                                    code=2, reason=f"safe function '{_vattr(tgt, 'name', '')}'",
                                    chain=[{"step": "dfg", "vid": up_vid,
                                            "name": _vattr(tgt, "name", ""), "code": 2}],
                                    path=new_path, expr_lineno=_vattr(uv, "lineno", 0))
                            _route_safe_131 = True
                            break
                        # Check all same-name function nodes for safe summary.
                        # PHP normalizer sometimes creates duplicate function
                        # nodes (definition vs reference). If ANY same-name
                        # node has summary=safe, treat as safe.
                        tgt_name = _vattr(tgt, "name", "")
                        if tgt_name and tgt_summary != "safe" and tgt_taint != "safe":
                            # Fix 53-perf: graph.vs.select(name=...) is a full
                            # O(V) scan fired per call-edge check; use the
                            # _nname index bucket instead.
                            for sv_vid in self._nname.get((NodeLabel.FUNCTION.value, tgt_name), []):
                                sv = self.graph.vs[sv_vid]
                                sv_lang = _vattr(sv, "language", "")
                                if sv_lang and sv_lang != self.language:
                                    continue
                                # Fix 61: language-less EXTERNAL stubs (e.g. JS
                                # express `app.get` synthesized into a mixed
                                # graph) must never contribute a safe verdict
                                # to another language's backtrace via the
                                # same-name shortcut. Only same-language
                                # definitions may declare a name "safe".
                                if not sv_lang and _vattr(sv, "is_external", False):
                                    continue
                                if _vattr(sv, "func_summary_type", "") == "safe" or _vattr(sv, "taint_type", "") == "safe":
                                    if _src_recv_99:
                                        # Fix 99 veto — source receiver; the
                                        # same-name safe def is a hijack.
                                        break
                                    # Fix 178c (CVE-2026-133637, Apache Struts
                                    # S2-081): java OWN-SOURCE veto.  The call
                                    # op carries its own taint_type="source"
                                    # from enrich_taint — for
                                    # `constraintViolation.getMessage()` that is
                                    # the Fix 79/178a typed-receiver proof
                                    # (receiver DECLARED as ConstraintViolation,
                                    # a registered type-qualified source member).
                                    # A same-NAME def that is not even a use
                                    # target of this call (here
                                    # ValidatorSupport.getMessage, summarised
                                    # "safe" because its body returns a field)
                                    # is a bare-name coincidence, not callee
                                    # identity (Fix 101 doctrine: a bare-name
                                    # 'safe' is a veto that needs identity
                                    # proof).  Letting it preempt Rule 3c killed
                                    # the GT chain on the full 6.12.0 tree
                                    # (BeanValidationInterceptor :138 → :141)
                                    # while the plugin-only mini fired — the
                                    # enrich annotation is the more specific
                                    # evidence for THIS call and wins.  The
                                    # direct use-target branch above is left
                                    # as is (its def IS bound to the call); the
                                    # python-scoped 99/142h vetoes keep their
                                    # own semantics.  Java-gated on purpose:
                                    # the PHP bare-name calibration (Fix 97/131)
                                    # is anchor-tested separately.
                                    if self.language == "java" and up_taint == "source":
                                        break
                                    # Fix 142h: same identity proof as the
                                    # direct branch — a different-class
                                    # same-name safe def may not veto a
                                    # python method_call that owns a
                                    # same-class def.
                                    _hj_142h = self._safe_veto_hijack_pred(up_vid, utype == "method_call")
                                    if _hj_142h is not None and _hj_142h(sv_vid):
                                        continue
                                    # Fix 199b: same-channel consistency —
                                    # the same-name shortcut is a veto too.
                                    if (self.language == "python"
                                            and not self._py_safe_veto_unanimous(up_vid)):
                                        continue
                                    if os.environ.get("KUNLUN_SAFE_DBG"):
                                        with open("/tmp/kunlun_safe_dbg.log", "a") as _f:
                                            _f.write("SAMENAME up=%d fn=%s\n" % (up_vid, tgt_name))
                                    # Fix 131: defer — same exhausted-fallback
                                    # treatment as the direct-callee branch.
                                    if repaired_result is None:
                                        repaired_result = AnalysisResult(
                                            code=2, reason=f"safe function '{tgt_name}' (via same-name lookup)",
                                            chain=[{"step": "dfg", "vid": up_vid,
                                                    "name": tgt_name, "code": 2}],
                                            path=new_path, expr_lineno=_vattr(uv, "lineno", 0))
                                    _route_safe_131 = True
                                    break
                        break  # only check first function target
                    if _route_safe_131:
                        # Fix 131: this route is provably clean — skip it (do
                        # NOT walk the safe call's arguments) and let the BFS
                        # try the remaining queue items; the stashed proof is
                        # returned only if every route ends clean.
                        continue

                    is_sg, sg_name = self._is_superglobal_method_call(up_vid)
                    if is_sg:
                        callee = self._resolve_callee_name(up_vid)
                        return self._cached(cache_key, AnalysisResult(
                            code=1,
                            reason=f"superglobal '{sg_name}' via method '{callee}'",
                            chain=[{"step": "sg_method", "vid": up_vid,
                                    "name": f"{sg_name}.{callee}", "code": 1}],
                            path=new_path, expr_lineno=_vattr(uv, "lineno", 0)))

                # Rule 3c: operator with taint_type="source" (enriched by knowledge_bridge)
                # e.g., std::env::var("INPUT") in Rust, document.cookie in JS
                if ulabel == NodeLabel.OPERATOR.value:
                    node_taint = _vattr(uv, "taint_type", "")
                    if node_taint == "source" or node_taint == "source:user":
                        # For user-defined source producers, try inline return
                        # analysis — the function body may sanitize the source
                        # (basename, md5, whitelist) before returning.
                        if node_taint == "source:user":
                            # Find function def via use edge
                            func_def_vid = None
                            for ue in self._edge_out(up_vid, "use"):
                                if _vattr(self.graph.vs[ue.target], "label") == NodeLabel.FUNCTION.value:
                                    func_def_vid = ue.target
                                    break
                            if func_def_vid is not None:
                                ret = self.analyze_function_return(up_vid, func_def_vid)
                                if ret is not None and not ret.is_controllable:
                                    return self._cached(cache_key, ret)
                                if ret is not None and ret.is_controllable:
                                    return self._cached(cache_key, ret)
                                # Inconclusive → fall through to default
                        return self._cached(cache_key, AnalysisResult(
                            code=1,
                            reason=f"source function '{uname}'",
                            chain=[{"step": "taint_source", "vid": up_vid,
                                    "name": uname, "code": 1}],
                            path=new_path, expr_lineno=_vattr(uv, "lineno", 0)))

                # Rule 4: function call — cg → function(taint_type) → parameter(passthrough_arg)
                if ulabel == NodeLabel.OPERATOR.value and utype in _CALL_TYPES \
                        and not _js_prop_read:
                    callee = self._resolve_callee_name(up_vid)

                    # Count actual args at the call site for overload resolution.
                    call_arg_count = 0
                    for _ae in self._edge_out(up_vid, "ast"):
                        if _vattr(_ae, "role", "") == "arg":
                            call_arg_count += 1

                    # 沿 use 边找到 function 定义节点，读 taint_type
                    func_taint = ""
                    func_vid = None
                    # Iterate ALL use-edge targets, prefer a function node
                    # that has a non-empty taint_type.  A call may have
                    # multiple use edges (e.g. a placeholder/external node
                    # plus the real definition); taking the first one blindly
                    # can miss safe/passthrough annotations on the real def.
                    # Also resolve overloads: prefer function defs whose
                    # parameter count matches the call site.
                    use_targets = list(self._edge_out(up_vid, "use"))
                    # Fix 142g (CVE-2026-104126 JumpServer): python
                    # self-method calls bind bare-name use edges to EVERY
                    # same-named def in the corpus.  `self.generate(path_dir)`
                    # inside JMSInventory picked NodeAssetsUtil.generate
                    # (arity 1 == 1 explicit arg, first in use order) over
                    # the true JMSInventory.generate(self, path_dir) — the
                    # implicit receiver slot skews arity and vertex order
                    # wins the tie.  Two python-scoped refinements:
                    # (a) a def whose first parameter is literally `self`
                    #     has one implicit receiver slot, so for
                    #     method_call sites its effective arity is
                    #     param_count-1;
                    # (b) a def owned by the SAME class as the call site
                    #     jumps the whole candidate queue (Fix 137f java
                    #     doctrine — enclosing-class-first resolution; the
                    #     same-class def IS the genuine callee, so its
                    #     annotations/vetoes also stand, Fix 101 asymmetry).
                    _call_cls_142g = None
                    _def_class_142g = None
                    if self.language == "python":
                        _hop = up_vid
                        for _ in range(24):
                            _pars = [e.source for e in self._edge_in(_hop, "own")] or \
                                [e.source for e in self._edge_in(_hop, "ast")]
                            if not _pars:
                                break
                            _hop = _pars[0]
                            if _vattr(self.graph.vs[_hop], "label", "") == "class":
                                _call_cls_142g = _hop
                                break

                        def _def_class_142g(fvid):
                            for pe in self._edge_in(fvid, "own"):
                                pl = _vattr(self.graph.vs[pe.source], "label", "")
                                if pl == "class":
                                    return pe.source
                                if pl == "function":
                                    for pe2 in self._edge_in(pe.source, "own"):
                                        if _vattr(self.graph.vs[pe2.source], "label", "") == "class":
                                            return pe2.source
                            return None
                    # Partition: matching param count vs non-matching
                    matching_arity = []
                    other = []
                    _same_class_142g = []
                    for ce in use_targets:
                        fv = self.graph.vs[ce.target]
                        if _vattr(fv, "label") != NodeLabel.FUNCTION.value:
                            continue
                        # Count function def parameters
                        param_count = sum(
                            1 for pe in self._edge_out(ce.target, "own")
                            if _vattr(self.graph.vs[pe.target], "label", "") == "parameter"
                        )
                        _eff_arity = param_count
                        if (self.language == "python"
                                and utype == "method_call"
                                and param_count >= 1):
                            _fp = None
                            for pe in self._edge_out(ce.target, "own"):
                                if _vattr(self.graph.vs[pe.target], "label", "") == "parameter":
                                    _fp = _vattr(self.graph.vs[pe.target], "name", "")
                                    break
                            if _fp == "self":
                                _eff_arity = param_count - 1
                        if (_call_cls_142g is not None
                                and _def_class_142g is not None
                                and _def_class_142g(ce.target) == _call_cls_142g):
                            _same_class_142g.append(ce)
                        elif _eff_arity == call_arg_count:
                            matching_arity.append(ce)
                        else:
                            other.append(ce)
                    # Search same-class targets first, then matching-arity,
                    # then fall back
                    for ce in _same_class_142g + matching_arity + other:
                        fv = self.graph.vs[ce.target]
                        ft = _vattr(fv, "taint_type", "") or _vattr(fv, "func_summary_type", "")  # Fix 46e-2
                        if ft:
                            # Found an annotated function — use it
                            func_vid = ce.target
                            func_taint = _vattr(fv, "taint_type", "") or ft
                            break
                        # Remember the first unannotated function as fallback
                        if func_vid is None:
                                func_vid = ce.target

                    # If the use-edge target has no taint annotation, follow
                    # alias edges to find the real function definition that
                    # does (e.g. placeholder node → alias → Core_Upgrader.upgrade).
                    # Fix 101 (CVE-2026-29080 gates): the alias-follow is a
                    # BARE-NAME match over a same-name hub — an external
                    # placeholder fans out to every same-named def in the
                    # corpus.  A 'safe' taint_type picked up that way is a
                    # VETO (kills the chain), so it needs identity proof, not
                    # a name coincidence: when the call site resolved a
                    # QUALIFIED callee (static Class::m / typed receiver),
                    # a bare-name alias target's 'safe' may not decide it
                    # (osticket: `Ticket::lookup($child[0])` was vetoed by
                    # ajax.orgs.php's unrelated zero-arg lookup() whose safe
                    # summary Fix 98a started syncing to taint_type —
                    # ticket-relations.inc.php:27/30 died).  source/passthrough
                    # annotations stay acceptable: over-approximation must
                    # favour detection; only vetoes require proof (same
                    # asymmetry as Fix 93/99).  Refined: the veto is skipped
                    # only when the safe def belongs to a DIFFERENT class than
                    # the callee's prefix — a same-class def is the genuine
                    # target and its veto stands.
                    _callee_qualified = isinstance(callee, str) and "." in callee
                    _callee_cls = callee.split(".", 1)[0] if _callee_qualified else None
                    if not func_taint and func_vid is not None:
                        for ae in self._edge_out(func_vid, "alias"):
                            av = self.graph.vs[ae.target]
                            if _vattr(av, "label") == NodeLabel.FUNCTION.value:
                                at = _vattr(av, "taint_type", "")
                                if at:
                                    if at == "safe" and _callee_qualified:
                                        # Class identity proof: the alias fanout
                                        # is bare-name, so a 'safe' def may only
                                        # veto a qualified callee when the def
                                        # belongs to the callee's own class
                                        # (OrgsAjaxAPI::lookup must not veto
                                        # Ticket::lookup).  A same-class def IS
                                        # the callee's def — veto stands.
                                        _av_cls = None
                                        for _oe in self._edge_in(ae.target, "own"):
                                            _pv = self.graph.vs[_oe.source]
                                            if _vattr(_pv, "label", "") == "class":
                                                _av_cls = _vattr(_pv, "name", "")
                                                break
                                        if _av_cls != _callee_cls:
                                            continue
                                    func_vid = ae.target
                                    func_taint = at
                                    break

                    # 如果 use 边没找到 function 定义，检查 call 节点自身的 taint 属性
                    # （builtin 函数调用被 enrich_taint 直接标注在 call 节点上）
                    if not func_taint:
                        func_taint = _vattr(uv, "taint_type", "")
                        if func_taint:
                            func_vid = up_vid

                    # Fix 81 (CVE-2026-32613): a builtin passthrough annotation
                    # on the CALL node wins over a name-matched def.  Java
                    # method calls like `source.toString()` bind their use
                    # edge to an unrelated same-name user def (bare-name
                    # cross-file hijack — kork has ~14 user toString defs,
                    # some safe-summarized as constant returns); that hijack
                    # then vetoes the chain as "safe" even though the java
                    # builtin catalog already annotated THIS call node as
                    # passthrough (receiver-derived String conversion).
                    # Scope: java + call node carries indexed passthrough.
                    if (self.language == "java"
                            and func_taint not in ("", "passthrough")
                            and _vattr(uv, "taint_type", "") == "passthrough"
                            and any(isinstance(i, int) for i in
                                    (_vattr(uv, "taint_passthrough", []) or []))):
                        func_vid = up_vid
                        func_taint = "passthrough"

                    # 4a: source — 函数本身产生可控数据
                    if func_taint == "source" or func_taint == "source:user":
                        # For user-defined source producers, try inline return analysis
                        if func_taint == "source:user" and func_vid is not None:
                            ret = self.analyze_function_return(up_vid, func_vid)
                            if ret is not None and not ret.is_controllable:
                                return self._cached(cache_key, ret)
                            if ret is not None and ret.is_controllable:
                                return self._cached(cache_key, ret)
                            # Inconclusive → fall through to default
                        return self._cached(cache_key, AnalysisResult(
                            code=1, reason=f"taint source '{callee}'",
                            chain=[{"step": "taint_source", "vid": func_vid,
                                    "name": callee, "code": 1}],
                            path=new_path,
                            expr_lineno=_vattr(uv, "lineno", 0)))

                    # 4b: safe — 函数过滤，不可控
                    # Fix 52h: a safe-marked call nested as an ARG of a
                    # non-safe outer call does not decide the outer return
                    # (trim inside Utility::getFilePath passthrough) — same
                    # veto as 52f/52g.
                    if func_taint == "safe":
                        _nested_arg = False
                        for _pe in self._edge_in(up_vid, "ast"):
                            if _vattr(_pe, "role", "") != "arg":
                                continue
                            _outer = self.graph.vs[_pe.source]
                            if (_vattr(_outer, "label", "") == NodeLabel.OPERATOR.value
                                    and _vattr(_outer, "type", "") in ("call", "method_call", "static_call")
                                    and _vattr(_outer, "taint_type", "") != "safe"
                                    and _pe.source != up_vid):
                                _nested_arg = True
                                break
                        if not _nested_arg:
                            # Fix 78i (CVE-2026-41478): a safe verdict on ONE
                            # branch must not decide the whole trace — the
                            # branch may be a single sanitized PART of a
                            # multi-part container (JS template literal:
                            # `...${db.sqlsanitize(tblName)}...${syncInfo.
                            # maxLoadedId}...` — the sqlsanitize part is
                            # safe, the maxLoadedId part is attacker SQL).
                            # Mirror Fix 34c: record the proof and CONTINUE
                            # so sibling routes keep tracing; the proof only
                            # becomes the verdict at exhaustion (all routes
                            # clean).  A genuinely-controllable sibling still
                            # returns immediately at its own rule hit.
                            if repaired_result is None:
                                repaired_result = AnalysisResult(
                                    code=-1, reason=f"taint safe '{callee}'",
                                    chain=[{"step": "taint_safe", "vid": func_vid,
                                            "name": callee, "code": -1}],
                                    path=new_path,
                                    expr_lineno=_vattr(uv, "lineno", 0))
                            continue

                    # Fix 46e-6: passthrough stub without a body carries no
                    # taint_passthrough/func_summary_pt (empty pt list below).
                    # Prefer a same-name definition WITH parameters that also
                    # carries a passthrough summary — its pt indices apply.
                    # Fix 46e-7: find_function_def is a graph-wide search;
                    # running it per method-call wedged the sink loop
                    # (12634 sinks × O(nodes)).  Memoize per stub vid.
                    if func_vid is not None:
                        _stub_pt = (_vattr(self.graph.vs[func_vid], "taint_passthrough", [])
                                    or _vattr(self.graph.vs[func_vid], "func_summary_pt", []))
                        if not _stub_pt and self.language == "php":
                            _memo = getattr(self, "_stub_pt_memo", None)
                            if _memo is None:
                                _memo = {}
                                self._stub_pt_memo = _memo
                            if func_vid in _memo:
                                _m = _memo[func_vid]
                                if _m is not None:
                                    func_vid = _m
                                    func_taint = "passthrough"
                            else:
                                _bare = callee.rsplit(".", 1)[-1] if callee else ""
                                _found = None
                                if _bare:
                                    for fv2 in self.find_function_def(_bare, from_vid=up_vid):
                                        if fv2 == func_vid:
                                            continue
                                        _pt2 = (_vattr(self.graph.vs[fv2], "taint_passthrough", [])
                                                or _vattr(self.graph.vs[fv2], "func_summary_pt", []))
                                        if _pt2:
                                            _found = fv2
                                            break
                                _memo[func_vid] = _found
                                if _found is not None:
                                    func_vid = _found
                                    func_taint = "passthrough"

                    # 4c: passthrough — 读 function.taint_passthrough 常驻属性
                    #     function.taint_passthrough 与 parameter.taint_type="passthrough_arg"
                    #     是同一数据的两个视图：反向分析走 function，正向分析走 parameter
                    #     形参 index → 映射到 call 的 ast[role=arg] → 追踪实参
                    # Fix 46e: build_function_summaries writes
                    # func_summary_type / func_summary_pt on function nodes,
                    # but the taint-attribute sync pass (scanner) only covers
                    # some same-name duplicates — use-edge targets can carry
                    # the summary without the taint attributes.  Accept both.
                    _fs_type = _vattr(self.graph.vs[func_vid], "func_summary_type", "") if func_vid is not None else ""
                    if (func_taint == "passthrough" or _fs_type == "passthrough") and func_vid is not None:
                        # 优先追溯 receiver passthrough (this/self)
                        if _vattr(self.graph.vs[func_vid], "taint_receiver_pt", False):
                            receiver_result = self._trace_call_receiver(
                                up_vid, callee, context_vid,
                                max(max_depth - depth, 24), new_path)
                            if receiver_result is not None:
                                return self._cached(cache_key, receiver_result)

                        # Fix 21b-2: array-callback functions (array_map etc.)
                        # pass elements through their CALLBACK (arg0).  When
                        # that callback resolves to a safe function (builtin
                        # safe like htmlspecialchars, or func_summary safe
                        # like dokuwiki hsc), every element of the result is
                        # sanitized — the passthrough route from arg1 must
                        # report repaired, not controllable.
                        if (callee in _ARRAY_CALLBACK_FUNCS
                                and self._callback_arg_is_safe(up_vid)):
                            return self._cached(cache_key, AnalysisResult(
                                code=2,
                                reason=(f"array elements sanitized by safe "
                                        f"callback through '{callee}'"),
                                chain=[{"step": "array_callback_safe",
                                        "vid": up_vid,
                                        "name": callee, "code": 2}],
                                path=new_path,
                                expr_lineno=_vattr(uv, "lineno", 0)))

                        # 位置参数 passthrough：读 function 节点的常驻属性
                        tp = _vattr(self.graph.vs[func_vid], "taint_passthrough", [])
                        if not tp:
                            tp = _vattr(self.graph.vs[func_vid], "func_summary_pt", [])  # Fix 46e
                        if not tp:
                            # Fix 80c (CVE-2026-32613): knowledge_bridge's
                            # builtin lookup writes taint_passthrough on the
                            # CALL node itself (e.g. Function.apply via
                            # receiver-declared-type lookup — kork
                            # stringExpressionPreprocessor.apply feeding SpEL
                            # parseExpression).  When the resolved func_vid
                            # is a shell stub that carries taint_type=
                            # "passthrough" but no positional indices (the
                            # scanner sync copies taint_type only), the
                            # call node's own annotation is the only place
                            # the indices exist — fall back to it.
                            tp = _vattr(uv, "taint_passthrough", []) or []
                        pt_param_indices: set[int] = set(
                            int(i) for i in tp if isinstance(i, int)
                        )
                        # Fix 81 (CVE-2026-32613): zero-arg java method calls —
                        # a catalog passthrough index [0] on `x.toString()` /
                        # `x.trim()` refers to the RECEIVER (the String/Object
                        # the result derives from), not a positional arg that
                        # doesn't exist.  Trace the receiver when the call has
                        # no positional args.
                        if (pt_param_indices
                                and self.language == "java"
                                and not any(_vattr(ae, "role", "") == "arg"
                                            for ae in self._edge_out(up_vid, "ast"))):
                            _recv81 = self._trace_call_receiver(
                                up_vid, callee, context_vid,
                                max(max_depth - depth, 24), new_path)
                            if _recv81 is not None and _recv81.is_controllable:
                                return self._cached(cache_key, _recv81)
                        # 映射到 call 的实参
                        if pt_param_indices:
                            # Fix 224e: carry the derived call site into the
                            # sub-pb — the walk path does not survive the
                            # parameters_back boundary, and without the call
                            # context Rule 0 merges every call site's actual
                            # into the formal's verdict.
                            _f24f = self._get_enclosing_func_vid(up_vid)
                            _c24f = (self._derive_callsite(_f24f, path, context_vid)
                                     if _f24f is not None else None)
                            _ctx24f = _c24f if _c24f is not None else context_vid
                            arg_counter = 0
                            _pt224_seen = 0
                            _pt224_clean = True
                            for ae in self._edge_out(up_vid, "ast"):
                                if _vattr(ae, "role") != "arg":
                                    continue
                                idx = _vattr(ae, "index")
                                actual_idx = int(idx) if idx else arg_counter
                                if actual_idx in pt_param_indices:
                                    arg_vid = ae.target
                                    # Fix 42h: skip PHP array-literal pseudo-calls
                                    # ('array()' renders as a call node).  A
                                    # literal default like GetPayload(k, [])
                                    # carries no taint; tracing it only wedges
                                    # the BFS on the 'array' empty shell and
                                    # masks the receiver-member route the 4d
                                    # body trace would find.
                                    _av_type = _vattr(self.graph.vs[arg_vid], "type", "")
                                    _av_name = _vattr(self.graph.vs[arg_vid], "name", "")
                                    if (self.language == "php"
                                            and _av_type in ("call", "method_call")
                                            and _av_name == "array"):
                                        _pt224_seen += 1
                                        arg_counter += 1
                                        continue
                                    # Try tracing arg_vid directly via dfg first;
                                    # only fall back to _find_identifier_by_name (which
                                    # searches the whole graph by name) when the arg has
                                    # no local dfg sources (e.g. bare unbound identifier).
                                    # Fix 106: inside a file-content reader's path arg,
                                    # $_FILES[...]['tmp_name'] is an uploaded-file
                                    # source (content, not path, is attacker data).
                                    _reader_ctx = callee in _FILE_CONTENT_READERS
                                    if _reader_ctx:
                                        self._file_read_arg_depth += 1
                                    try:
                                        dep_res = self.parameters_back(
                                            arg_vid, _ctx24f,
                                            max(max_depth - depth, 24))
                                        if dep_res is None or not dep_res.is_controllable:
                                            arg_name = _vattr(self.graph.vs[arg_vid], "name", "")
                                            if arg_name and dep_res is None:
                                                dep_vid = self._find_identifier_by_name(
                                                    arg_name, context_vid)
                                                if dep_vid is not None:
                                                    dep_res = self.parameters_back(
                                                        dep_vid, _ctx24f,
                                                        max(max_depth - depth, 24))
                                    finally:
                                        if _reader_ctx:
                                            self._file_read_arg_depth -= 1
                                    # Fix 224b: track pt-arg cleanliness for the
                                    # negative-proof fallback below (code -1/2 =
                                    # proven clean; const args reach here as -1).
                                    _pt224_seen += 1
                                    if dep_res is None or getattr(dep_res, "code", None) not in (-1, 2):
                                        _pt224_clean = False
                                    if dep_res is not None and dep_res.is_controllable:
                                                # Branch scope isolation: if the
                                                # source identifier is outside the
                                                # current branch but up_vid is inside,
                                                # the definition may have been overridden
                                                # inside the branch.
                                                dep_chain = self.get_branch_chain(arg_vid)
                                                cur_chain = self.get_branch_chain(up_vid)
                                                if cur_chain and not set(dep_chain) & set(cur_chain):
                                                    pass  # skip — dep outside branch scope
                                                else:
                                                    return self._cached(cache_key, dep_res)
                                arg_counter += 1

                            # Fix 224b: negative proof — a resolved-pt call
                            # whose pt args all trace clean proves the return
                            # is clean (pt = authoritative return dependency
                            # set).  Only plain calls (no receiver channel);
                            # surfaces at BFS exhaustion as code=-1 so the
                            # lookup-at-controlled-key family (pfSense
                            # config_get_path) goes silent instead of
                            # unconfirm.  Unknown/inconclusive args block the
                            # conclusion.
                            if (_pt224_seen and _pt224_clean
                                    and clean_call_fallback is None
                                    and utype == "call"
                                    and func_taint not in ("source", "source:user")):
                                clean_call_fallback = AnalysisResult(
                                    code=-1,
                                    reason=(f"call '{callee}' return derives "
                                            f"only from clean pt args"),
                                    chain=[{"step": "pt_clean_call",
                                            "vid": up_vid, "name": callee,
                                            "code": -1}],
                                    path=new_path,
                                    expr_lineno=_vattr(uv, "lineno", 0))

                    # 4d-pre: For method calls, check if the callee's member chain
                    # root is a registered framework source (e.g. request.input,
                    # $request.query).  If so, the return value is controllable —
                    # no need to trace into the (unresolvable) framework method.
                    if (utype in ("method_call", "static_call")
                            and self._source_registry is not None):
                        _callee_vid = None
                        for _ae in self._edge_out(up_vid, "ast"):
                            if _vattr(_ae, "role") == "callee":
                                _callee_vid = _ae.target
                                break
                        if _callee_vid is not None:
                            _src_chain = self._is_source_via_member_chain(
                                _callee_vid, callee)
                            if _src_chain:
                                return self._cached(cache_key, AnalysisResult(
                                    code=1,
                                    reason=f"framework source '{_src_chain}'",
                                    chain=[{"step": "framework_source",
                                            "vid": up_vid,
                                            "name": _src_chain, "code": 1}],
                                    path=new_path,
                                    expr_lineno=_vattr(uv, "lineno", 0)))

                    # 4d: graph-based function trace (unknown or no taint attribute)
                    # Skip if use-edge already resolved the callee — re-searching by
                    # short-name search would match unrelated same-named methods across classes.
                    # BUT: if use-edge found a placeholder node (no taint annotation),
                    # still try find_function_def to locate the real definition.
                    # Fix 42g: also admit PASSTHROUGH callees.  The positional
                    # passthrough summary ([1] for GetPayload) only covers the
                    # $default fallback arg; when every pt arg traces
                    # inconclusive (e.g. GetPayload('src_by', []) → array()),
                    # the real taint route is the function BODY's receiver
                    # member read ($this->payload[$key]) — reachable only via
                    # analyze_function_return.  Arriving here already means no
                    # pt arg was controllable (4c returns immediately on
                    # controllable), so the body trace can only add signal.
                    # Fix 42v: preg_replace with a whitelist charset-strip
                    # pattern ('#[^a-z0-9@ _\-\.]#i') is a sanitizer — the
                    # output only contains characters from the class, so no
                    # attacker-controlled metacharacters survive.  Detect
                    # BEFORE the general function trace so the call's DFG
                    # upstream (the tainted subject) is NOT followed.
                    if (callee == "preg_replace"
                            and self._preg_replace_whitelist_pattern(up_vid)):
                        return self._cached(cache_key, AnalysisResult(
                            code=2,
                            reason="whitelist charset strip (preg_replace "
                                   "negated-charclass pattern) sanitizes input",
                            chain=[{"step": "sanitizer", "vid": up_vid,
                                    "name": "preg_replace", "code": 2}],
                            path=new_path,
                            expr_lineno=_vattr(uv, "lineno", 0)))
                    # Fix 52q: builtin passthrough annotations live on the
                    # CALL node itself (knowledge_bridge._enrich_from_builtin
                    # writes taint_type/taint_passthrough there).  When the
                    # use-edge target is an unannotated shell (excluded
                    # vendor stub), honor the call node's own annotation.
                    if (not func_taint
                            and _vattr(uv, "taint_type", "") == "passthrough"):
                        func_vid = up_vid
                        func_taint = "passthrough"
                        # Fix 79 (CVE-2026-32613): consume the annotation
                        # HERE. The primary passthrough block (Rule 4, which
                        # reads taint_receiver_pt / taint_passthrough) runs
                        # EARLIER in this loop iteration and its condition
                        # could no longer fire once func_taint was empty at
                        # that point — so a call node annotated by
                        # knowledge_bridge (e.g. `e.getValue()` with declared
                        # receiver type Map.Entry) fell through to
                        # "unresolved method" and killed the chain.
                        if _vattr(uv, "taint_receiver_pt", False):
                            _r79 = self._trace_call_receiver(
                                up_vid, callee, context_vid,
                                max(max_depth - depth, 24), new_path)
                            if _r79 is not None:
                                return self._cached(cache_key, _r79)
                        _tp79 = _vattr(uv, "taint_passthrough", []) or []
                        # Fix 93c: 'all' = 无界元数透传（str.format）——
                        # 全实参递归，不做索引过滤（int('all') 会抛 ValueError）。
                        _tp_all79 = "all" in _tp79
                        if _tp79 and not _tp_all79:
                            _ac79 = 0
                            for _ae79 in self._edge_out(up_vid, "ast"):
                                if _vattr(_ae79, "role") != "arg":
                                    continue
                                _ix79 = _vattr(_ae79, "index")
                                _ai79 = int(_ix79) if _ix79 else _ac79
                                _ac79 += 1
                                if _ai79 in set(int(i) for i in _tp79):
                                    _ar79 = self.parameters_back(
                                        _ae79.target, context_vid=up_vid,
                                        max_depth=max(max_depth - depth, 6))
                                    if _ar79.is_controllable or _ar79.is_repaired:
                                        _ar79.path = new_path + _ar79.path
                                        return self._cached(cache_key, _ar79)
                        elif _tp_all79:
                            # Fix 93c: 'all' — every positional arg flows into
                            # the return value; recurse on ALL of them.
                            for _ae79 in self._edge_out(up_vid, "ast"):
                                if _vattr(_ae79, "role") != "arg":
                                    continue
                                _ar79 = self.parameters_back(
                                    _ae79.target, context_vid=up_vid,
                                    max_depth=max(max_depth - depth, 6))
                                if _ar79.is_controllable or _ar79.is_repaired:
                                    _ar79.path = new_path + _ar79.path
                                    return self._cached(cache_key, _ar79)
                    if callee and callee not in self._call_stack and (
                            func_vid is None or not func_taint
                            or func_taint == "passthrough"):
                        # Prefer the use-edge-resolved func_vid when available —
                        # it's the precise target of this call.  Only fall back
                        # to short-name search when no use-edge target exists.
                        # Fix 42f: PHP method calls often bind their use edge
                        # to a bare-name placeholder stub (no taint, no body)
                        # while the real definition — an inherited base-class
                        # method like Apbd_Wps_APIBase.GetPayload — carries the
                        # passthrough/safe annotation.  When the use-edge
                        # target is an unannotated empty shell, also search by
                        # short name and prefer an annotated definition;
                        # identical-arity same-file defs still win (overloads).
                        if func_vid is not None:
                            # Fix 46e-4: a node carrying a func_summary
                            # annotation is NOT an empty shell even when its
                            # taint_type attribute was not synced — but a
                            # stub with a summary and zero own-children still
                            # has no body to trace; prefer a same-name def
                            # that HAS parameters (the real body).
                            _fv_summary = _vattr(self.graph.vs[func_vid],
                                                 "func_summary_type", "")
                            _fv_has_body = any(
                                True for _pe in self.graph.es.select(
                                    _source=func_vid, label="own")
                                if _vattr(self.graph.vs[_pe.target], "label", "")
                                in ("return", "parameter"))
                            _fv_is_shell = not func_taint and not _fv_has_body
                            if (_fv_is_shell
                                    and self.language == "php"):
                                # Fix 52c: also search same-name real
                                # bodies when the stub carries NO summary
                                # (file-only shell nodes have own=∅ and
                                # func_summary=None — previously the
                                # summary guard skipped the body lookup).
                                # stub carries summary but no body — search
                                # same-name defs with a real body
                                _bare = callee.rsplit(".", 1)[-1]
                                _body_defs = [
                                    fv for fv in self.find_function_def(_bare, from_vid=up_vid)
                                    if fv != func_vid and any(
                                        True for _pe in self.graph.es.select(
                                            _source=fv, label="own")
                                        if _vattr(self.graph.vs[_pe.target], "label", "")
                                        in ("parameter", "return"))
                                ]
                                if _body_defs:
                                    func_vid = _body_defs[0]
                                    func_taint = (_vattr(self.graph.vs[func_vid], "taint_type", "")
                                                  or _vattr(self.graph.vs[func_vid], "func_summary_type", ""))
                                    _fv_is_shell = False
                            if _fv_is_shell and self.language == "php":
                                # callee may be receiver-qualified ('$this.
                                # GetPayload') — strip to the bare method
                                # name for the definition search.
                                _bare = callee.rsplit(".", 1)[-1]
                                _extra = [fv for fv in self.find_function_def(
                                    _bare, from_vid=up_vid)
                                    if fv != func_vid
                                    and _vattr(self.graph.vs[fv], "taint_type", "")]
                                if _extra:
                                    func_vid = _extra[0]
                                    func_taint = _vattr(
                                        self.graph.vs[func_vid], "taint_type", "")
                            func_vids = [func_vid]
                        else:
                            func_vids = self.find_function_def(callee, from_vid=up_vid)
                        if func_vids:
                            # 引用参数（如 &$option）的值来自调用者，
                            # analyze_function_return 会从 return 值追溯函数内部
                            # 导致调用者变量通过引用参数的错误跨参数 taint 传播。
                            _has_ref_param = any(
                                _vattr(self.graph.vs[pv], "is_reference", "")
                                for pv in self._esrc.get("own", {}).get(func_vids[0], [])
                                if _vattr(self.graph.vs[pv], "label", "") == "parameter"
                            )
                            if _has_ref_param:
                                # Treat like inconclusive: stop taint propagation
                                if inconclusive_fallback is None:
                                    inconclusive_fallback = AnalysisResult(
                                        code=3,
                                        reason=f"function '{callee}' has reference param — skip inline return trace",
                                        chain=[{"step": "ref_param_skip", "vid": up_vid,
                                                "name": callee, "code": 3}],
                                        path=new_path,
                                        expr_lineno=_vattr(uv, "lineno", 0))
                                continue
                            self._call_stack.append(callee)
                            try:
                                ret = self.analyze_function_return(up_vid, func_vids[0])
                            finally:
                                self._call_stack.pop()
                            if ret.is_controllable or ret.is_repaired:
                                ret.path = new_path + ret.path
                                return self._cached(cache_key, ret)
                            if ret.has_deps:
                                # Fix 52k: deps name resolution needs the
                                # CALLER's scope.  When context_vid is None
                                # (top-level pb), derive it from the call
                                # site: walk ast parents up to the enclosing
                                # function node.
                                _ctx52k = context_vid
                                if _ctx52k is None:
                                    # statements hang off the enclosing
                                    # function via OWN edges (not ast), so
                                    # walk both incoming edge kinds
                                    _hop = up_vid
                                    for _ in range(24):
                                        _pars = [e.source for e in self._edge_in(_hop, "ast")]
                                        if not _pars:
                                            _pars = [e.source for e in self._edge_in(_hop, "own")]
                                        if not _pars:
                                            break
                                        _hop = _pars[0]
                                        if _vattr(self.graph.vs[_hop], "label", "") == NodeLabel.FUNCTION.value:
                                            _ctx52k = _hop
                                            break
                                # Fix 224e: resolve dep values against the
                                # CALL SITE being evaluated — passing the
                                # function node as context leaves Rule 0
                                # without a call site and it merges every
                                # caller's actual (fixture :21 leaked '$def'
                                # ← :41's $_POST['d'] this way).
                                _f52k24e = self._get_enclosing_func_vid(up_vid)
                                _c52k24e = (self._derive_callsite(_f52k24e, path, context_vid)
                                            if _f52k24e is not None else None)
                                _ctxdep24e = _c52k24e if _c52k24e is not None else _ctx52k
                                for dep_name in ret.deps:
                                    dep_vid = self._find_identifier_by_name(
                                        dep_name, _ctx52k)
                                    # Fix 52n: caller-scope fallback — dep name
                                    # may live outside the derived ctx (52l
                                    # recursion crosses frames); global lookup.
                                    if dep_vid is None and _ctx52k is not None:
                                        dep_vid = self._find_identifier_by_name(dep_name, None)
                                    if dep_vid is not None:
                                        # Fix 53-perf: hard frame cap.  This
                                        # dep-chasing recursion (52k) computes
                                        # max_depth - depth, but `depth` is the
                                        # BFS hop count which resets per frame
                                        # — the budget did NOT shrink across
                                        # recursive frames and hm115534 hit
                                        # 2400+ stack frames (mutual pb↔pb via
                                        # deps).  Cap by an explicit frame
                                        # counter instead: each nested dep
                                        # resolution consumes 6 frames of the
                                        # budget, bottoming out at 6.
                                        _dep_budget = max(6, (max_depth - depth) - 6 * getattr(self, "_pb_dep_depth", 0))
                                        _pd = getattr(self, "_pb_dep_depth", 0)
                                        self._pb_dep_depth = _pd + 1
                                        try:
                                            # Fix 224e: resolve the dep at the
                                            # DERIVED CALL SITE, not the
                                            # function node — passing _ctx52k
                                            # (function) leaves Rule 0 without
                                            # a call site and it merges every
                                            # caller's actual again (fixture
                                            # :21 leak channel #3).
                                            dep_res = self.parameters_back(
                                                dep_vid, _ctxdep24e, _dep_budget)
                                        finally:
                                            self._pb_dep_depth = _pd
                                        if dep_res.is_controllable:
                                            return self._cached(cache_key, dep_res)
                            # Rule 4d-2: if analyze_function_return returned
                            # inconclusive because the function def is an
                            # empty shell (no return nodes, no params), this
                            # is an unresolved external/framework method call.
                            # Its return value should NOT inherit taint from
                            # its call arguments — doing so causes false
                            # positives where e.g. $entity = $repo->find($id)
                            # inherits taint from $id (which traces back to
                            # $request) even though find() queries the
                            # database and returns a fresh object.
                            if (ret.code == 3 and func_vid is not None
                                    and not ret.reason.startswith("No return")):
                                pass  # has return nodes but inconclusive — allow fallthrough
                            elif ret.code == 3 and func_vid is not None:
                                # Fix 50-11: unresolved/empty-shell call —
                                # check the call's own args first. A render/
                                # transform helper (highlight, escaper...)
                                # whose argument traces to a source returns
                                # source-derived data (passthrough). Only
                                # when some arg itself resolves code=1 do we
                                # report controllable — keeps the 4d-2 FP
                                # guard (find($id) etc.) since $id alone
                                # rarely... actually $id IS tainted there.
                                # Scope to XSS-ish sink flow: require the
                                # arg's chain to hit an annotated file-scoped
                                # source (React/Vue props) or superglobal,
                                # decided by full pb() on the arg.
                                # Fix 92 (CVE-2026-33078 roxy-wi): ORM
                                # query-builder methods (peewee / SQLAlchemy /
                                # Django ``Model.select().where(tainted)``)
                                # return PARAMETERIZED query objects — tainted
                                # args are bound as SQL parameters, the query
                                # object itself is not injectable. Skip the
                                # arg passthrough for these unresolved library
                                # builders, else every following
                                # ``query.execute()`` inherits arg taint and
                                # reports SQLi (roxy-wi corpus: 12 ORM FPs).
                                # Generic names whose return legitimately
                                # carries tainted data (str.join, str.replace,
                                # dict.get/filter/values, set.union) are
                                # deliberately NOT in this set.
                                _orm_builder = callee.rsplit(".", 1)[-1] in _ORM_QUERY_BUILDER_METHODS
                                _pt_hit = None
                                # Fix 167h3 (2026-12-02): _rep167h MUST be
                                # initialized here, outside the
                                # ``if not _orm_builder`` branch.  The 167h
                                # repaired-algebra below is evaluated for
                                # ORM-builder callees too (e.g. a plain
                                # ``.update()`` matched by the Fix 92 set),
                                # and an unbound local raised NameError
                                # inside the enclosing try — the whole
                                # unresolved-call analysis aborted and the
                                # taint chain through it was lost.
                                # Live proof: langflow repro
                                # file_content_retriever.py:171
                                # (txt_path.write_text) disappeared on
                                # 6c204197 and returns with this line
                                # (probe unbound167: "UNBOUND update
                                # lang=python"); TREE2 FastMCP pair and
                                # the full REPRO gate are the
                                # regression guards.
                                _rep167h = None
                                # NOTE (Fix 130 investigation, 2026-11-20): do
                                # NOT exclude 'array' pseudo-calls here.  The
                                # array-literal arg scan is the ONLY channel
                                # that evaluates an array literal's VALUE
                                # taint (elements connect via ast only, no dfg
                                # element edges) — excluding it killed the
                                # froxlor CVE-2026-41229 userdata-write and
                                # CakePHP DboSource repros (elements trace to
                                # sources intra-function, no param crossing).
                                # The osticket +458 anchor burst blamed on
                                # this branch was actually the Fix 42 G3
                                # stub-intersection hole (see Fix 130).
                                if not _orm_builder:
                                    _dbg_pbarms = os.environ.get("KM_DBG_PBARMS")
                                    # Fix 167g (CVE-2026-32871 FastMCP): the
                                    # unresolved-call arg passthrough must
                                    # respect builtin_knowledge passthrough
                                    # indices — an argument NOT in the list
                                    # never flows into the call's return.
                                    # str.replace(old, new) embeds only the
                                    # REPLACEMENT (arg 1): a tainted f-string
                                    # key as arg 0 (FastMCP _build_url's
                                    # `placeholder` built from the tainted
                                    # path-param NAME) leaked through
                                    # `.replace(placeholder, ...)` and kept
                                    # the FIXED (quote-encoded) tree firing
                                    # httpx.Request.  Plain calls consult
                                    # KNOWLEDGE[<callee>], method calls
                                    # KNOWLEDGE['__method__.<callee>'] — the
                                    # 167b widening of __method__.replace to
                                    # ["this", 1] becomes live here.  Python-
                                    # gated: PHP/Java tables keep their legacy
                                    # walk-everything semantics (anchor-safe);
                                    # callees without a knowledge entry are
                                    # unfiltered (legacy behavior).
                                    _bkpt_167g = None
                                    if self.language == "python":
                                        try:
                                            _cal167 = self._resolve_callee_name(up_vid)
                                            if _cal167:
                                                _bk167 = self._load_builtin_knowledge(self.language)
                                                if _bk167:
                                                    _ent167 = None
                                                    if utype == OperatorType.METHOD_CALL.value:
                                                        # Fix 167i (CVE-2026-32871 FastMCP):
                                                        # _resolve_callee_name renders method
                                                        # calls receiver-qualified
                                                        # ("path_params.items", "quote.replace"),
                                                        # so the __method__.<name> lookup
                                                        # missed for every non-bare resolution
                                                        # and the passthrough filter + 167h
                                                        # receiver walk never armed — the
                                                        # empty-shell fallback then severed
                                                        # loop-target binding (param_value
                                                        # stayed inconclusive past a tainted
                                                        # .items()) and hid the quote() repair
                                                        # on chained calls.  Use the METHOD
                                                        # TAIL segment: __method__.<tail> is
                                                        # keyed by the bare method name.
                                                        _mk167 = f"__method__.{_cal167.rsplit('.', 1)[-1]}"
                                                        if _mk167 in _bk167:
                                                            _ent167 = _bk167[_mk167]
                                                    elif _cal167 in _bk167:
                                                        _ent167 = _bk167[_cal167]
                                                    if (isinstance(_ent167, dict)
                                                            and not _ent167.get("safe")):
                                                        _bkpt_167g = set(
                                                            _ent167.get("passthrough", []))
                                        except Exception:
                                            _bkpt_167g = None
                                    # Fix 167h (CVE-2026-32871 FastMCP): the
                                    # passthrough index set may name the
                                    # RECEIVER slot ('this') — the arg loop
                                    # below only visits role=arg children,
                                    # so the receiver channel was never
                                    # walked even when the knowledge entry
                                    # certifies the result embeds it.
                                    # FastMCP's fixed tree:
                                    # quote(str(param_value), safe="")
                                    #   .replace(".", "%2E") — the receiver
                                    # of the inner .replace IS the quote()
                                    # repair call; skipping it made the
                                    # body chain inconclusive and the afr
                                    # deps fallback resurrected the taint
                                    # past the sanitizer (fixed tree kept
                                    # firing httpx.Request).  Resolve the
                                    # receiver vid here, walk it after the
                                    # args, and carry BOTH verdicts:
                                    # code=1 (taint) into _pt_hit, code=2
                                    # (proven repair) into _rep167h.
                                    _recv167h = None
                                    if (self.language == "python"
                                            and utype == OperatorType.METHOD_CALL.value
                                            and _bkpt_167g is not None
                                            and "this" in _bkpt_167g):
                                        try:
                                            for _ae in self._edge_out(up_vid, "ast"):
                                                if _vattr(_ae, "role", "") != "receiver":
                                                    continue
                                                _rv167h = _ae.target
                                                if _vattr(self.graph.vs[_rv167h], "label", "") in (
                                                        NodeLabel.IDENTIFIER.value,
                                                        NodeLabel.OPERATOR.value):
                                                    _recv167h = _rv167h
                                                break
                                        except Exception:
                                            _recv167h = None
                                    _rep167h = None
                                    try:
                                        for _ae in self._edge_out(up_vid, "ast"):
                                            if _vattr(_ae, "role", "") != "arg":
                                                continue
                                            if _bkpt_167g is not None:
                                                _aidx167 = _vattr(_ae, "arg_index", None)
                                                if isinstance(_aidx167, str):
                                                    try:
                                                        _aidx167 = int(_aidx167)
                                                    except (TypeError, ValueError):
                                                        _aidx167 = None
                                                if (_aidx167 is not None
                                                        and _aidx167 not in _bkpt_167g):
                                                    continue
                                            _av = _ae.target
                                            if _vattr(self.graph.vs[_av], "label", "") in (
                                                    NodeLabel.IDENTIFIER.value, NodeLabel.OPERATOR.value):
                                                _pr = self.parameters_back(_av, context_vid=up_vid)
                                                if _dbg_pbarms and str(callee) in _dbg_pbarms.split(","):
                                                    print(f"[PBA] callee={callee!r} "
                                                          f"arg={_vattr(self.graph.vs[_av], 'name', '')!r} "
                                                          f"code={getattr(_pr, 'code', None)} "
                                                          f"reason={getattr(_pr, 'reason', None)!r}")
                                                if _pr.code == 1:
                                                    _pt_hit = (_av, _pr)
                                                    break
                                                # Fix 167h: a proven repair on a
                                                # passthrough member must not
                                                # vanish into inconclusive (the
                                                # empty-shell fallback below
                                                # records inconclusive AFTER
                                                # this block and beats any
                                                # exhaustion-level repair).
                                                # Collected here, decided after
                                                # all members are walked.
                                                if (_pr.code == 2
                                                        and _rep167h is None
                                                        and self.language == "python"):
                                                    _rep167h = (_av, _pr)
                                    except Exception:
                                        _pt_hit = None
                                    # Fix 167h: walk the receiver when the
                                    # knowledge entry certifies 'this' flows
                                    # into the result.  Bounded like every
                                    # other recursive member walk; the loop
                                    # phi cycle (url_path = url_path.replace(
                                    # ...)) terminates via the max_depth
                                    # floor, never recursion.
                                    if (_recv167h is not None and _pt_hit is None):
                                        try:
                                            _prr167h = self.parameters_back(
                                                _recv167h, context_vid=up_vid,
                                                max_depth=max(max_depth - depth, 6))
                                            if _prr167h is not None:
                                                if _prr167h.code == 1:
                                                    _pt_hit = (_recv167h, _prr167h)
                                                elif (_prr167h.code == 2
                                                        and _rep167h is None):
                                                    _rep167h = (_recv167h, _prr167h)
                                        except Exception:
                                            pass
                                if _pt_hit is not None:
                                    _av, _pr = _pt_hit
                                    return self._cached(cache_key, AnalysisResult(
                                        code=1,
                                        reason=f"unresolved call passthrough: arg traces to source ({_pr.reason[:60]})",
                                        chain=[{"step": "call_arg", "vid": _av,
                                                "name": _vattr(self.graph.vs[_av], "name", ""), "code": 1}] + _pr.chain[:2],
                                        path=new_path + [_av],
                                        expr_lineno=_vattr(self.graph.vs[up_vid], "lineno", 0)))
                                # Fix 167h (CVE-2026-32871 FastMCP): passthrough
                                # algebra.  The passthrough index set (or, for
                                # unfiltered callees, the walked args) IS the
                                # certified dataflow into this call's return.
                                # All members walked, none traces to a source
                                # (no code=1), at least one carries a PROVEN
                                # repair (code=2) — the return is repaired.
                                # Without this, the repair died at the
                                # empty-shell inconclusive fallback and the
                                # caller-side channels (afr deps, 52k dep
                                # chase) resurrected the taint past the
                                # sanitizer: FastMCP's fixed tree kept
                                # reporting httpx.Request because
                                # quote(str(param_value), safe="") was
                                # invisible once its member verdict turned
                                # inconclusive.  code=1 always wins first
                                # (checked above); this only fires on the
                                # no-taint-found path.  Python-gated like
                                # 167g (PHP/Java tables keep legacy
                                # walk-everything semantics, anchor-safe).
                                # Fix 167h2 (regression, 2026-12-02): the
                                # comment above claimed python-gating but
                                # the code was NOT gated (only
                                # _bkpt_167g/_recv167h were) — PHP
                                # unresolved-call passthroughs hitting ANY
                                # arg code=2 short-circuited to "repaired"
                                # BEFORE the 145c receiver passthrough and
                                # the remaining PHP fallback channels could
                                # establish controllability, killing TP
                                # chains corpus-wide (anchor osticket task
                                # 8564 -17 rows: 16x CVI 1000 XSS +
                                # class.cli.php:104 1017 + i18n.php:314
                                # 10003; repro CalDAVProvider 1008,
                                # EmployerService 1006, MySQLi 1006 all
                                # 1→0).  Both the recording above and this
                                # return now carry the language gate;
                                # MySQLi mini A/B (task 8569 HEAD=1 row,
                                # 8572 ungated=0, 8573 gated=1) is the
                                # causality proof.
                                if (_rep167h is not None
                                        and self.language == "python"):
                                    _av, _pr = _rep167h
                                    return self._cached(cache_key, AnalysisResult(
                                        code=2,
                                        reason=f"unresolved call passthrough: member repaired ({_pr.reason[:60]})",
                                        chain=[{"step": "call_arg_repaired", "vid": _av,
                                                "name": _vattr(self.graph.vs[_av], "name", ""), "code": 2}] + _pr.chain[:2],
                                        path=new_path + [_av],
                                        expr_lineno=_vattr(self.graph.vs[up_vid], "lineno", 0)))
                                # Fix 145c (CVE-2026-124468 OpenEMR): php
                                # receiver passthrough on stub-bound method
                                # calls — the 137h doctrine generalized from
                                # java `x.get(k)` to any php method whose
                                # callee is an empty shell (no file-backed
                                # def among the use targets).  The generic
                                # BFS treats a call op as a semantic
                                # boundary: only ARGS cross (the passthrough
                                # above), the RECEIVER dfg edge is never
                                # walked.  But an object constructed from
                                # attacker data and then dereferenced
                                # (`$frag = build($searchParams);
                                # $sql .= $frag->getFragment()`) returns
                                # object STATE — the same passthrough
                                # doctrine the args enjoy.  Gate: receiver
                                # must itself resolve code=1 (proven taint),
                                # so this can never manufacture a verdict,
                                # only carry an existing one across the
                                # accessor hop.
                                if (self.language == "php"
                                        and utype == OperatorType.METHOD_CALL.value):
                                    _argset_145 = set()
                                    try:
                                        for _ae in self._edge_out(up_vid, "ast"):
                                            if _vattr(_ae, "role", "") == "arg":
                                                _argset_145.add(_ae.target)
                                    except Exception:
                                        _argset_145 = set()
                                    _recv_145 = None
                                    try:
                                        for _re in self._edge_in(up_vid, "dfg"):
                                            _rsrc = _re.source
                                            if _rsrc in _argset_145:
                                                continue
                                            _rl = _vattr(self.graph.vs[_rsrc], "label", "")
                                            if _rl not in (NodeLabel.IDENTIFIER.value,
                                                           NodeLabel.PARAMETER.value):
                                                continue
                                            _recv_145 = _rsrc
                                            break
                                    except Exception:
                                        _recv_145 = None
                                    if _recv_145 is not None:
                                        _rr145 = self.parameters_back(
                                            _recv_145, context_vid=up_vid)
                                        if _rr145 is not None and _rr145.code == 1:
                                            return self._cached(cache_key, AnalysisResult(
                                                code=1,
                                                reason=f"receiver passthrough: ({getattr(_rr145, 'reason', '')[:70]})",
                                                chain=[{"step": "call_receiver", "vid": _recv_145,
                                                        "name": _vattr(self.graph.vs[_recv_145], "name", ""), "code": 1}] + (_rr145.chain or [])[:2],
                                                path=new_path + [_recv_145],
                                                expr_lineno=_vattr(self.graph.vs[up_vid], "lineno", 0)))
                                # Fix 137h (CVE-2026-83542 OFBiz): java
                                # container READ through a bodyless hub.
                                # ``x.get(k)`` bound to an external stub must
                                # not be an opaque unresolved call: with the
                                # Fix 137b write-back edges the RECEIVER
                                # itself can resolve to a source, and a Map
                                # read returns the stored value — propagate
                                # the receiver's verdict instead of returning
                                # code=3. Without this the screen-context
                                # chain died at context.get(
                                # "mainDecoratorLocation") with
                                # "unresolved method 'get'" while the
                                # container was provably tainted (putAll of
                                # request.getParameterMap()).
                                if (callee.rsplit(".", 1)[-1] == "get"
                                        and _vattr(uv, "language", "") == "java"):
                                    _arg_vids137h = set()
                                    try:
                                        for _ae in self._edge_out(up_vid, "ast"):
                                            if _vattr(_ae, "role", "") == "arg":
                                                _arg_vids137h.add(_ae.target)
                                    except Exception:
                                        _arg_vids137h = set()
                                    _recv_hit = None
                                    try:
                                        for _re in self._edge_in(up_vid, "dfg"):
                                            _rsrc = _re.source
                                            if _rsrc in _arg_vids137h:
                                                continue
                                            _rl = _vattr(self.graph.vs[_rsrc], "label", "")
                                            if _rl not in (NodeLabel.IDENTIFIER.value,
                                                           NodeLabel.PARAMETER.value,
                                                           NodeLabel.OPERATOR.value):
                                                continue
                                            if (_rl == NodeLabel.IDENTIFIER.value
                                                    and str(self.graph.vs[_rsrc]["name"] or "")
                                                    == str(callee).rsplit(".", 1)[-1]):
                                                continue  # the callee identifier itself
                                            _rr = self.parameters_back(_rsrc, context_vid=up_vid)
                                            if _rr.code == 1:
                                                _recv_hit = (_rsrc, _rr)
                                                break
                                    except Exception:
                                        _recv_hit = None
                                    if _recv_hit is not None:
                                        _rsrc, _rr = _recv_hit
                                        return self._cached(cache_key, AnalysisResult(
                                            code=1,
                                            reason=f"container read: receiver traces to source ({_rr.reason[:60]})",
                                            chain=[{"step": "container_read", "vid": _rsrc,
                                                    "name": _vattr(self.graph.vs[_rsrc], "name", ""),
                                                    "code": 1}] + _rr.chain[:2],
                                            path=new_path + [_rsrc],
                                            expr_lineno=_vattr(uv, "lineno", 0)))
                                # Fix 193a (CVE-2026-57308 Apache Syncope): java
                                # receiver passthrough on unresolved method
                                # calls — the 145c php doctrine.  JPAAuditEventDAO
                                # builds `queryString += " ORDER BY " +
                                # pageable.getSort().stream().map(clause ->
                                # ...).collect(Collectors.joining(","))` and
                                # hands it to createNativeQuery; `pageable` is
                                # a proven-tainted parameter (cg-bound from
                                # the REST handler), but every hop is an
                                # external Spring Data / JDK stream method
                                # bound to an empty-shell stub and none takes
                                # a tainted ARG, so the arg walk found nothing
                                # and the chain parked at `collect` while the
                                # receiver was provably tainted.  Walk the
                                # receiver (dfg in-edge that is not an ast arg
                                # of this op) and carry its code=1.  Gate:
                                # receiver must itself resolve code=1 — this
                                # never manufactures a verdict, it only carries
                                # one across the accessor hop; boolean/int/
                                # Class accessors (length, isEmpty, ...) are
                                # excluded (_JAVA_RECEIVER_PT_NON_VALUE_TAILS).
                                if (self.language == "java"
                                        and utype in (OperatorType.METHOD_CALL.value,
                                                      OperatorType.STATIC_CALL.value)
                                        and callee.rsplit(".", 1)[-1]
                                        not in _JAVA_RECEIVER_PT_NON_VALUE_TAILS):
                                    _arg_vids193 = set()
                                    try:
                                        for _ae in self._edge_out(up_vid, "ast"):
                                            if _vattr(_ae, "role", "") == "arg":
                                                _arg_vids193.add(_ae.target)
                                    except Exception:
                                        _arg_vids193 = set()
                                    # Fix 193b (CVE-2026-57308 Apache Syncope):
                                    # the java receiver DFG is bidirectional
                                    # (call op ↔ receiver param), so this walk
                                    # must not re-enter a node that an
                                    # ENCLOSING receiver frame is still
                                    # resolving.  `pageable.getSort().
                                    # stream().map().collect()`'s receiver
                                    # walk reached the `pageable` parameter,
                                    # whose BFS walked straight back into the
                                    # same call op, whose receiver walk
                                    # re-entered `pageable` — 691 nested
                                    # queries until the hop budget died and
                                    # the real call-site binding (code=1 from
                                    # `pageable(auditQuery)`) was never
                                    # dequeued.  The outer frame owns that
                                    # question and keeps exploring its other
                                    # branches, so a re-entry adds nothing.
                                    _rs_stack193 = getattr(self, "_pb_recv_stack", None)
                                    if _rs_stack193 is None:
                                        _rs_stack193 = set()
                                        self._pb_recv_stack = _rs_stack193
                                    _recv_hit193 = None
                                    try:
                                        _tail193 = str(callee).rsplit(".", 1)[-1]
                                        for _re in self._edge_in(up_vid, "dfg"):
                                            _rsrc = _re.source
                                            if _rsrc in _arg_vids193:
                                                continue
                                            _rl = _vattr(self.graph.vs[_rsrc], "label", "")
                                            if _rl not in (NodeLabel.IDENTIFIER.value,
                                                           NodeLabel.PARAMETER.value,
                                                           NodeLabel.OPERATOR.value):
                                                continue
                                            if (_rl == NodeLabel.IDENTIFIER.value
                                                    and str(self.graph.vs[_rsrc]["name"] or "")
                                                    == _tail193):
                                                continue  # the callee identifier itself
                                            if _rsrc in _rs_stack193:
                                                continue  # receiver cycle (Fix 193b)
                                            # Full frame budget (like 137h): the
                                            # receiver may sit several cg hops
                                            # from the source (handler → logic
                                            # → DAO), a 6-frame floor parks it.
                                            _rs_stack193.add(_rsrc)
                                            try:
                                                _rr = self.parameters_back(
                                                    _rsrc, context_vid=up_vid)
                                            finally:
                                                _rs_stack193.discard(_rsrc)
                                            if _rr.code == 1:
                                                _recv_hit193 = (_rsrc, _rr)
                                                break
                                    except Exception:
                                        _recv_hit193 = None
                                    if _recv_hit193 is not None:
                                        _rsrc, _rr = _recv_hit193
                                        return self._cached(cache_key, AnalysisResult(
                                            code=1,
                                            reason=f"receiver passthrough (java): ({_rr.reason[:70]})",
                                            chain=[{"step": "call_receiver", "vid": _rsrc,
                                                    "name": _vattr(self.graph.vs[_rsrc], "name", ""),
                                                    "code": 1}] + (_rr.chain or [])[:2],
                                            path=new_path + [_rsrc],
                                            expr_lineno=_vattr(uv, "lineno", 0)))
                                # Empty shell: no return, no params, no taint
                                # annotation. Stop taint propagation through
                                # this call's DFG upstream.
                                # Fix 52p: PHP array literals render as
                                # pseudo-call nodes named 'array' (42h).  They
                                # are constants, not callees — an empty-array
                                # coalesce fallback (getData() ?? []) must not
                                # poison the chain with an unresolved-method
                                # verdict.
                                # Fix 142j (CVE-2026-104126): python container
                                # MUTATORS (update/append/extend/insert/add/
                                # setdefault) write their arguments INTO the
                                # receiver — Fix 142f links the call op to the
                                # receiver's DEF and the dict-literal member
                                # reads aggregate ON the call op.  Skipping the
                                # op's DFG upstream severed that arg→container
                                # write-back whenever a foreign same-name def
                                # made the call resolve "empty-shell-
                                # inconclusive": ``host.update({'address':
                                # asset.address, ...})`` went code=3
                                # "unresolved method 'host.update'" and the
                                # whole asset.address source leg died (ladD
                                # L254 vs mini code=1).  Mutator args ARE real
                                # sources of the container's value — keep
                                # walking upstream (fallback stays recorded
                                # for exhaustion).
                                _py_mut_142j = (
                                    (self.language or "") == "python"
                                    and _vattr(uv, "type", "") == "method_call"
                                    and str(callee).rsplit(".", 1)[-1]
                                    in _PY_CONTAINER_MUTATORS_142J)
                                # Fix 191g (CVE-2025-67325): inside the
                                # DESTINATION-path walk of an upload sink an
                                # unresolved method is a filename TRANSFORM,
                                # not a fresh-object accessor.  QloApps
                                # qlohotelreview builds the extension through
                                # ``Tools::strtolower(Tools::substr(
                                # $_FILES[$k]['name'][$i], -5))``; PrestaShop
                                # generates the ``Tools extends ToolsCore``
                                # alias at runtime, so only ToolsCore is on
                                # disk and the static call never resolves —
                                # the extension leg died inconclusive and the
                                # whole destination path fell back to "safe"
                                # through a sibling arithmetic leg.  The 4d-2
                                # doctrine (``$repo->find($id)`` returns a
                                # fresh object) governs general code; this
                                # walk is already scoped to an upload
                                # DESTINATION path, where a transform of the
                                # client filename keeps the attacker-chosen
                                # extension.  Proven taint only: the arg must
                                # itself resolve code=1, so the rule can
                                # never manufacture a verdict.
                                if (self.language == "php"
                                        and getattr(self, "_upload_dst_arg_depth", 0) > 0):
                                    for _ae191g in self._edge_out(up_vid, "ast"):
                                        if _vattr(_ae191g, "role", "") != "arg":
                                            continue
                                        _av191g = _ae191g.target
                                        if _vattr(self.graph.vs[_av191g], "label", "") not in (
                                                NodeLabel.IDENTIFIER.value,
                                                NodeLabel.OPERATOR.value):
                                            continue
                                        _pr191g = self.parameters_back(
                                            _av191g, context_vid=up_vid,
                                            max_depth=max(max_depth - depth, 6))
                                        if _pr191g is not None and _pr191g.code == 1:
                                            return self._cached(cache_key, AnalysisResult(
                                                code=1,
                                                reason=(f"upload-dst transform '{callee}' "
                                                        f"passes arg taint "
                                                        f"({_pr191g.reason[:60]})"),
                                                chain=[{"step": "upload_dst_transform",
                                                        "vid": _av191g,
                                                        "name": _vattr(self.graph.vs[_av191g],
                                                                       "name", ""),
                                                        "code": 1}] + (_pr191g.chain or [])[:2],
                                                path=new_path + [_av191g],
                                                expr_lineno=_vattr(uv, "lineno", 0)))
                                if callee == "array" or _py_mut_142j:
                                    pass
                                elif inconclusive_fallback is None:
                                    inconclusive_fallback = AnalysisResult(
                                        code=3,
                                        reason=f"unresolved method '{callee}' — return inconclusive",
                                        chain=[{"step": "unresolved_method", "vid": up_vid,
                                                "name": callee, "code": 3}],
                                        path=new_path,
                                        expr_lineno=_vattr(uv, "lineno", 0))
                                if not _py_mut_142j:
                                    continue  # skip DFG upstream of this call node

                    # Rule 4e: unknown function call — the callee is not in
                    # builtin_knowledge and analyze_function_return was
                    # inconclusive.  Don't continue BFS through this call
                    # operator's DFG upstream (function arguments are NOT
                    # automatically the return value's data-flow source).
                    # This prevents false positives where an unknown lookup
                    # function (e.g. getItem(userKey)) causes the key's taint
                    # to propagate to the return value.
                    if ulabel == NodeLabel.OPERATOR.value and utype in _CALL_TYPES and crossed_function_boundary:
                        # Check both callee short name and qualified op_name
                        # against builtin_knowledge to avoid false positives
                        # on known functions like os.path.join.
                        _op_name = _vattr(uv, "name", "")
                        _known = self._is_known_callee(callee) or self._is_known_callee(_op_name)
                        # Fix 52z-5: a project-defined method invoked as
                        # $this->method() resolves to a '$this.xxx' callee
                        # that matches no builtin entry — but a real body
                        # exists in the graph.  Strip the receiver prefix
                        # and look for a function def by short name; found
                        # → not unknown, let the DFG/afr machinery (4d)
                        # handle it instead of poisoning the chain here.
                        if not _known and callee and "." in str(callee):
                            _short = str(callee).rsplit(".", 1)[-1].strip()
                            # Fix 128 (perf): memoized "exists a function with
                            # this short name that owns a body" — was a linear
                            # scan over every function node per PB frame.
                            if _short and self._fn_with_body_by_name(_short):
                                _known = True
                        # If callee came from an ambiguous alias (multiple
                        # different resolved_names), don't trust it as known
                        # — the real callee might be different.
                        if _known and callee:
                            for ue in self._edge_out(up_vid, "use"):
                                _an = set()
                                for ae in self._edge_out(ue.target, "alias"):
                                    rn = _vattr(ae, "resolved_name", "")
                                    if rn and " " not in rn:
                                        _an.add(rn)
                                if len(_an) > 1:
                                    _known = False
                                    break
                        if not _known:
                            if inconclusive_fallback is None:
                                inconclusive_fallback = AnalysisResult(
                                    code=3,
                                    reason=f"unknown function '{callee}' — return inconclusive",
                                    chain=[{"step": "unknown_func", "vid": up_vid,
                                            "name": callee, "code": 3}],
                                    path=new_path,
                                    expr_lineno=_vattr(uv, "lineno", 0))
                            continue  # skip DFG upstream of this call node

                # Rule 6: branch constraint — identifier inside a branch
                # whose condition constrains this variable to a safe value.
                # Always use the current BFS node's branch chain (more precise
                # than sink's chain for nested branch scenarios).
                # BUT: only check if the current node's branch chain shares
                # at least one branch with the start_vid's chain.  A variable
                # in a *different* code block should not inherit constraints
                # from unrelated branches.  (Fixes cross-block DFG chain
                # pollution — e.g. C's linear cmd→cmd→cmd DFG links that
                # span multiple independent if/else blocks.)
                if ulabel == NodeLabel.IDENTIFIER.value and uname:
                    cur_branch_chain = self.get_branch_chain(up_vid)
                    if cur_branch_chain:
                        # Scope gate: skip if no shared branch with start,
                        # EXCEPT when the BFS already crossed a function
                        # boundary (Fix 20a): the caller-side guard branch
                        # wraps the *argument* node feeding the callee —
                        # e.g. if(path_is_safe($target)) { delete_folder(
                        # $target); } — and the sink lives in a different
                        # file, so branch chains can never intersect there.
                        if not (set(cur_branch_chain) & sink_branch_set) \
                                and not crossed_function_boundary:
                            pass  # different code block, no constraint
                        else:
                            # Same branch scope — check constraints
                            # Skip if in ternary iffalse (not constrained)
                            in_ternary_false = False
                            innermost_cur = cur_branch_chain[0]
                            cbtype = _vattr(self.graph.vs[innermost_cur],
                                           "type", "").lower()
                            if cbtype == "ternary" and self._is_in_ternary_iffalse(
                                    up_vid, innermost_cur):
                                in_ternary_false = True

                            if not in_ternary_false:
                                # Check ALL branches in the node's chain,
                                # not just the innermost one. A variable can
                                # be protected by a parent branch constraint.
                                _bg195_skip = False
                                for branch_vid in cur_branch_chain:
                                    if self.check_branch_constraint(
                                            branch_vid, uname):
                                        _bg195 = AnalysisResult(
                                            code=-1,
                                            reason=f"branch constraint on "
                                                   f"'{uname}' in "
                                                   f"{_vattr(self.graph.vs[branch_vid], 'type', '')} "
                                                   f"('{_vattr(self.graph.vs[branch_vid], 'condition', '')}')",
                                            chain=[{"step": "branch_constraint",
                                                    "vid": branch_vid,
                                                    "name": uname,
                                                    "code": -1}],
                                            path=new_path,
                                            expr_lineno=_vattr(uv, "lineno", 0))
                                        # Fix 195b (CVE-2026-9198 Langflow): the guarded node may be
                                        # ONE caller's actual of a formal parameter reached over a function
                                        # boundary.  The param's dfg in-edges are per-caller bindings, so
                                        # the branch guard is a PER-CALLER verdict and must not decide the
                                        # parameter for every other caller: lfx/custom/validate.py
                                        # `exec(code_obj)` takes `code` from api/v1/validate.py
                                        # `validate_code(code.code)` (request body) AND from
                                        # template_validation.py `validate_code(code_value)` inside
                                        # `if code_value and isinstance(code_value, str)`.  The guarded
                                        # caller, reached first, returned -1 for the whole walk while PB
                                        # started AT the parameter still said code=1 (same definition, two
                                        # verdicts).  Keep the -1 as the exhausted fallback and let the
                                        # sibling callers' actuals be explored like any other BFS branch;
                                        # a controllable sibling wins, an all-guarded parameter still ends
                                        # at the same -1 (single-caller Fix 20a outcome unchanged).
                                        # python-gated: validated on python corpora only.
                                        if (crossed_function_boundary
                                                and self.language == "python"
                                                and _vattr(self.graph.vs[cur_vid], "label", "")
                                                == NodeLabel.PARAMETER.value):
                                            if (param_fallback is None
                                                    or str(param_fallback.reason or "").startswith(
                                                        "unresolved entry parameter")):
                                                param_fallback = _bg195
                                            _bg195_skip = True
                                            break
                                        return self._cached(cache_key, _bg195)
                                if _bg195_skip:
                                    continue

                # Continue BFS
                if ulabel in (NodeLabel.IDENTIFIER.value,
                              NodeLabel.OPERATOR.value,
                              NodeLabel.RETURN.value,
                              NodeLabel.PARAMETER.value):
                    if depth + 1 < max_depth:
                        queue.append((up_vid, depth + 1, new_path))

                # Rule 5: member access — e.g. $_GET['id'] or $obj->prop
                # The identifier 'id' is the property/key, track back via
                # member edge to find the object node ($_GET).
                # Support nested member chains: $_FILES['uploaded']['tmp_name']
                # → member chain tmp_name←uploaded←$_FILES
                if ulabel == NodeLabel.IDENTIFIER.value and _vattr(uv, "type") in ("field", "property"):
                    cur_member = up_vid
                    for _ in range(10):
                        member_edges = list(self._edge_in(cur_member, "member"))
                        if not member_edges:
                            break
                        obj_vid = member_edges[0].source
                        obj_v = self.graph.vs[obj_vid]
                        obj_name = _vattr(obj_v, "name", "")
                        obj_label = _vattr(obj_v, "label", "")
                        obj_type = _vattr(obj_v, "type", "")
                        if self._is_source_variable(obj_name):
                            # $_SERVER/$_FILES have mixed controllability — check member chain
                            if self._is_superglobal_member_blocked(cur_member):
                                break
                            # Subscript key of non-superglobal (e.g., $arr[$_GET['x']])
                            if self._is_subscript_key_of_non_superglobal(obj_vid):
                                break
                            # If this node was sanitized by a safe-function
                            # reassignment, its taint_type was changed from
                            # 'source' to 'safe' by enrich_taint.
                            if _vattr(obj_v, "taint_type", "") == "safe":
                                break
                            # Function-level guard: superglobal member may be
                            # validated by a whitelist guard in an enclosing
                            # branch — check before reporting member source.
                            _gname = (self._extract_member_key(obj_vid)
                                      or obj_name).strip("'\"")
                            if self.language in ("python", "php") and _gname and \
                                    self._has_function_level_guard(start_vid, _gname):
                                return self._cached(cache_key, AnalysisResult(
                                    code=-1,
                                    reason=f"source '{obj_name}[{_gname}]' guarded by function-level validation",
                                    chain=[{"step": "source_guard", "vid": obj_vid,
                                            "name": obj_name, "code": -1}],
                                    path=new_path + [obj_vid],
                                    expr_lineno=_vattr(obj_v, "lineno", 0)))
                            if self._has_path_jail_guard(obj_vid, _gname):
                                return self._cached(cache_key, AnalysisResult(
                                    code=-1,
                                    reason=(f"source '{obj_name}[{_gname}]' jailed by "
                                            f"path-traversal blacklist guard (strpos+die)"),
                                    chain=[{"step": "path_jail", "vid": obj_vid,
                                            "name": obj_name, "code": -1}],
                                    path=new_path + [obj_vid],
                                    expr_lineno=_vattr(obj_v, "lineno", 0)))
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=f"superglobal '{obj_name}' via member access",
                                chain=[{"step": "member_source", "vid": obj_vid,
                                        "name": obj_name, "code": 1}],
                                path=new_path + [obj_vid],
                                expr_lineno=_vattr(obj_v, "lineno", 0)))
                        if obj_label == NodeLabel.IDENTIFIER.value and obj_type in ("field", "property"):
                            cur_member = obj_vid
                            continue
                        # Fix 43b: stored-XSS DB bridge from the BFS path —
                        # the member walk dead-ended at a non-superglobal
                        # object (e.g. foreach row var $h in $h->nama).
                        # Try the db->insert/db->get table bridge; guards
                        # inside _db_table_bridge_source (same-function
                        # foreach sibling, same-file insert data var,
                        # same-key superglobal write) provide precision.
                        if self.language == "php" and depth < max_depth - 1:
                            _p43 = self._db_table_bridge_source(
                                cur_member,
                                _vattr(self.graph.vs[cur_member], "name", ""))
                            if _p43 is not None and _p43.code == 1:
                                _p43.path = new_path + (_p43.path or [])
                                return self._cached(cache_key, _p43)
                        break

        start_fp = _vattr(sv, "file_path", "") or _vattr(sv, "path", "")
        # ── Fix 43c: CodeIgniter view bridge (stored/echo XSS final hop) ──
        # View files (e.g. views/contact/bg_home.php) receive their variables
        # through $this->load->view('contact/bg_home', $d) — no DFG crosses
        # that boundary, so `echo $data_retrieve` in the view dead-ends even
        # when the controller stored a tainted value at $d['data_retrieve'].
        # When the start node is a view-file variable with no DFG in-edge,
        # locate the loader call whose view name matches this file and pb()
        # the same-key array write in the controller.
        if (self.language == "php" and start_fp
                and _vattr(sv, "label", "") == NodeLabel.IDENTIFIER.value
                and _vattr(sv, "type", "") == "variable"
                and not self._get_dfg_sources(start_vid)
                and not getattr(self, "_in_view_bridge", False)):
            _v43c = self._ci_view_bridge_source(start_vid, _vattr(sv, "name", ""))
            if _v43c is not None and _v43c.code == 1:
                return self._cached(cache_key, _v43c)

        # Before returning Inconclusive, try "same-name variable def-chaining":
        # SSA-like graphs create separate identifier nodes per assignment.
        # When $target = str_replace(..., $target) forms a DFG cycle, BFS
        # visits vid=14953→14954→14960→14953 and exhausts without reaching
        # vid=14947 ($target = $_REQUEST['ip'], the real source).
        # Fix: collect all identifier names in visited, find same-name
        # identifier nodes in the same file not in visited, and recursively
        # check if they lead to a controllable source.
        # Fix 42l: PHP foreach use-points have NO dfg in-edge (the graph
        # only links the foreach-header def site), so the BFS exhausts at
        # depth 0 (visited == {start}) and never reaches the def-chain
        # below.  Admit a single-node visited set for identifier starts —
        # the def-chain's own guards (same file/function, earlier line,
        # branch scope, SSA-kill, loop-admit 42k) provide the precision.
        _defchain_min_visited = 1 if self.language == "php" else 3
        if start_fp and len(visited) >= _defchain_min_visited:
            if not hasattr(self, "_in_defchain_fallback"):
                self._in_defchain_fallback = False
            # Collect identifier names encountered during BFS
            visited_idents: dict[str, list[int]] = {}
            for up_vid in visited:
                uv = self.graph.vs[up_vid]
                if _vattr(uv, "label") != NodeLabel.IDENTIFIER.value:
                    continue
                # Skip safe-tainted identifiers — already sanitized
                if _vattr(uv, "taint_type", "") == "safe":
                    continue
                u_name = _vattr(uv, "name", "")
                if not u_name:
                    continue
                visited_idents.setdefault(u_name, []).append(up_vid)
            # For each identifier name, find same-file same-name nodes NOT in visited
            # Use attribute-based filtering to avoid full graph scan
            checked: set[int] = set()
            if not hasattr(self, "_snv_kills_memo"):
                self._snv_kills_memo = {}
            # Fix 128 (perf): hoist per-start invariants out of the candidate
            # loops (were recomputed per candidate per name per PB frame).
            start_lineno = _vattr(self.graph.vs[start_vid], "lineno", 0)
            start_func = self._get_enclosing_func_vid(start_vid)
            for u_name, vids in visited_idents.items():
                # Fast path: Fix 128 — same-file (name, file) bucket replaces
                # the full name bucket + per-candidate file compare.
                for cand in self._ident_bucket_by_file(u_name, start_fp):
                    if cand in visited or cand in checked:
                        continue
                    # (same-file constraint satisfied by the bucket itself)
                    # Line-number constraint: a variable at the sink position
                    # can only receive values from assignments that appear
                    # BEFORE it in the source code (lower line number).
                    cand_lineno = _vattr(self.graph.vs[cand], "lineno", 0)
                    if start_lineno > 0 and cand_lineno > start_lineno:
                        continue
                    # Function scope check: def-chain should not cross
                    # function boundaries. Variables with the same name
                    # in different functions are unrelated.
                    cand_func = self._get_enclosing_func_vid(cand)
                    if cand_func is not None and start_func is not None:
                        if cand_func != start_func:
                            continue
                    elif cand_func is None or start_func is None:
                        # Cannot determine function scope for one or both
                        # nodes.  In Go, the normalizer doesn't connect
                        # receiver identifiers in closures to their
                        # enclosing function via own/ast edges — def-
                        # chaining across functions is the #1 source of
                        # FP, so skip conservatively.  In other languages
                        # (PHP/JS/Java), fall back to line-distance heuristic
                        # because variables in global scope or short scripts
                        # may legitimately lack own/ast parents.
                        if self.language == "go":
                            continue
                        if abs(cand_lineno - start_lineno) > 200:
                            continue
                    # SSA kill check: if a same-name variable is re-defined
                    # between the candidate and the sink, the candidate's
                    # data flow is broken (killed by the re-definition).
                    continue_outer = False
                    # Fix 42m: PHP foreach iteration variables are re-bound
                    # by the loop itself on every iteration — same-name
                    # nodes INSIDE the loop body are USE points, not kills
                    # (there is no explicit re-assignment).  When the
                    # candidate's innermost branch is the foreach header
                    # owning this binding, skip the kill check entirely.
                    _cand_chain0 = self.get_branch_chain(cand)
                    _loop_owner = bool(
                        _cand_chain0
                        and self.language == "php"
                        and (_vattr(self.graph.vs[_cand_chain0[0]], "type", "") or "").lower()
                        in ("foreach", "for", "while"))
                    if not _loop_owner:
                        # Fix 42p: the 42n recursion loses the ORIGINAL use
                        # point's line — an inner def-chain hop links defs
                        # that were killed by defs BETWEEN the outer use and
                        # the inner start (variable reuse, hms doctor-panel
                        # L332 const $query chained back to L9 $_GET).
                        # Track the outermost use line during the recursion
                        # and use it as the SSA interval bound.
                        _upper = start_lineno
                        _outer = getattr(self, "_defchain_outer_use", None)
                        if _outer is not None and _outer > _upper:
                            _upper = _outer
                        # Fix 42r: a same-name node is a KILL witness only
                        # if it is the LHS of a real assignment whose RHS
                        # does NOT reference the same variable.  Plain USE
                        # points (foreach bodies, mysqli_query args) rebind
                        # nothing; flow-through reassignments ($x = f($x))
                        # propagate rather than kill.  Without this, nodes
                        # visited by the BFS (the reaching def itself) were
                        # exempted via `in visited` and variable-reuse
                        # chained across redefinitions (hms doctor-panel
                        # L332→L280→L186 all named $query).
                        def _snv_kills(snv: int) -> bool:
                            assign_vid = None
                            snv_v = self.graph.vs[snv]
                            if (_vattr(snv_v, "label", "") == NodeLabel.OPERATOR.value
                                    and _vattr(snv_v, "type", "") == "assign"):
                                assign_vid = snv
                            else:
                                for pe in self._edge_in(snv, "ast"):
                                    pv = self.graph.vs[pe.source]
                                    if (_vattr(pv, "label", "") == NodeLabel.OPERATOR.value
                                            and _vattr(pv, "type", "") == "assign"
                                            and _vattr(pe, "role", "") == "lhs"):
                                        assign_vid = pe.source
                                        break
                            if assign_vid is None:
                                return False  # plain use point, not a kill
                            # RHS subtree must not reference the same name
                            # (flow-through like `$x = f($x)` is not a kill)
                            stack = [assign_vid]
                            seen_s = {assign_vid}
                            for _ in range(200):
                                if not stack:
                                    break
                                cur = stack.pop()
                                for ce in self._edge_out(cur, "ast"):
                                    if _vattr(ce, "role", "") == "lhs":
                                        continue
                                    if ce.target in seen_s:
                                        continue
                                    seen_s.add(ce.target)
                                    cv2 = self.graph.vs[ce.target]
                                    if (_vattr(cv2, "label", "") == NodeLabel.IDENTIFIER.value
                                            and _vattr(cv2, "name", "") == u_name):
                                        return False  # flow-through
                                    stack.append(ce.target)
                            return True

                        # Fix 128 (perf): same-file + no-file buckets replace
                        # the full name bucket (original guard `snv_fp and
                        # snv_fp != start_fp` admits same-file AND empty-file
                        # nodes only — exactly these two buckets; kill-witness
                        # search outcome is order-independent).
                        for snv in (self._ident_bucket_by_file(u_name, start_fp)
                                    + self._ident_bucket_by_file(u_name, "")):
                            if snv == cand or snv in checked:
                                continue
                            snv_fp = _vattr(self.graph.vs[snv], "file_path", "") or _vattr(self.graph.vs[snv], "path", "")
                            if snv_fp and snv_fp != start_fp:
                                continue
                            snv_lineno = _vattr(self.graph.vs[snv], "lineno", 0)
                            if cand_lineno < snv_lineno < _upper:
                                snv_func = self._get_enclosing_func_vid(snv)
                                shared_func = cand_func or start_func
                                if shared_func is not None and snv_func is not None and snv_func != shared_func:
                                    continue
                                # Fix 128 (perf): _snv_kills does a ≤200-node
                                # RHS subtree scan per witness; memoize per
                                # (snv, name) — pure function of the graph.
                                _sk128 = self._snv_kills_memo.get((snv, u_name))
                                if _sk128 is None:
                                    _sk128 = _snv_kills(snv)
                                    self._snv_kills_memo[(snv, u_name)] = _sk128
                                if not _sk128:
                                    continue
                                # Re-definition found between candidate and sink
                                continue_outer = True
                                break
                    if continue_outer:
                        continue
                    checked.add(cand)
                    # Skip candidates that have branch-safe DFG edges
                    # (their value is protected by a branch constraint).
                    if self._has_branch_safe_dfg_in(cand):
                        continue
                    # Skip candidates that are NOT in the same branch scope
                    # as the start_vid. Def-chaining should not cross branch
                    # boundaries — a variable inside an if-branch should not
                    # be linked to the same-named variable outside the branch.
                    if sink_branch_chain:
                        cand_chain = self.get_branch_chain(cand)
                        # Candidate must share at least one ancestor branch
                        if not set(cand_chain) & sink_branch_set:
                            # Fix 42k: PHP foreach loop variables.  A use
                            # inside a nested if/else (branch chain stops at
                            # the else — negated branches don't inherit the
                            # parent if) shares no ancestor with the foreach
                            # def site, yet the iteration variable IS the
                            # foreach's value binding.  Admit the candidate
                            # when: same function, candidate line strictly
                            # earlier, and the candidate's innermost branch
                            # is a loop-shaped branch (foreach/for/while)
                            # whose header lexically encloses earlier lines.
                            _admit = False
                            if (cand_chain and self.language == "php"
                                    and cand_func is not None
                                    and cand_func == start_func):
                                _inner = self.graph.vs[cand_chain[0]]
                                _ibtype = (_vattr(_inner, "type", "") or "").lower()
                                if _ibtype in ("foreach", "for", "while"):
                                    _admit = True
                            if not _admit:
                                continue
                    # Check if this candidate has DFG sources to trace
                    if self._get_dfg_sources(cand):
                        # Use _trace_dfg_direct to avoid recursive
                        # parameters_back calling def-chain again
                        r = self._trace_dfg_direct(cand, max_depth=20, file_path=start_fp,
                                                   strict_params=True)
                        # Fix 42n: the weak tracer resolves only raw dfg
                        # chains — it does not follow method-call returns
                        # (foreach var ← GetPayload(...) ← $this->payload ←
                        # $_POST).  On a None outcome, fall back to ONE
                        # full parameters_back recursion guarded by an
                        # anti-reentry flag; the def-chain's own scope
                        # guards keep the recursion bounded.
                        # Fix 42q: gate the recursion to LOOP-OWNED
                        # candidates (foreach/for/while iteration vars).
                        # Plain variable reuse (hms doctor-panel $query
                        # redefined at L9/L278/L331) must NOT chain defs
                        # across reassignments — that's the SSA-kill
                        # contract, and the weak tracer's None there is
                        # the CORRECT inconclusive answer.
                        if (r is None and _loop_owner
                                and not self._in_defchain_fallback):
                            self._in_defchain_fallback = True
                            _saved_outer = getattr(self, "_defchain_outer_use", None)
                            if _saved_outer is None or start_lineno > _saved_outer:
                                self._defchain_outer_use = start_lineno
                            try:
                                sub_r = self.parameters_back(cand, context_vid=None,
                                                             max_depth=max_depth - 10)
                            finally:
                                self._in_defchain_fallback = False
                                self._defchain_outer_use = _saved_outer
                            if sub_r is not None and sub_r.is_controllable:
                                # Fix 42w: field-store kill — a sanitized
                                # per-field store (e.g. $b['val'] =
                                # preg_replace(...)) between this candidate
                                # def and the sink use means the sink reads
                                # the NEW field value, not the candidate's
                                # old container taint. The store lhs is
                                # taint=safe (enrich_taint) and its line
                                # sits strictly between cand and sink.
                                if self._defchain_field_store_killed(
                                        cand, start_vid, u_name):
                                    continue
                                return self._cached(cache_key, AnalysisResult(
                                    code=1,
                                    reason=f"def-chain '{u_name}' → {sub_r.reason}",
                                    chain=sub_r.chain,
                                    path=sub_r.path,
                                    expr_lineno=sub_r.expr_lineno))
                        if r is not None and r.is_controllable:
                            if self._defchain_field_store_killed(
                                    cand, start_vid, u_name):
                                continue
                            return self._cached(cache_key, AnalysisResult(
                                code=1,
                                reason=f"def-chain '{u_name}' → {r.reason}",
                                chain=r.chain,
                                path=r.path,
                                expr_lineno=r.expr_lineno))

        # Exhausted
        if inconclusive_fallback is not None:
            return self._cached(cache_key, inconclusive_fallback)
        if param_fallback is not None:
            return self._cached(cache_key, param_fallback)
        if clean_call_fallback is not None:
            return self._cached(cache_key, clean_call_fallback)
        if repaired_result is not None:
            return self._cached(cache_key, repaired_result)
        return self._cached(cache_key, AnalysisResult(
            code=3,
            reason=f"Inconclusive for vid={start_vid} ('{sname}') after {max_depth} hops",
            chain=[{"step": "exhausted", "vid": start_vid, "name": sname, "code": 3}],
            path=[start_vid] + list(visited), expr_lineno=_vattr(sv, "lineno", 0)))

    # --- Receiver passthrough tracing ------------------------------------
    def _trace_call_receiver(self, call_vid: int, callee_name: str,
                              context_vid: int | None, max_depth: int,
                              path: list[int]) -> AnalysisResult | None:
        """追溯 method call 的 receiver (this/self) 的可控性。

        三种追溯策略（按优先级）：
        1. 沿已有 DFG receiver 边回溯（通用，适用于所有语言）
        2. 沿 callee member chain 回溯到 root identifier（JS/Go 的 member expression）
        3. 在 call 的 own/ast 子节点中查找 this/self identifier（PHP $this 等）
        """
        # 策略 1: 检查是否有 DFG receiver 边指向 call（forward_slice，且 source 不是 callee 的参数）
        callee_arg_vids: set[int] = set()
        for ae in self._edge_out(call_vid, "ast"):
            if _vattr(ae, "role") == "arg":
                callee_arg_vids.add(ae.target)
        for e in self._edge_in(call_vid, "dfg"):
            source_vid = e.source
            if source_vid in callee_arg_vids:
                continue  # source 是 call 的实参，不是 receiver
            source_name = _vattr(self.graph.vs[source_vid], "name", "")
            if not source_name:
                continue
            dep_vid = self._find_identifier_by_name(source_name, context_vid)
            # Fix 80 (CVE-2026-32613): the dfg in-edge source IS the receiver
            # use node itself (Java `for (Map.Entry e : m.entrySet()) ...
            # e.getValue()` — receiver flows e→call via dfg).  The
            # name-lookup index misses freshly-emitted identifier nodes
            # (for-each loop vars, lineno=0), which made every such receiver
            # "unresolvable" and killed receiver-passthrough chains.  Trace
            # the dfg source directly when the lookup fails.
            if dep_vid is None:
                dep_vid = source_vid
            result = self.parameters_back(dep_vid, context_vid, max_depth)
            if result.is_controllable:
                return AnalysisResult(
                    code=result.code,
                    reason=f"receiver '{source_name}' ({callee_name})",
                    chain=[{"step": "receiver_pt", "vid": dep_vid,
                            "name": source_name, "code": result.code}],
                    path=path,
                    expr_lineno=_vattr(self.graph.vs[call_vid], "lineno", 0))

        # 策略 2: 沿 callee member chain 回溯到 root identifier（JS/Go）
        callee_vid = None
        for e in self._edge_out(call_vid, "ast"):
            if _vattr(e, "role") == "callee":
                callee_vid = e.target
                break
        if callee_vid is not None:
            root_vid = self._trace_member_chain_root(callee_vid)
            if (root_vid is None and self.language == "typescript"
                    and _vattr(self.graph.vs[callee_vid], "label", "") == NodeLabel.IDENTIFIER.value
                    and _vattr(self.graph.vs[callee_vid], "type", "") in ("field", "property")):
                # Fix 198c (CVE-2026-45744 Termix): tree-sitter TypeScript
                # renders `recv.m(args)` as call --ast(callee)--> field 'm'
                # --ast(operand)--> recv — no `member` edge and no dfg edge
                # from the receiver into the call, so the member-edge walk
                # above never finds the receiver and every receiver-derived
                # call (`path.replace(/"/g, x)`, `p.substring(1)`) parked
                # unresolved.  The operand of the callee field IS the
                # receiver expression.
                for _oe198 in self._edge_out(callee_vid, "ast"):
                    if _vattr(_oe198, "role", "") == "operand":
                        root_vid = _oe198.target
                        break
            if root_vid is not None:
                root_name = _vattr(self.graph.vs[root_vid], "name", "")
                if root_name:
                    # Fix 198c (typescript): a compound receiver
                    # (`req.body.cmd.trim()` root = field 'cmd', `f(x).trim()`
                    # root = call op) has no declaration to look up by short
                    # name — a same-name variable in scope would be the wrong
                    # receiver; trace the root node itself.
                    _rl198 = _vattr(self.graph.vs[root_vid], "label", "")
                    _compound198 = (self.language == "typescript" and (
                        _rl198 == NodeLabel.OPERATOR.value
                        or (_rl198 == NodeLabel.IDENTIFIER.value
                            and _vattr(self.graph.vs[root_vid], "type", "")
                            in ("field", "property"))))
                    dep_vid = (None if _compound198
                               else self._find_identifier_by_name(root_name, context_vid))
                    # Fix 80: same fallback as strategy 1 — trace the member
                    # chain root directly when the name index misses it.
                    if dep_vid is None:
                        dep_vid = root_vid
                    if dep_vid is not None:
                        result = self.parameters_back(dep_vid, context_vid, max_depth)
                        if result.is_controllable:
                            return AnalysisResult(
                                code=result.code,
                                reason=f"receiver '{root_name}' ({callee_name})",
                                chain=[{"step": "receiver_pt", "vid": dep_vid,
                                        "name": root_name, "code": result.code}],
                                path=path,
                                expr_lineno=_vattr(self.graph.vs[call_vid], "lineno", 0))

        # 策略 3: 在 call 的 own/ast 父节点的子节点中查找 this/self identifier
        parent_vid = None
        # Fix 170 (perf): own/ast in-edges via the label adjacency index
        # (merged in edge order) instead of an edge-table scan per call.
        for e in sorted((e for _lb in ("own", "ast") for e in self._edge_in(call_vid, _lb)),
                        key=lambda _e: _e.index):
            elabel = _vattr(e, "label", "")
            if elabel in ("own", "ast"):
                parent_vid = e.source
                break
        if parent_vid is not None:
            for e in sorted((e for _lb in ("own", "ast") for e in self._edge_out(parent_vid, _lb)),
                            key=lambda _e: _e.index):
                elabel = _vattr(e, "label", "")
                if elabel not in ("own", "ast"):
                    continue
                child = self.graph.vs[e.target]
                child_name = _vattr(child, "name", "")
                if child_name in ("this", "self"):
                    dep_vid = self._find_identifier_by_name(child_name, context_vid)
                    if dep_vid is None:
                        continue
                    result = self.parameters_back(dep_vid, context_vid, max_depth)
                    if result.is_controllable:
                        return AnalysisResult(
                            code=result.code,
                            reason=f"receiver '{child_name}' ({callee_name})",
                            chain=[{"step": "receiver_pt", "vid": dep_vid,
                                    "name": child_name, "code": result.code}],
                            path=path,
                            expr_lineno=_vattr(self.graph.vs[call_vid], "lineno", 0))

        return None

    def _trace_member_chain_root(self, callee_vid: int) -> int | None:
        """沿 member 边链回溯到 root identifier。

        例如 callee_vid("location.hash.slice") <-- member -- ("location.hash")
                                    <-- member -- ("location")  → 返回 root identifier
        遇到 operator 节点（中间表达式）则继续向上回溯。
        """
        current = callee_vid
        visited: set[int] = {current}
        while True:
            found = False
            for e in self._edge_in(current, "member"):
                source = e.source
                if source in visited:
                    continue
                visited.add(source)
                src_label = _vattr(self.graph.vs[source], "label", "")
                if src_label == NodeLabel.IDENTIFIER.value:
                    return source
                elif src_label == NodeLabel.OPERATOR.value:
                    current = source
                    found = True
                    break
            if not found:
                return None

    # --- Function definition lookup --------------------------------------

    def find_function_def(self, func_name: str,
                           from_vid: int | None = None) -> list[int]:
        """Find function/method definition node(s).  Prefers same-file matches."""
        scope_path: str | None = None
        if from_vid is not None:
            scope_path = _vattr(self.graph.vs[from_vid], "file_path", None)

        results: list[int] = []
        # Fix 63 (perf): this loop was a full O(F) scan over every function
        # node per call, and it sits on the parameters_back hot path —
        # 25% of wall time on the osticket anchor (py-spy: lines 4601-4604
        # dominated self time). All three match arms are bucket lookups:
        #   vn == func_name            → _nname[(function, name)]
        #   vf == func_name            → _ffull[fullname]
        #   vf.endswith('\'+func_name) → tail segment of fullname == func_name
        #                                  → _ftail[tail]
        # (PHP fullnames are Class\method, so the tail segment IS the
        # short name; javalang/esprima normalizers follow the same shape.)
        candidates: dict[int, None] = {}
        for vid in self._nname.get((NodeLabel.FUNCTION.value, func_name), []):
            candidates[vid] = None
        for vid in self._ffull.get(func_name, []):
            candidates[vid] = None
        for vid in self._ftail.get(func_name, []):
            candidates[vid] = None
        for vid in candidates:
            v = self.graph.vs[vid]
            if scope_path:
                fp = _vattr(v, "file_path", "") or ""
                if fp == scope_path:
                    results.insert(0, vid)
                else:
                    results.append(vid)
            else:
                results.append(vid)
        logger.debug("find_function_def('%s', from=%s) → %s",
                      func_name, from_vid, results)
        return results


    def _java_field_store_sources(self, read_vid: int) -> list[tuple[int, int]]:
        """Fix 37a: Java field-load propagation (constructor-write ->
        getter-read).  The java normalizer emits a shared field-declaration
        node (label=function, lineno=0) as the *use* hub for every
        this.<field> access in the class.  Given a this.<field> READ
        (method_call node), find all WRITE points (assign LHS of the same
        field) and return [(rhs_vid, write_func_vid), ...] so the caller
        can trace each stored value.  Scoped to same class (same field
        decl via use edges) -- no cross-class guessing."""
        v = self.graph.vs[read_vid]
        if _vattr(v, "type", "") != "method_call":
            return []
        base_ids = [e.source for e in self._edge_in(read_vid, "member")
                    if (_vattr(self.graph.vs[e.source], "name", "") or "") == "this"]
        if not base_ids:
            return []
        for e in self._edge_in(read_vid, "ast"):
            if _vattr(e, "role", "") == "lhs":
                return []
        decl_vids = [e.target for e in self._edge_out(read_vid, "use")
                     if _vattr(self.graph.vs[e.target], "label", "") == NodeLabel.FUNCTION.value
                     and not int(_vattr(self.graph.vs[e.target], "lineno", 0) or 0)]
        if not decl_vids:
            return []
        decl = decl_vids[0]
        results: list[tuple[int, int]] = []
        for e in self._edge_in(decl, "use"):
            w = e.source
            wv = self.graph.vs[w]
            if _vattr(wv, "type", "") != "method_call":
                continue
            for ae in self._edge_in(w, "ast"):
                if _vattr(ae, "role", "") != "lhs":
                    continue
                assign_vid = ae.source
                for re_ in self._edge_out(assign_vid, "ast"):
                    if _vattr(re_, "role", "") == "rhs":
                        wfunc = None
                        for oe in self._edge_in(assign_vid, "own"):
                            pn = self.graph.vs[oe.source]
                            if _vattr(pn, "label", "") == NodeLabel.FUNCTION.value:
                                wfunc = oe.source
                                break
                        results.append((re_.target, wfunc if wfunc is not None else assign_vid))
        return results


    def _php_exec_target_in_subtree(self, vid: int) -> bool:
        """Fix 77: True when a const string leaf in this (path) subtree
        names a PHP file — ends with ``.php`` after quote stripping
        (matches ``userdata.inc.php``; the leading dir part of the literal
        is irrelevant).  Depth-limited AST walk, no graph-wide scans."""
        stack = [(vid, 0)]
        seen: set[int] = set()
        while stack:
            cur, d = stack.pop()
            if cur in seen or d > 8:
                continue
            seen.add(cur)
            cv = self.graph.vs[cur]
            if _vattr(cv, "label", "") == "const":
                raw = str(_vattr(cv, "name", "") or _vattr(cv, "value", "") or "")
                raw = raw.strip().strip("'\"").lower()
                if raw.endswith(".php"):
                    return True
                continue
            for e in self._edge_out(cur, "ast"):
                stack.append((e.target, d + 1))
        return False

    # Fix 187 (CVE-2026-111223): PHP file-write sinks whose target is a
    # daemon/system configuration file.  The CONTENT argument is then an
    # injection surface (CWE-74): the file is consumed by a privileged
    # daemon/interpreter (strongswan charon, mpd, php-fpm, cron, sshd ...),
    # so user-controlled text placed in it — even in a "data" key — can
    # restructure the directive stream (pfSense ipsec.inc:1844 login_banner
    # -> :1858 file_put_contents("{$g['varetc_path']}/ipsec/strongswan.conf")
    # -> `}' closes attr{} and plants charon.start-scripts, root exec on
    # restart).  Evidence-based extension list: the three pfSense CVEs of
    # the family (strongswan.conf / mpd.secret / php.ini) plus the daemon
    # config shapes named in the same advisory series (sshguard, Unbound,
    # OpenVPN *.ovpn, crontab, *_script.sh).  `.php` targets stay with the
    # Fix 77 predicate (reported under CVI 1017 as before).
    _PHP_DAEMON_CONFIG_EXTS = (
        ".conf", ".ini", ".cnf", ".cfg", ".secret", ".secrets", ".ovpn", ".sh")
    _PHP_DAEMON_CONFIG_NAMES = (
        "crontab", "sshd_config", "sudoers", "authorized_keys",
        "hosts", "fstab", "rc.conf", "sysctl.conf",
        # Fix 188 (CVE-2026-111222): pfSense /var/db/zoneinfo — the web UI
        # timezone (system.php:288, validation = is_timezone() "does not end
        # in '/'") is written there by system_timezone_configure()
        # (system.inc:2380 file_put_contents("/var/db/zoneinfo", $timezone
        # . "\n")) and read back by the root shell script rc.php_ini_setup
        # (:164-165 TIMEZONE=$(cat /var/db/zoneinfo)) into the php.ini
        # heredoc (:220 date.timezone="${TIMEZONE}") — a quote + newline
        # injects directives (auto_prepend_file -> PHP as root on php-fpm
        # restart; Netgate SA-26_29).
        "zoneinfo")

    def _php_daemon_config_leaf(self, raw: str) -> bool:
        """True when a const string leaf names a daemon config file."""
        s = str(raw or "").strip().strip("'\"").lower()
        if not s or s.endswith(".php"):
            return False
        base = s.rsplit("/", 1)[-1]
        return (base.endswith(self._PHP_DAEMON_CONFIG_EXTS)
                or base in self._PHP_DAEMON_CONFIG_NAMES)

    def _php_daemon_config_target_in_subtree(self, vid: int) -> bool:
        """Fix 187: True when a const string leaf in this (path) subtree
        names a daemon/system configuration file (see the table above).
        Same depth-limited AST walk as _php_exec_target_in_subtree."""
        stack = [(vid, 0)]
        seen: set[int] = set()
        while stack:
            cur, d = stack.pop()
            if cur in seen or d > 8:
                continue
            seen.add(cur)
            cv = self.graph.vs[cur]
            if _vattr(cv, "label", "") == "const":
                raw = str(_vattr(cv, "name", "") or _vattr(cv, "value", "") or "")
                if self._php_daemon_config_leaf(raw):
                    return True
                continue
            for e in self._edge_out(cur, "ast"):
                stack.append((e.target, d + 1))
        return False

    def _php_write_handle_daemon_config(self, handle_vid: int) -> bool:
        """Fix 187 (fwrite/fputs form): follow the handle identifier's
        incoming dfg edges (<= 3 hops) to the ``fopen(<path>, "w")`` call
        that defined it and apply the daemon-config predicate to the
        fopen path argument.  pfSense vpn.inc:266 ``$fd = fopen(
        ".../mpd.secret", "w")`` -> :285 ``fwrite($fd, $mpdsecret)``."""
        frontier = [handle_vid]
        seen: set[int] = {handle_vid}
        for _ in range(3):
            nxt: list[int] = []
            for fv in frontier:
                for e in self._edge_in(fv, "dfg"):
                    sv = self.graph.vs[e.source]
                    if _vattr(sv, "label", "") != "operator":
                        if e.source not in seen:
                            seen.add(e.source)
                            nxt.append(e.source)
                        continue
                    if _vattr(sv, "type", "") != "call":
                        continue
                    _cn = str(_vattr(sv, "name", "") or "")
                    if _cn.rsplit("\\", 1)[-1].rsplit("::", 1)[-1].lower() not in ("fopen", "fopen_wr"):
                        continue
                    args = [ae.target for ae in self._edge_out(e.source, "ast")
                            if _vattr(ae, "role", "") == "arg"]
                    if args and self._php_daemon_config_target_in_subtree(args[0]):
                        return True
            frontier = nxt
        return False

    # --- Fix 170 (perf): one-shot indexes replacing per-call whole-graph scans -----
    # Measured 2026-12-03 on the osticket anchor (367k nodes / 855k edges):
    # parameters_back spent 98% of a 40-minute sink loop in helpers that did
    # ``for v in self.graph.vs`` / ``es.select(_source=...)`` per call (a Python
    # level O(V)/O(E) scan each time).  Every lookup below is answered from an
    # index built once per analyzer; the predicates are kept byte-for-byte.

    def _php_class_children_index(self) -> dict[str, set[str]]:
        """parent class name -> direct subclass names (built once)."""
        idx = getattr(self, "_php_class_children", None)
        if idx is None:
            idx = {}
            for cvi in self._nlbl.get("class", ()):
                cv = self.graph.vs[cvi]
                if _vattr(cv, "type", "") != "class":
                    continue
                _parent = _vattr(cv, "inherits_from", "")
                _cn = _vattr(cv, "name", "")
                if _parent and _cn:
                    idx.setdefault(_parent, set()).add(_cn)
            self._php_class_children = idx
        return idx

    def _php_file_class_order_index(self) -> dict[str, list[tuple[int, str]]]:
        """file -> [(lineno, class name), ...] sorted by lineno (built once).
        External stub classes carry lineno 0 and are skipped, exactly as the
        legacy line-order fallback did."""
        idx = getattr(self, "_php_file_class_order", None)
        if idx is None:
            idx = {}
            for cvi in self._nlbl.get("class", ()):
                cv = self.graph.vs[cvi]
                if _vattr(cv, "type", "") != "class":
                    continue
                _f = _vattr(cv, "file_path", "") or _vattr(cv, "path", "")
                _cl = _vattr(cv, "lineno", 0) or 0
                _cn = _vattr(cv, "name", "") or ""
                if _f and _cl > 0 and _cn:
                    idx.setdefault(_f, []).append((_cl, _cn))
            for _f in idx:
                idx[_f].sort()
            self._php_file_class_order = idx
        return idx

    def _type_name_index(self) -> dict[tuple[str, str], list[int]]:
        """(type, name) -> [vid, ...] (built once) for guard lookups that
        previously walked every vertex looking for e.g. assign nodes with a
        given name."""
        idx = getattr(self, "_tname", None)
        if idx is None:
            idx = {}
            for v in self.graph.vs:
                _vn = _vattr(v, "name", "") or ""
                if _vn:
                    idx.setdefault((_vattr(v, "type", "") or "", _vn), []).append(v.index)
            self._tname = idx
        return idx

    def _successors_all(self, vid: int) -> list[int]:
        """Out-neighbours over ALL edge labels in O(deg) (igraph native),
        falling back to the legacy edge scan only if the binding lacks it."""
        try:
            return self.graph.successors(vid)
        except AttributeError:
            return [e.target for e in self.graph.es.select(_source=vid)]

    def _php_class_closure(self, class_name: str) -> set[str]:
        """Fix 76c: class_name plus all TRANSITIVE subclass names
        (``inherits_from`` records the direct parent only).  Memoized per
        analyzer."""
        _memo = getattr(self, "_php_class_closure_memo", None)
        if _memo is None:
            _memo = {}
            self._php_class_closure_memo = _memo
        if class_name in _memo:
            return _memo[class_name]
        children = self._php_class_children_index()
        result = {class_name}
        frontier = [class_name]
        while frontier:
            cur = frontier.pop()
            for child in children.get(cur, ()):
                if child not in result:
                    result.add(child)
                    frontier.append(child)
        _memo[class_name] = result
        return result

    def _php_enclosing_class_name(self, vid: int) -> str:
        """Fix 76c: name of the class whose method (transitively) encloses
        ``vid``, via own edges; '' when the node is not inside a class
        (file-scope function / top level).

        Fix 76c-2: expression-level nodes (property reads created by the
        member-chain normalizer) often have NO own/ast parent edges — only
        a member edge from ``$this`` — so the structural walk bottoms out
        immediately.  Fall back to same-file class declaration order: the
        enclosing class is the last class declared at or before the node's
        line (PHP classes are sequential and non-nested).  External stub
        classes carry lineno 0 and are skipped."""
        cur = vid
        seen: set[int] = set()
        while cur not in seen:
            seen.add(cur)
            cv = self.graph.vs[cur]
            if _vattr(cv, "type", "") == "class":
                return _vattr(cv, "name", "") or ""
            nxt = None
            for oe in self._edge_in(cur, "own"):
                nxt = oe.source
                break
            if nxt is None:
                return self._php_class_by_lineorder(vid)
            cur = nxt
        return ""

    def _php_class_by_lineorder(self, vid: int) -> str:
        """Fix 76c-2 line-order fallback for _php_enclosing_class_name."""
        cv = self.graph.vs[vid]
        fkey = _vattr(cv, "file_path", "") or _vattr(cv, "path", "")
        lno = _vattr(cv, "lineno", 0) or 0
        if not fkey or not lno:
            return ""
        _memo = getattr(self, "_php_file_class_order_memo", None)
        if _memo is None:
            _memo = {}
            self._php_file_class_order_memo = _memo
        if fkey not in _memo:
            # Fix 170 (perf): per-file class order from the one-shot index
            # instead of walking every vertex once per file.
            _memo[fkey] = list(self._php_file_class_order_index().get(fkey, ()))
        best = ""
        for _cl, _cn in _memo[fkey]:
            if _cl <= lno:
                best = _cn
            else:
                break
        return best

    def _php_property_store_sources(self, read_vid: int) -> list[tuple[int, int]]:
        """Fix 76: given a PHP ``$this->prop`` READ identifier, return
        [(rhs_vid, writer_func_vid), ...] for every same-file assignment
        ``$this->prop = rhs``.  Writers are located through the name-bucket
        index (no graph-wide scans); scope is same file + same property
        name to avoid cross-class name collisions."""
        v = self.graph.vs[read_vid]
        pname = _vattr(v, "name", "")
        if not pname:
            return []
        pfile = _vattr(v, "file_path", "") or _vattr(v, "path", "")
        results: list[tuple[int, int]] = []
        # Fix 170 (perf): the loop keeps same-file (or file-less stub)
        # candidates only — start from the Fix 128 same-file bucket instead
        # of the whole-graph name bucket (vertex order preserved).
        if pfile:
            _nf = self._ensure_nfile()
            _sibs = sorted(set(_nf.get(("identifier", pname, pfile), ()))
                           | set(_nf.get(("identifier", pname, ""), ())))
        else:
            _sibs = self._nname.get(("identifier", pname), [])
        for sib in _sibs:
            sv = self.graph.vs[sib]
            if _vattr(sv, "type", "") not in ("field", "property"):
                continue
            sfile = _vattr(sv, "file_path", "") or _vattr(sv, "path", "")
            if pfile and sfile and sfile != pfile:
                continue
            for le in self._edge_in(sib, "ast"):
                if _vattr(le, "role", "") != "lhs":
                    continue
                assign_vid = le.source
                if _vattr(self.graph.vs[assign_vid], "type", "") not in ("assign", "aug_assign"):
                    continue
                # Fix 155a (CVE-2026-61649): the write is often nested in a
                # control-flow block (`if (!empty($def['url'])) { $this->url
                # = $def['url']; }` — RSSDashlet ctor).  The direct own
                # parent is then a branch node, the one-hop lookup below
                # lost the writer FUNCTION, wctx fell back to the assign op
                # and every downstream ctor-param resolution died.  Walk
                # the own-ancestor chain to the enclosing function (Fix
                # 34b doctrine: full own subtree, both directions).
                wfunc = None
                _ow = assign_vid
                _seen_ow = set()
                while _ow is not None and _ow not in _seen_ow:
                    _seen_ow.add(_ow)
                    _ow_parents = [oe.source for oe in self._edge_in(_ow, "own")]
                    if not _ow_parents:
                        break
                    _ow = _ow_parents[0]
                    if _vattr(self.graph.vs[_ow], "label", "") == NodeLabel.FUNCTION.value:
                        wfunc = _ow
                        break
                for re_ in self._edge_out(assign_vid, "ast"):
                    if _vattr(re_, "role", "") == "rhs":
                        results.append((re_.target, wfunc if wfunc is not None else assign_vid))
        return results

    def _receiver_typed_store_link(self, reader_class: str, cand: int) -> bool:
        """Fix 147a (CVE-2026-71548): third sound G3 linkage for
        cross-file property stores.

        The WRITE site's LHS receiver is a member chain ``$this-><field>``
        (SuiteCRM MVC: ``$this->bean->user_parameters = ...`` inside the
        module controller) while the READ site's receiver is ``$this``
        inside the bean class itself.  The two classes share no extends
        relationship, so G3's inheritance terms reject the pair even though
        both expressions denote the same object at runtime.

        Resolution: methods called on ``$this-><field>`` in the WRITER's
        file whose name is defined by exactly ONE class in the corpus
        (unique-method-definition inference — e.g. build_report_query is
        defined only by AOR_Report).  When that class EQUALS the reader's
        enclosing class, the stored value flows to the read.  Strictly
        equality: a resolved subclass may shadow the property, so subclass
        hits are not admitted."""
        if not reader_class:
            return False
        memo = getattr(self, "_rtsl_memo", None)
        if memo is None:
            memo = self._rtsl_memo = {}
        _key = (reader_class, cand)
        if _key in memo:
            return memo[_key]
        memo[_key] = False  # pessimistic default against recursion
        result = self._receiver_typed_store_link_impl(reader_class, cand)
        memo[_key] = result
        return result

    def _receiver_typed_store_link_impl(self, reader_class: str, cand: int) -> bool:
        cv = self.graph.vs[cand]
        wfp = _vattr(cv, "file_path", "") or _vattr(cv, "path", "")
        if not wfp:
            return False
        # LHS receiver chain: cand <- dfg(member-base flow) <- <field>(prop)
        # <- member <- $this.  At write sites the base flows through a dfg
        # edge (forward_slice), at call sites through member edges —
        # collect field names whose property node is member-rooted at $this.
        field_names: set[str] = set()
        for de in self._edge_in(cand, "dfg"):
            bv = self.graph.vs[de.source]
            if _vattr(bv, "type", "") != "property":
                continue
            for me in self._edge_in(de.source, "member"):
                if _vattr(self.graph.vs[me.source], "type", "") == "this":
                    _fn = _vattr(bv, "name", "") or ""
                    if _fn:
                        field_names.add(_fn)
                    break
        for me in self._edge_in(cand, "member"):
            bv = self.graph.vs[me.source]
            if _vattr(bv, "type", "") != "property":
                continue
            for me2 in self._edge_in(me.source, "member"):
                if _vattr(self.graph.vs[me2.source], "type", "") == "this":
                    _fn = _vattr(bv, "name", "") or ""
                    if _fn:
                        field_names.add(_fn)
                    break
        if not field_names:
            return False
        # methods invoked on $this-><field> in the writer's file:
        # method_call whose callee property node's member base chain is
        # $this -> <field> -> callee.
        method_names: set[str] = set()
        for _ln, mvid in self._nfile_lineno.get(
                (NodeLabel.OPERATOR.value, wfp), []):
            mv = self.graph.vs[mvid]
            if _vattr(mv, "type", "") != "method_call":
                continue
            for ae in self._edge_out(mvid, "ast"):
                if _vattr(ae, "role", "") != "callee":
                    continue
                callee = self.graph.vs[ae.target]
                if _vattr(callee, "type", "") != "property":
                    continue
                for ce in self._edge_in(ae.target, "member"):
                    mid = self.graph.vs[ce.source]
                    if (_vattr(mid, "type", "") == "property"
                            and (_vattr(mid, "name", "") or "") in field_names
                            and any(_vattr(self.graph.vs[e3.source], "type", "") == "this"
                                    for e3 in self._edge_in(ce.source, "member"))):
                        _mn = _vattr(callee, "name", "") or ""
                        if _mn:
                            method_names.add(_mn)
                        break
        if not method_names:
            return False
        # unique-method-definition inference: a name defined as a method by
        # exactly one class in the corpus resolves $this-><field> to it.
        for mn in method_names:
            defining: set[str] = set()
            for fvid in self._nname.get((NodeLabel.FUNCTION.value, mn), []):
                # only real class methods: an own-parent chain that hits a
                # class node before exhausting (top-level functions yield
                # nothing, unlike _php_enclosing_class_name's line-order
                # fallback which would pollute uniqueness with phantom
                # classes).
                cur = fvid
                seen: set[int] = set()
                cls = ""
                while cur not in seen:
                    seen.add(cur)
                    if _vattr(self.graph.vs[cur], "type", "") == "class":
                        cls = _vattr(self.graph.vs[cur], "name", "") or ""
                        break
                    nxt = None
                    for oe in self._edge_in(cur, "own"):
                        nxt = oe.source
                        break
                    if nxt is None:
                        break
                    cur = nxt
                if cls:
                    defining.add(cls)
            if len(defining) == 1 and reader_class in defining:
                return True
        return False

    def _read_src_line(self, fp: str, ln: int) -> str:
        """Fix 216: cached single-line source read (shape checks need the
        real expression text; the normalizer drops `[$k]` subscripts from
        member chains, so `$mo[$msgid]->text` and `$mo->text` are
        structurally identical in the graph)."""
        cache = getattr(self, "_src_line_cache", None)
        if cache is None:
            cache = self._src_line_cache = {}
        key = (fp, ln)
        if key in cache:
            return cache[key]
        text = ""
        try:
            with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
                for i, l in enumerate(fh, 1):
                    if i == ln:
                        text = l
                        break
        except OSError:
            text = ""
        cache[key] = text
        return text

    def _read_base_is_fetch_element(self, vid: int, max_hops: int = 4) -> bool:
        """Fix 216 helper: True when the read's member-base chain contains a
        subscript/array-fetch node (``$mo[$msgid]->text``).  Fetch-element
        reads are record-key-blind: the array element carries a DB record,
        so a ``$this``-rooted write on a DIFFERENT instance cannot be linked
        to it (osticket ORM translation map, 284 FP rows)."""
        v = self.graph.vs[vid]
        fp = _vattr(v, "file_path", "") or _vattr(v, "path", "")
        ln = _vattr(v, "lineno", 0) or 0
        name = _vattr(v, "name", "") or ""
        if not fp or not ln or not name:
            return False
        line = self._read_src_line(fp, ln)
        if not line:
            return False
        return re.search(r"\[[^\]]*\]\s*->\s*" + re.escape(name) + r"\b", line) is not None

    def _member_base_is_this(self, vid: int, max_hops: int = 4) -> bool:
        """Fix 148d helper: True when vid's member-base chain roots at a
        ``$this`` node within max_hops (``$this->x``, ``$this->bean->x``).
        Used to separate same-object receiver shapes ($this write → $this
        read) from fetch-element receivers (ORM collection subscript)."""
        cur = {vid}
        for _ in range(max_hops):
            nxt: set[int] = set()
            for cv in cur:
                for me in self._edge_in(cv, "member"):
                    sv = self.graph.vs[me.source]
                    if _vattr(sv, "type", "") == "this":
                        return True
                    nxt.add(me.source)
            if not nxt:
                return False
            cur = nxt
        return False

    def _trace_write_node_value(self, write_vid: int, skip_vid: int | None = None):
        """Fix 147b: bounded dfg trace from the WRITE property node's value
        dfg in-edge sources, skipping the receiver-flow edge (member-base
        dfg from a $this-rooted property) and the already-traced RHS."""
        bases: set[int] = set()
        # Fix 148b (CVE-2026-71548 anchor fallout): skip the write node's
        # DIRECT member base — the receiver — whatever its node type.
        # `$p->text = X` has an identifier receiver: a tainted handle
        # (tainted-key fetch `$phrases[$lang]` from a $_POST foreach)
        # must not bleed into the stored VALUE.  Same principle the
        # $this-rooted case below already encodes: a tainted base object
        # is not a tainted property value.
        for me in self._edge_in(write_vid, "member"):
            bases.add(me.source)
        for de in self._edge_in(write_vid, "dfg"):
            bv = self.graph.vs[de.source]
            if _vattr(bv, "type", "") != "property":
                continue
            for me in self._edge_in(de.source, "member"):
                if _vattr(self.graph.vs[me.source], "type", "") == "this":
                    bases.add(de.source)
                    break
        # Fix 148c: vids belonging to the write's own assignment statement
        # (the ast subtree rooted at the write's assign operator).  Sources
        # inside it are the primary RHS adjudication's territory — 147b only
        # rescues value delivered from OUTSIDE the statement (Fix 123
        # corpus-wide return DFG landing the callee's return variable on the
        # write node).
        own_stmt_vids: set[int] = set()
        for ae in self._edge_in(write_vid, "ast"):
            root = ae.source
            stack = [root]
            while stack:
                cur = stack.pop()
                if cur in own_stmt_vids:
                    continue
                own_stmt_vids.add(cur)
                for oe in self._edge_out(cur, "ast"):
                    stack.append(oe.target)
        for de in self._edge_in(write_vid, "dfg"):
            if de.source in bases or de.source == skip_vid:
                continue
            # Fix 148c (CVE-2026-71548 anchor fallout): skip sources inside
            # the write's own assignment statement — the assign's RHS subtree
            # is the primary RHS adjudication's territory (the caller traces
            # the rhs subtree root directly).  147b exists for value delivered
            # from OUTSIDE the statement: Fix 123's corpus-wide return DFG
            # lands the callee's return variable (or call node) directly on
            # the write node (`$this->bean->user_parameters =
            # requestToUserParameters()` is delivered via the callee's
            # `$params` @aor_utils.php:178 — task 7304 GT).  Re-adjudicating
            # same-statement edges from this second entry point flipped
            # verdicts the primary trace had already judged: osTicket task
            # 7321 kept 10 XSS rows alive via `$t->text = $content`
            # (class.dynamic_forms.php:263, raw $_POST) linked to keyed reads
            # of a disjoint object_hash family in class.translation.php.
            if de.source in own_stmt_vids:
                continue
            r = self._trace_dfg_direct(de.source, max_depth=20)
            if r is not None and r.is_controllable:
                return r
        return None

    def _php_is_ctor_param_store(self, rhs_vid: int, writer_func_vid: int) -> bool:
        """Fix 76d: True when the stored RHS identifier is a use of a formal
        parameter of the writer function AND that writer is a PHP
        ``__construct``.  Name-based: the RHS use node and the formal
        parameter node are distinct graph nodes."""
        if writer_func_vid is None:
            return False
        wf = self.graph.vs[writer_func_vid]
        if _vattr(wf, "label", "") != NodeLabel.FUNCTION.value:
            return False
        if (_vattr(wf, "name", "") or "").rsplit("\\", 1)[-1] != "__construct":
            return False
        rv = self.graph.vs[rhs_vid]
        if _vattr(rv, "label", "") != NodeLabel.IDENTIFIER.value:
            return False
        rname = _vattr(rv, "name", "") or ""
        if not rname:
            return False
        for pvid in self._find_own_children(writer_func_vid, child_label=NodeLabel.PARAMETER.value):
            if _vattr(self.graph.vs[pvid], "name", "") == rname:
                return True
        return False

    def _resolve_php_ctor_param_deps(self, writer_func_vid: int,
                                     max_depth: int,
                                     reader_class_name: str = "") -> "AnalysisResult | None":
        """Fix 76b: the writer is a constructor whose params are entry
        points.  Resolve them through ``new CLASS(...)`` call sites of the
        writer's class or any subclass (PHP ctor inheritance: froxlor's
        ``new MysqlServer([], $request['params'])`` binds
        ApiParameter::__construct's $params).  Returns the first
        controllable arg trace, else None.

        Fix 76c: when the property READ site's enclosing class is known,
        only ``new`` sites of THAT class (or its subclasses) may bind —
        instances of a sibling subclass never execute the reader's code,
        so binding their ctor args polluted sibling property reads
        (osticket: new AttachmentChunkedData($f) tainting
        OneSixAttachments' $this->meta)."""
        import re as _re76
        wclass = None
        for oe in self._edge_in(writer_func_vid, "own"):
            pn = self.graph.vs[oe.source]
            if _vattr(pn, "type", "") == "class":
                wclass = pn
                break
        if wclass is None:
            return None
        wname = _vattr(wclass, "name", "")
        if not wname:
            return None
        # class + direct subclass names (memoized per analyzer)
        _memo = getattr(self, "_php_subclass_names", None)
        if _memo is None:
            _memo = {}
            self._php_subclass_names = _memo
        if wname in _memo:
            names = _memo[wname]
        else:
            # Fix 170 (perf): direct subclasses from the one-shot children
            # index instead of walking every vertex on every memo miss.
            names = {wname} | set(self._php_class_children_index().get(wname, ()))
            _memo[wname] = names
        # Fix 76c: restrict to the reader's own instance set when known.
        if reader_class_name:
            _allowed = self._php_class_closure(reader_class_name)
            names = {n for n in names if n in _allowed}
            if not names:
                return None
        # new-expression sites by class name bucket
        new_vids: list[int] = []
        for cn in names:
            for nv in self._nname.get(("operator", cn), []):
                if _vattr(self.graph.vs[nv], "type", "") == "new":
                    new_vids.append(nv)
        if not new_vids:
            return None
        # writer formal params, positional
        param_list: list[int] = []
        for pvid in self._find_own_children(writer_func_vid, child_label=NodeLabel.PARAMETER.value):
            param_list.append(pvid)
        for nv in new_vids:
            arg_counter = 0
            for ae in self._edge_out(nv, "ast"):
                if _vattr(ae, "role", "") != "arg":
                    continue
                idx = _vattr(ae, "index", "")
                aidx = int(idx) if str(idx) not in ("", "None") else arg_counter
                if 0 <= aidx < len(param_list):
                    r = self.parameters_back(ae.target, max_depth=max_depth)
                    if r is not None and r.is_controllable:
                        return r
                arg_counter += 1
        return None

    def _resolve_java_param_deps(self, dep_names: list[str], writer_func_vid: int,
                                 max_depth: int) -> "AnalysisResult | None":
        """Fix 37a-2: dep names that are the writer function's formal
        params -- resolve each through the writer's call sites (cg in
        edges), taking the actual arg vid at each site and tracing it."""
        param_by_name: dict[str, int] = {}
        for pvid in self._find_own_children(writer_func_vid, child_label=NodeLabel.PARAMETER.value):
            pn = _vattr(self.graph.vs[pvid], "name", "")
            if pn:
                param_by_name[pn] = pvid
        param_list = sorted(param_by_name.items(), key=lambda kv: kv[1])
        for dn in (dep_names or []):
            if dn not in param_by_name:
                continue
            pidx = None
            for i, (pn, pvid) in enumerate(param_list):
                if pn == dn:
                    pidx = _vattr(self.graph.vs[pvid], "index", i)
                    try:
                        pidx = int(pidx) if str(pidx) != "" else i
                    except (TypeError, ValueError):
                        pidx = i
                    break
            _call_sites: list[int] = []
            for ce in self._edge_in(writer_func_vid, "cg"):
                call_vid = ce.source
                if _vattr(self.graph.vs[call_vid], "label", "") == NodeLabel.OPERATOR.value:
                    _call_sites.append(call_vid)
            if not _call_sites:
                # Fix 37a-2b: constructor call sites may connect via use
                # edges (new T references the constructor def) instead of cg.
                for ue in self._edge_in(writer_func_vid, "use"):
                    call_vid = ue.source
                    if _vattr(self.graph.vs[call_vid], "label", "") == NodeLabel.OPERATOR.value:
                        _call_sites.append(call_vid)
            for call_vid in _call_sites:
                for ae in self._edge_out(call_vid, "ast"):
                    if _vattr(ae, "role", "") != "arg":
                        continue
                    aidx = _vattr(ae, "index", None)
                    try:
                        aidx_i = int(aidx) if aidx is not None and str(aidx) != "" else None
                    except (TypeError, ValueError):
                        aidx_i = None
                    if pidx is not None and aidx_i is not None and aidx_i != int(pidx):
                        continue
                    sub = self.parameters_back(ae.target, max_depth=max_depth)
                    if sub is not None and sub.is_controllable:
                        return sub
        return None


    _JAVA_ACCUM_READS = frozenset({
        "toString", "toStringBuilder", "build", "getBuffer", "string",
        "value", "getQuery", "getSql", "getText", "getBody",
    })
    _JAVA_ACCUM_WRITES = frozenset({"write", "append", "add", "put",
                                    "addBatch", "concat", "insert", "addSql"})

    def _java_accum_read_sources(self, read_call_vid: int) -> list[tuple[int, int]]:
        """Fix 38: Java accumulator-object flow (write-side -> read-side).

        Builder/Writer objects accumulate fragments via mutating calls
        (write/append/...) whose ARGUMENTS carry taint; the assembled
        string is read back via toString()/build()/... on the same
        receiver.  The graph gives each such call a dotted full name
        ('this.out.write'), so read and write calls of the same
        accumulator share the dotted prefix.  Match on that prefix,
        take each write's non-constant dfg arg as a taint source.
        Same-file only; constant fragments contribute nothing."""
        rv = self.graph.vs[read_call_vid]
        if _vattr(rv, "type", "") not in ("method_call", "static_call"):
            return []
        rname = (_vattr(rv, "name", "") or "")
        rparts = rname.split(".")
        rshort = rparts[-1].strip("'\"")
        if rshort not in self._JAVA_ACCUM_READS or len(rparts) < 2:
            return []
        rprefix = ".".join(rparts[:-1])
        read_file = _vattr(rv, "file_path", "") or ""
        results: list[tuple[int, int]] = []
        for w in self._nlbl.get(NodeLabel.OPERATOR.value, []):
            wv = self.graph.vs[w]
            wname = (_vattr(wv, "name", "") or "")
            wparts = wname.split(".")
            if len(wparts) < 2:
                continue
            wshort = wparts[-1].strip("'\"")
            if wshort not in self._JAVA_ACCUM_WRITES:
                continue
            if ".".join(wparts[:-1]) != rprefix:
                continue
            wf = _vattr(wv, "file_path", "") or ""
            if wf and read_file and wf != read_file:
                continue
            wfunc = None
            for oe in self._edge_in(w, "own"):
                pn = self.graph.vs[oe.source]
                if _vattr(pn, "label", "") == NodeLabel.FUNCTION.value:
                    wfunc = oe.source
                    break
            for de in self._edge_in(w, "dfg"):
                av = self.graph.vs[de.source]
                if _vattr(av, "label", "") == NodeLabel.CONST.value:
                    continue
                aname = (_vattr(av, "name", "") or "")
                if aname == rprefix:
                    continue  # receiver node itself
                results.append((de.source, wfunc if wfunc is not None else w))
        return results

    # --- Function return analysis -----------------------------------------

    def analyze_function_return(self, call_vid: int,
                                  func_vid: int) -> AnalysisResult:
        """Analyze whether a function's return value is controllable.

        1. Map formal params to actual args (positional).
        2. Find return nodes and trace their expressions backward.
        3. If return depends on a controllable param → code=1.
           If return depends on a caller variable → code='deps'.
        """
        call_v = self.graph.vs[call_vid]
        depth_guard_43g: set[str] = set()

        # Formal params: own children with label=parameter
        param_vids = self._find_own_children(func_vid, child_label=NodeLabel.PARAMETER.value)
        # Fix 167j (CVE-2026-32871 FastMCP): python method `self` alignment.
        # A python method's formal-param own-children include `self` as the
        # first entry (param nodes carry no index attribute — enumeration
        # order IS the numbering: self=0, first real param=1, ...), while the
        # actual-arg list EXCLUDES the receiver (`self` binds to the call's
        # receiver, whose ast edge is role=receiver; role=arg edges number
        # 0,1,2 from the first real argument).  The positional map therefore
        # bound every formal param one actual arg to the RIGHT:
        # ``self._build_url(route.path, path_params, base_url)`` bound
        # path_template→path_params, so a clean template param inherited the
        # NEXT arg's taint.  In FastMCP's FIXED (quote-encoded) tree that
        # poisoned the receiver-side walk (url_path ← path_template ←
        # wrongly-bound path_params) into code=1, which outranked the quote()
        # repair (167h algebra: code=1 wins first) and kept httpx.Request
        # firing after the fix commit.  Skip the implicit receiver slot when
        # the call HAS a receiver; `cls` (classmethod) is the same slot.
        # PHP/Java/JS methods declare no receiver param, so the name check
        # never matches them — python-scoped by construction.
        _recv_167j = any(_vattr(e, "role", "") == "receiver"
                         for e in self._edge_out(call_vid, "ast"))
        if (_recv_167j and param_vids
                and _vattr(self.graph.vs[param_vids[0]], "name", "") in ("self", "cls")):
            param_vids = param_vids[1:]
        formal: dict[int, tuple[int, str]] = {}
        for pvid in param_vids:
            pv = self.graph.vs[pvid]
            pidx = _vattr(pv, "index", len(formal))
            formal[int(pidx) if pidx else len(formal)] = (pvid, _vattr(pv, "name", ""))

        # Actual args: ast edges with role=arg from the call operator
        actual_args: dict[int, int] = {}
        arg_counter = 0
        for e in self._edge_out(call_vid, "ast"):
            if _vattr(e, "role") == "arg":
                # Fix 167j: ast arg edges carry ``arg_index`` (0,1,2...);
                # ``index`` is empty on them, so the old read silently fell
                # to the counter.  Read the canonical attribute first and
                # treat 0 as a valid index (the legacy ``if idx`` idiom
                # misread index-0 as unset).
                idx = _vattr(e, "arg_index", None)
                if idx in (None, ""):
                    idx = _vattr(e, "index", None)
                actual_args[int(idx) if idx not in (None, "") else arg_counter] = e.target
                arg_counter += 1

        # Classify formal params by actual arg controllability
        controllable_indices: set[int] = set()
        caller_deps: list[str] = []
        # Fix 224e: a resolved-pt callee's return value depends only on the
        # pt-position params — the NAME of a non-pt actual (the KEY of a
        # lookup whose return is container data at that key, pfSense
        # config_get_path family) must not enter caller_deps either: the 52k
        # dep-chaser resolves deps by name in the caller scope and inherits
        # the key arg's taint (fixture :21 leaked via '$k' → $_REQUEST).
        _pt_deps24e: set[int] | None = None
        if func_vid is not None and 0 <= func_vid < self.graph.vcount():
            _tp24e = (_vattr(self.graph.vs[func_vid], "taint_passthrough", [])
                      or _vattr(self.graph.vs[func_vid], "func_summary_pt", []))
            if _tp24e:
                if not isinstance(_tp24e, (list, tuple, set)):
                    _tp24e = [_tp24e]
                if "all" not in _tp24e:
                    _pt_deps24e = set()
                    for _i in _tp24e:
                        if isinstance(_i, bool):
                            continue
                        if isinstance(_i, int):
                            _pt_deps24e.add(_i)
                        elif isinstance(_i, str) and _i.lstrip("-").isdigit():
                            _pt_deps24e.add(int(_i))
        for fidx, (pvid, pname) in formal.items():
            if fidx not in actual_args:
                continue
            av = self.graph.vs[actual_args[fidx]]
            aname = _vattr(av, "name", "")
            if self._is_source_variable(aname):
                controllable_indices.add(fidx)
            elif _vattr(av, "label") == NodeLabel.CONST.value:
                pass
            elif _vattr(av, "label") == NodeLabel.OPERATOR.value:
                # Fix 52l: the actual arg is itself a call/expression node —
                # recursing by NAME (caller_deps) can never find it (there is
                # no identifier of that name); pb the arg vid directly and
                # only fall back to name-deps when the trace is inconclusive.
                # (Fix 52l-replay: positional depth arg, no _MAX_AFR_DEPTH
                # constant in this codebase.)
                _op_res = self.parameters_back(
                    actual_args[fidx], call_vid, 20)
                if _op_res is not None and _op_res.is_controllable:
                    controllable_indices.add(fidx)
                    continue
                if _pt_deps24e is None or fidx in _pt_deps24e:
                    caller_deps.append(aname)
            else:
                if _pt_deps24e is None or fidx in _pt_deps24e:
                    caller_deps.append(aname)

        # Find return children
        # Fix 46e-5: returns may be nested inside branch/loop subtrees
        # (PHP: function -own-> branch -own-> return).  Search the whole
        # own/ast subtree recursively; only conclude "no return" when the
        # body truly has none.
        return_vids = self._find_own_children(func_vid, child_label=NodeLabel.RETURN.value)
        if not return_vids:
            _stk = [func_vid]
            _seen = set()
            while _stk:
                _x = _stk.pop()
                if _x in _seen:
                    continue
                _seen.add(_x)
                if (_x != func_vid
                        and _vattr(self.graph.vs[_x], "label", "") == NodeLabel.RETURN.value):
                    return_vids.append(_x)
                # Fix 173 (CVE-2026-45568 zrok): a nested python def owns its
                # own returns — do not descend into it.  Without this gate
                # the route handler's `return Response(...)` became a return
                # of the app-factory `_create_app`, and `serve(self._app)`
                # inherited the handler's request.* member-chain taint.
                # Mirrors the function_summary.py gate (Fix 173).
                if (_x != func_vid
                        and _vattr(self.graph.vs[_x], "label", "") == NodeLabel.FUNCTION.value
                        and _vattr(self.graph.vs[_x], "language", "") == "python"
                        and _vattr(self.graph.vs[_x], "raw_type", "") in ("FunctionDef", "AsyncFunctionDef")):
                    continue
                # Fix 170 (perf): own/ast out-edges in edge order via the index
                for _e in sorted((e for _lb in ("own", "ast") for e in self._edge_out(_x, _lb)),
                                 key=lambda _e2: _e2.index):
                    _stk.append(_e.target)
        if not return_vids:
            return AnalysisResult(code=3,
                                  reason=f"No return in func vid={func_vid}",
                                  expr_lineno=_vattr(call_v, "lineno", 0))

        for ret_vid in return_vids:
            rv = self.graph.vs[ret_vid]
            # Find return expression via ast[role=value/rhs] or dfg backward
            expr_vid: int | None = None
            for e in self._edge_out(ret_vid, "ast"):
                if _vattr(e, "role") in ("value", "rhs"):
                    expr_vid = e.target
                    break
            if expr_vid is None:
                ups = self._get_dfg_sources(ret_vid)
                expr_vid = ups[0] if ups else None
            if expr_vid is None:
                continue

            ev = self.graph.vs[expr_vid]
            ename = _vattr(ev, "name", "")

            # Check if expr directly names a controllable formal param
            for fidx, (pvid, pname) in formal.items():
                if ename == pname:
                    if fidx in controllable_indices:
                        return AnalysisResult(
                            code=1,
                            reason=f"Returns controllable param '{pname}'",
                            path=[call_vid, func_vid, ret_vid, expr_vid],
                            expr_lineno=_vattr(rv, "lineno", 0))
                    caller_deps.append(pname)

            # Recurse into return expression
            # Fix 83: bind formal params to THIS call's args so the
            # recursion resolves params context-sensitively.
            _b83: dict = {pvid: (actual_args[fidx], call_vid)
                          for fidx, (pvid, _pn) in formal.items() if fidx in actual_args}
            _b83["__sig__"] = ("afr", call_vid, func_vid)
            self._afr_bindings.append(_b83)
            try:
                sub = self.parameters_back(expr_vid, context_vid=func_vid, max_depth=20)
            finally:
                self._afr_bindings.pop()
            if not sub.is_controllable:
                # Fix 42j: PHP ternary returns render as a branch node
                # whose BFS doesn't descend into iftrue/iffalse children
                # (e.g. GetPayload: !empty($this->payload[$key]) ?
                # $this->payload[$key] : $default).  Trace each ast
                # sub-branch directly — any controllable arm makes the
                # return controllable.
                if _vattr(ev, "label") == NodeLabel.BRANCH.value or _vattr(ev, "type") in ("ternary", "if"):
                    for be in self._edge_out(expr_vid, "ast"):
                        if _vattr(be, "role") not in ("iftrue", "iffalse", "value"):
                            continue
                        # Fix 83: keep the binding frame active for the arm
                        # recursion (it runs after sub's frame was popped).
                        self._afr_bindings.append(_b83)
                        try:
                            arm = self.parameters_back(be.target, context_vid=func_vid, max_depth=20)
                        finally:
                            self._afr_bindings.pop()
                        if arm.is_controllable:
                            return arm
            if sub.is_controllable:
                return sub
            # Fix 167k (CVE-2026-32871 FastMCP): the callee's OWN
            # sanitization is authoritative.  When the return-expression
            # walk concludes REPAIRED (code=2 — a registered sanitizer
            # neutralized the flow inside the callee, e.g. FastMCP's fixed
            # _build_url quote()-encoding its path params), surface that
            # verdict instead of falling through to the caller_deps
            # ladder: "Return depends on caller vars" is a data-dependency
            # over-approximation, and the 52k caller-scope dep chase
            # re-reports taint the callee already killed (the fixed tree
            # kept firing httpx.Request through the tainted path_params
            # arg even though quote() repaired it).  Controllable still
            # wins (checked above); the consult gate at the call site
            # already honors is_repaired (6700) — this only stops AFR from
            # degrading a verified repair into "deps".
            # Fix 167k2 (CVE-2026-32871, gates round2 anchor task 8620
            # +0/-3): the repair-over-deps short-circuit is python-gated.
            # Ungated it repeated the 167h/167h2 bug class — the verdict
            # flip applied to PHP too and killed three baseline osticket
            # rows (dynamic-form.inc.php:147, helptopic.inc.php:394,
            # dynamic-form-fields-view.tmpl.php:35, all CVI 1000
            # __()/get() echo chains), where the callee's own return walk
            # concludes repaired while the caller-deps ladder was the
            # channel that re-derived the taint (chain: echo <- __ <-
            # getFieldType <- get <- $_GET/$_POST).  For PHP the
            # caller_deps over-approximation is the historical, anchor-
            # baselined behavior; the FastMCP fixed-tree kill that needs
            # this short-circuit is python-only.
            if sub.is_repaired and self.language == "python":
                return sub
            if sub.has_deps:
                caller_deps.extend(sub.deps)

            # Fix 43g: SSA break fallback — `return $x` where the return's
            # $x node has no dfg in-edge (foreach-built values link their
            # aug_assign rhs subtrees, not the return use-site).  Retry via
            # every same-name variable's assign/aug_assign RHS inside this
            # function; the rhs subtree is where stored-XSS table bridges
            # and view bridges fire.  (CVI-115534: generate_index_contact
            # returns $hasil but only the L867 concat rhs carries taint.)
            if ename and ename not in depth_guard_43g:
                depth_guard_43g.add(ename)
                fn_fp = _vattr(self.graph.vs[func_vid], "file_path", "") or ""
                fn_ln0 = _vattr(self.graph.vs[func_vid], "lineno", 0)
                # Fix 170 (perf): same-file bucket (Fix 128 index); the
                # file filter below is kept, so the admitted set is unchanged.
                for sib in self._ensure_nfile().get(("identifier", ename, fn_fp), ()):
                    svv = self.graph.vs[sib]
                    if (_vattr(svv, "file_path", "") or "") != fn_fp:
                        continue
                    _ln = _vattr(svv, "lineno", 0) or 0
                    if _ln < (fn_ln0 or 0):
                        continue
                    # Fix 82 (CVE-2026-32613 anchor regression): the old
                    # filter was "same file AND lineno >= function start"
                    # with NO upper bound — assignments in LATER functions
                    # of the same file (or at global scope below it) were
                    # treated as defs of this function's `return $x`, so a
                    # global `$name = $_POST[...]` below the function
                    # poisoned its return summary ("return 'name' ←
                    # same-name assign rhs" ×153 FP on osticket once Fix 80
                    # weak-update merge edges let the RHS trace reach the
                    # superglobal).  Restrict sibs to identifiers whose
                    # enclosing function IS func_vid; when own/ast ancestry
                    # cannot resolve the enclosing function (normalizer
                    # quirk), fall back to the old positional filter so the
                    # CVI-115534 rhs bridge still works.
                    _sib_func = self._get_enclosing_func_vid(sib)
                    if _sib_func is not None:
                        if _sib_func != func_vid:
                            continue
                    # else: unresolved scope — keep the lineno>=fn_ln0 fallback
                    for le in self._edge_in(sib, "ast"):
                        if _vattr(le, "role", "") != "lhs":
                            continue
                        av = self.graph.vs[le.source]
                        if _vattr(av, "type", "") not in ("assign", "aug_assign"):
                            continue
                        for re_ in self._edge_out(le.source, "ast"):
                            if _vattr(re_, "role", "") != "rhs":
                                continue
                            # Fix 83: rhs walk is inside the callee body —
                            # keep this call's binding frame active.
                            self._afr_bindings.append(_b83)
                            try:
                                r43g = self.parameters_back(re_.target, context_vid=func_vid, max_depth=20)
                            finally:
                                self._afr_bindings.pop()
                            if r43g is not None and r43g.is_controllable:
                                r43g.reason = (f"return '{ename}' ← same-name "
                                               f"assign rhs: {r43g.reason}")
                                return r43g

        if controllable_indices:
            # Fix 224b: with a resolved positional summary the return value
            # depends only on pt-position params.  A controllable arg at a
            # NON-pt position (the KEY of a lookup whose return is container
            # data at that key, pfSense config_get_path family) must not
            # drive this conservative verdict.  Unresolved pt keeps the old
            # behavior; 'all' is open-ended.
            if func_vid is not None:
                _pt104 = (_vattr(self.graph.vs[func_vid], "taint_passthrough", [])
                          or _vattr(self.graph.vs[func_vid], "func_summary_pt", []))
                if _pt104:
                    if not isinstance(_pt104, (list, tuple, set)):
                        _pt104 = [_pt104]
                    if "all" not in _pt104:
                        _ptset104: set[int] = set()
                        for _i in _pt104:
                            if isinstance(_i, bool):
                                continue
                            if isinstance(_i, int):
                                _ptset104.add(_i)
                            elif isinstance(_i, str) and _i.lstrip("-").isdigit():
                                _ptset104.add(int(_i))
                        controllable_indices = {
                            _ci for _ci in controllable_indices
                            if _ci in _ptset104}
        if controllable_indices:
            return AnalysisResult(code=1, reason="Return depends on controllable params",
                                  deps=caller_deps,
                                  expr_lineno=_vattr(call_v, "lineno", 0))
        # Fix 125c (CVE-2026-111217): source-summary 判定必须先于 caller_deps
        # 短路。Fix 124c 的返回值绑定边让本函数能走进 callee 体内收集
        # caller_deps（get_configured_vip($carpid) → callee 内 $vipinterface
        # ← 调用方 $carpid），非可控 deps 会在 72h 之前以 code="deps"
        # 提前返回——而 72h 的语义恰恰是「source 摘要无需任何调用方
        # 证据即认证返回值可控」（存入配置树的污点经 load 读回，与调用
        # 方实参无关）。caller_deps 与 source 摘要并存时，source 语义赢。
        if func_vid is not None:
            _sum125c = _vattr(self.graph.vs[func_vid], "func_summary_type", "")
            if _sum125c == "source":
                return AnalysisResult(
                    code=1,
                    reason=f"return of source-summary function '{_vattr(self.graph.vs[func_vid], 'name', '')}'",
                    expr_lineno=_vattr(call_v, "lineno", 0))
        if caller_deps:
            return AnalysisResult(code="deps",
                                  reason=f"Return depends on caller vars: {caller_deps}",
                                  deps=caller_deps,
                                  expr_lineno=_vattr(call_v, "lineno", 0))
        # Fix 72h: callee carries a computed function summary — a 'source'
        # summary (config-file read getters, CVE-2026-109830) certifies the
        # call return value as controllable WITHOUT any caller-side evidence.
        if func_vid is not None:
            _sum72h = _vattr(self.graph.vs[func_vid], "func_summary_type", "")
            if _sum72h == "source":
                return AnalysisResult(
                    code=1,
                    reason=f"return of source-summary function '{_vattr(self.graph.vs[func_vid], 'name', '')}'",
                    expr_lineno=_vattr(call_v, "lineno", 0))
        return AnalysisResult(code=3,
                              reason=f"Return inconclusive (call={call_vid}, func={func_vid})",
                              expr_lineno=_vattr(call_v, "lineno", 0))

    # --- Branch constraint analysis ---------------------------------------

    def analyze_branch_constraint(self, sink_vid: int) -> dict:
        """Check if sink is protected by a branch condition.

        Walks up own edges to find enclosing branch nodes, then checks
        their condition for type-validation, strict regex, etc.

        Returns: {"protected": bool, "constraints": [...], "reason": str}
        """
        constraints: list[dict] = []
        protected = False

        for bvid in self._find_enclosing_branches(sink_vid):
            bv = self.graph.vs[bvid]
            cond = _vattr(bv, "condition", "")
            btype = _vattr(bv, "type", "")
            if not cond:
                continue
            for func in _TYPE_VALIDATION_FUNCS:
                if func in cond:
                    constraints.append({"type": "type_validation",
                                        "function": func, "branch_type": btype})
                    protected = True
            if "preg_match" in cond and self._has_strict_regex(cond):
                constraints.append({"type": "regex_validation",
                                    "pattern": cond, "branch_type": btype})
                protected = True
            if "===" in cond or "==" in cond:
                constraints.append({"type": "equality_check",
                                    "condition": cond, "branch_type": btype})

        return {
            "protected": protected,
            "constraints": constraints,
            "reason": (f"Protected: {constraints}" if protected
                       else f"No protective constraints for vid={sink_vid}"),
        }

    # --- Decision marking -------------------------------------------------

    def mark_decision(self, vid: int, decision: dict) -> None:
        """Append analysis decision to vertex's 'analysis_decisions' attribute."""
        v = self.graph.vs[vid]
        existing: list = _vattr(v, "analysis_decisions", [])
        if not isinstance(existing, list):
            existing = []
        existing.append(decision)
        v["analysis_decisions"] = existing

    # --- Taint path search ------------------------------------------------

    def find_taint_paths(self, source_vid: int, sink_vid: int,
                         max_depth: int = 20) -> list[dict]:
        """BFS forward along dfg edges from source to sink.

        Returns list of dicts: {"path": [vid...], "length": int, "decisions": []}
        """
        results: list[dict] = []
        visited: set[int] = set()
        queue: deque[tuple[int, int, list[int]]] = deque()
        queue.append((source_vid, 0, [source_vid]))

        while queue:
            cur_vid, depth, path = queue.popleft()
            if depth >= max_depth:
                continue
            # Fix 48h: splice concat ast leaves on first visit
            _cv = self.graph.vs[cur_vid]
            if (cur_vid not in _spliced_concat_leaves
                    and _vattr(_cv, "label", "") == "operator"
                    and _vattr(_cv, "type", "") == "binary_op"
                    and _vattr(_cv, "name", "") == "."):
                _spliced_concat_leaves.add(cur_vid)
                for _leaf in _concat_ast_leaves(cur_vid):
                    if _leaf not in visited:
                        visited.add(_leaf)
                        queue.append((_leaf, depth + 1, path + [_leaf]))
            if cur_vid == sink_vid:
                results.append({"path": path, "length": len(path), "decisions": []})
                continue
            for e in self._edge_out(cur_vid, "dfg"):
                tgt = e.target
                if tgt not in visited:
                    visited.add(tgt)
                    queue.append((tgt, depth + 1, path + [tgt]))
        return results

    # --- Internal helpers -------------------------------------------------

    # ── Fix 43i: O(deg) adjacency index (built lazily once) ──────────
    # igraph's es.select(_source=X, label=L) scans ALL edges — O(E) per
    # query.  The stored-XSS bridges (Fix 43) fire hundreds of such
    # queries per sink, turning a 5-minute scan into 80+ minutes.  Build
    # outgoing/incoming maps keyed by (label, vid) ONCE and reuse.
    def _edge_out(self, vid: int, label: str):
        idx = getattr(self, "_adj_out", None)
        if idx is None:
            idx = {}
            for _e in self.graph.es:
                idx.setdefault((_e["label"], _e.source), []).append(_e)
            self._adj_out = idx
        return idx.get((label, vid), ())

    def _edge_in(self, vid: int, label: str):
        idx = getattr(self, "_adj_in", None)
        if idx is None:
            idx = {}
            for _e in self.graph.es:
                idx.setdefault((_e["label"], _e.target), []).append(_e)
            self._adj_in = idx
        return idx.get((label, vid), ())

    def _php_display_member(self, pos, *, direct=False):
        """只读本次表达式的成员语法。数组的实参节点可能是容器，也可能是首个下标。"""
        part = self.graph.vs[pos]
        kind = _vattr(part, "type", "")
        if kind not in ("variable", "property"):
            return None
        unknown = "来源未知"
        if kind == "property":
            owners = self._edge_in(pos, "member")
            if len(owners) != 1:
                return unknown
            base = owners[0].source
        else:
            base = pos
        edges = self._edge_out(base, "member")
        if not edges and base == pos:
            return None
        owner = self.graph.vs[base]
        name = str(_vattr(owner, "name", "") or "")
        if (_vattr(owner, "type", "") != "variable" or not re.fullmatch(r"\$\w{1,20}", name)
                or len(edges) != 1 or (base != pos and edges[0].target != pos)):
            return unknown
        # 同一容器下多个并列节点无法确定实际顺序。不沿赋值或调用去补齐键。
        keys = []
        while edges:
            if len(edges) != 1 or len(keys) >= 3:
                return unknown
            edge = edges[0]
            member = self.graph.vs[edge.target]
            key = str(_vattr(member, "name", "") or "")
            if _vattr(member, "type", "") != "property":
                return unknown
            access = _vattr(edge, "access_type", "")
            if access == "property":
                if keys or not re.fullmatch(r"\w{1,20}", key) or self._edge_out(edge.target, "member"):
                    return unknown
                # 普通属性的既有说明可能还含写入信息，不用属性名覆盖它。
                return None if direct else f"属性 {name}->{key}（值来源未知）"
            if access != "array_offset":
                return unknown
            if re.fullmatch(r"\$\w{1,20}", key):
                if self._edge_out(edge.target, "member"):
                    return unknown
                container = name + ''.join(f'[{part}]' for part in keys)
                return f"{container} 中下标记为 {key} 的项（实际键和来源未知）"
            if not re.fullmatch(r"\w{1,20}", key):
                return unknown
            keys.append(key)
            edges = self._edge_out(edge.target, "member")
        if len(name) + sum(map(len, keys)) > 21:
            return unknown
        return f"{name} 的 {' / '.join(keys)} 项"

    def _php_choice_explanation(self, vid, path):
        """优先说明已核实的格式输出。三元分支名称只记录条件。"""
        display_note = _vattr(self.graph.vs[vid], "formatted_display", "")
        if display_note:
            return display_note
        args = [e.target for e in self._edge_out(vid, "ast") if _vattr(e, "role", "") == "arg"]
        if len(args) == 1 and str(_vattr(self.graph.vs[vid], "output_count", "") or "1") == "1":
            detail = self._php_display_member(args[0], direct=True)
            if detail:
                return f"显示{detail}" if detail == "来源未知" else f"显示 {detail}"
            if _vattr(self.graph.vs[args[0]], "raw_type", "") == "TernaryOp":
                # 关联节点可能只记录某个分支，展示时以当前显示语句的三个位置为准。
                return self._php_display_choice(args[0])
        if not path:
            return None
        branch = self.graph.vs[path[-1]]
        if _vattr(branch, "raw_type", "") != "TernaryOp":
            return None

        # 仅直接输出或经拼接输出时，才说明分支的值。不要跨调用或借用同行其他表达式。
        unknown = "关联节点记录三元选择条件，显示来源未知"
        if path[0] != vid:
            return unknown
        for parent, child in zip(path, path[1:]):
            node = self.graph.vs[parent]
            if parent != vid and not (_vattr(node, "type", "") == "binary_op"
                                      and _vattr(node, "name", "") == "."):
                return unknown
            roles = ("arg",) if parent == vid else ("left", "right")
            if not any(e.target == child and _vattr(e, "role", "") in roles
                       for e in self._edge_out(parent, "ast")):
                return unknown

        return self._php_display_choice(path[-1])

    def _php_display_choice(self, pos):
        branch = self.graph.vs[pos]
        edges = self._edge_out(pos, "ast")

        # 三项合计需留在结果说明的 100 字符内，不能截断名称造成误认。
        def describe(role):
            parts = [e.target for e in edges if _vattr(e, "role", "") == role]
            if len(parts) != 1:
                return "来源未知"
            part = self.graph.vs[parts[0]]
            kind = _vattr(part, "type", "")
            if _vattr(part, "label", "") == "const" and kind == "literal":
                return "固定值"
            detail = self._php_display_member(parts[0])
            if detail:
                return detail
            name = str(_vattr(part, "name", "") or "")
            if kind == "variable" and re.fullmatch(r"\$\w{1,20}", name):
                return name
            return "来源未知"

        yes = "条件值本身" if _vattr(branch, "shorthand_ternary", "") == "yes" else describe("iftrue")

        def display(value):
            return "来源未知" if value == "来源未知" else f"显示 {value}"

        note = f"选择条件为 {describe('condition')}，真分支{display(yes)}，假分支{display(describe('iffalse'))}"
        return note if len(note) <= 100 else "三元选择的说明过长，显示来源未知"

    def _php_format_origin(self, vid: int):
        """仅校正既有输出记录的来源。缺少字符串位的边时保留记录，不能借用整数位。"""
        if self.language != "php" or _vattr(self.graph.vs[vid], "raw_type", "") not in ("Echo", "Print"):
            return None

        def children(pos, roles):
            return [e.target for e in self._edge_out(pos, "ast") if _vattr(e, "role", "") in roles]

        parts = children(vid, ("arg",))
        origins = []
        formatted = False
        seen = set()
        for part in parts:
            if part in seen:
                continue
            seen.add(part)
            v = self.graph.vs[part]
            if _vattr(v, "type", "") == "binary_op" and _vattr(v, "name", "") == ".":
                parts.extend(children(part, ("left", "right")))
                continue
            indexes = _vattr(v, "string_output_slots", "")
            if _vattr(v, "fixed_output_slots", "") == "fixed":
                formatted = True
            elif indexes:
                formatted = True
                slots = set(indexes.split(","))
                origins.extend(e.target for e in self._edge_out(part, "ast")
                               if _vattr(e, "role", "") == "arg"
                               and str(_vattr(e, "arg_index", "")) in slots)
            else:
                origins.append(part)
        if not formatted:
            return None
        seen.clear()
        encoded = None
        for origin in origins:
            if origin in seen:
                continue
            seen.add(origin)
            v = self.graph.vs[origin]
            if _vattr(v, "label", "") == "const":
                continue
            if _vattr(v, "raw_type", "") == "TernaryOp":
                # 简写条件为真时返回条件本身；普通条件仅决定分支。
                yes = "condition" if _vattr(v, "shorthand_ternary", "") == "yes" else "iftrue"
                origins.extend(children(origin, (yes, "iffalse")))
                continue
            # 编码前的来源只用于解释。无完整输出环境时不据此判断编码有效。
            if (_vattr(v, "raw_type", "") == "FunctionCall"
                    and _vattr(v, "name", "") in ("htmlspecialchars", "trim")):
                for edge in self._edge_out(origin, "ast"):
                    if _vattr(edge, "role", "") == "arg" and str(_vattr(edge, "arg_index", "")) == "0":
                        source = self.parameters_back(edge.target)
                        if source and source.is_controllable:
                            if v["name"] == "trim":
                                return AnalysisResult(code=source.code, path=[origin] + source.path,
                                                      reason="裁剪前来源：" + source.reason)
                            # 另一字符串位可能直接输出原值，优先记录未编码的来源。
                            encoded = AnalysisResult(code=source.code, path=[origin] + source.path,
                                                     reason="编码前来源，输出上下文待核：" + source.reason)
                continue
            source = self.parameters_back(origin)
            if source and source.is_controllable:
                return source
        return encoded or AnalysisResult(reason="格式化输出的非整数部分来源待核，未证实独立来源")

    def _php_numeric_output(self, vid: int) -> bool:
        """仅接受整个输出的数值证明，或整数与固定文本组成的完整格式。"""
        return self._php_proven_output(vid, include_labels=False)

    def _php_proven_output(self, vid: int, *, include_labels=True) -> bool:
        """仅在完整单值输出上使用文案证明，不把字符串标记为数值。"""
        if self.language != "php":
            return False
        call = self.graph.vs[vid]
        raw = _vattr(call, "raw_type", "")
        if raw == "Echo":
            if str(_vattr(call, "output_count", "")) != "1":
                return False
        elif raw != "Print":
            return False
        args = [e.target for e in self._edge_out(vid, "ast") if _vattr(e, "role", "") == "arg"]
        if len(args) != 1:
            return False
        if _vattr(call, "integer_choice_output", "") == "yes":
            return True
        if include_labels and _vattr(call, "label_choice_output", "") in ("text", "mixed"):
            return True
        if include_labels and self._php_entry_file and _vattr(call, "entry_label_output", "") == "yes":
            path = _vattr(call, "file_path", "")
            return bool(path and os.path.realpath(path) == self._php_entry_file)
        caption = _vattr(call, "local_caption", "")
        if include_labels and caption:
            if not hasattr(self, "_php_caption_counts"):
                from collections import Counter
                self._php_caption_counts = Counter(
                    v["name"].lower() for v in self.graph.vs.select(raw_type_eq="Function"))
            return self._php_caption_counts[caption] == 1
        root = self.graph.vs[args[0]]
        if (_vattr(root, "raw_type", "") == "FunctionCall"
                and _vattr(root, "fixed_output_slots", "") == "fixed"):
            return True
        return (_vattr(root, "type", "") == "binary_op"
                and _vattr(root, "name", "") in _PHP_ARITH_BINARY_OPS
                and self._php_arith_yields_number(args[0]))

    # ── Fix 191d2 (CVE-2025-67325) ──
    def _php_arith_yields_number(self, op_vid: int) -> bool:
        """Is this PHP ``+ - * / % **`` operator PROVABLY producing a number?

        PHP ``+`` is overloaded: ``array + array`` is a UNION that keeps
        every element of both operands, so element taint survives and may
        be echoed / concatenated downstream (osticket anchor:
        ``$fields = array(...) + $cdata`` → ``echo $path`` /
        ``echo $label``; ``$queues = array(0 => '…') + $queues`` →
        ``echo $id`` / ``echo $name``).  Pruning such a node as "the
        result is a number" silently dropped six CVI 1000 rows.

        The prune is only sound when an operand is a numeric literal:
        PHP coerces ``"…" + 1`` to int/float, so a literal guarantees the
        result is a number and no string payload survives.  That keeps the
        QloApps case (``$key + 1``) and stays conservative everywhere else
        — an operator between two unproven operands keeps flowing.

        Every channel that prunes arithmetic (start node, main BFS, weak
        def-chain walker) must consult this same predicate (Fix 105
        discipline).
        """
        _cache = getattr(self, "_arith_num_cache", None)
        if _cache is None:
            _cache = self._arith_num_cache = {}
        hit = _cache.get(op_vid)
        if hit is not None:
            return hit

        def _numeric(vid: int, depth: int = 0) -> bool:
            v = self.graph.vs[vid]
            if _vattr(v, "label", "") == "const" and \
                    _vattr(v, "type", "") in _PHP_NUMERIC_LITERAL_TYPES:
                return True
            # (int)/(float) casts and unary +/- over a numeric literal are
            # numeric too (``-1`` arrives as unary over the literal).
            if depth >= 2:
                return False
            vtype = _vattr(v, "type", "")
            if vtype == "type_cast" and _vattr(v, "name", "") in (
                    "int", "integer", "float", "double", "real"):
                return True
            name = _vattr(v, "name", "")
            # 空合并等运算仍可能返回数组，不能传递数值证明。
            if ((vtype == "binary_op" and name in _PHP_ARITH_BINARY_OPS)
                    or (vtype == "unary_op" and name in ("+", "-"))):
                for e in self._edge_out(vid, "ast"):
                    if _vattr(e, "role", "") in ("left", "right", "operand", "expr"):
                        if _numeric(e.target, depth + 1):
                            return True
            return False

        verdict = any(
            _numeric(e.target)
            for e in self._edge_out(op_vid, "ast")
            if _vattr(e, "role", "") in ("left", "right", "operand", "expr"))
        _cache[op_vid] = verdict
        return verdict

    # ── Fix 142h (CVE-2026-104126 JumpServer): safe-veto identity proof ──
    #
    # Rule 3a2's safe-defer treats the FIRST function use-target's (or any
    # same-name def's) 'safe' annotation as decisive.  Use edges are
    # bare-name: `self.generate(path_dir)` inside JMSInventory links to
    # NodeAssetsUtil.generate AND FakeDataGenerator.generate across the
    # corpus.  When one of those foreign defs carries a safe summary, the
    # veto fired before Rule 4's Fix 142g same-class binding ever ran and
    # the whole inventory write chain died (scan3/scan4 GT-miss: `data`
    # verdict code=2 "safe function 'generate'" from the direct branch).
    # Doctrine (Fix 137f enclosing-class-first + Fix 101 veto asymmetry):
    # when the call site is a python method_call with a resolvable
    # enclosing class AND a same-class def exists among the use targets,
    # that same-class def IS the genuine callee — only ITS annotations may
    # veto.  A different-class safe def is a bare-name hijack.
    # source/passthrough annotations from any target remain acceptable
    # (over-approximation favours detection); vetoes require proof.

    def _enclosing_class_vid(self, vid: int, max_hops: int = 24):
        """Nearest class node enclosing vid via own (fallback ast) parents."""
        hop = vid
        for _ in range(max_hops):
            parents = [e.source for e in self._edge_in(hop, "own")] or \
                [e.source for e in self._edge_in(hop, "ast")]
            if not parents:
                return None
            hop = parents[0]
            if _vattr(self.graph.vs[hop], "label", "") == "class":
                return hop
        return None

    def _def_owner_class_vid(self, fvid: int):
        """Class node owning function fvid (method, or one nesting level)."""
        for pe in self._edge_in(fvid, "own"):
            pl = _vattr(self.graph.vs[pe.source], "label", "")
            if pl == "class":
                return pe.source
            if pl == "function":
                for pe2 in self._edge_in(pe.source, "own"):
                    if _vattr(self.graph.vs[pe2.source], "label", "") == "class":
                        return pe2.source
        return None

    def _safe_veto_hijack_pred(self, call_vid: int, method_call: bool):
        """Memoized predicate fvid -> hijacked?.  None = legacy veto stands
        (not python, not a method_call, unresolvable call-site class, or no
        same-class def among the call's use targets)."""
        cache = getattr(self, "_hijack_pred_142h", None)
        if cache is None:
            cache = self._hijack_pred_142h = {}
        if call_vid in cache:
            return cache[call_vid]
        pred = None
        if self.language == "python" and method_call:
            call_cls = self._enclosing_class_vid(call_vid)
            if call_cls is not None:
                same_class_exists = False
                for ue in self._edge_out(call_vid, "use"):
                    if _vattr(self.graph.vs[ue.target], "label", "") != NodeLabel.FUNCTION.value:
                        continue
                    if self._def_owner_class_vid(ue.target) == call_cls:
                        same_class_exists = True
                        break
                if same_class_exists:
                    pred = lambda fvid: self._def_owner_class_vid(fvid) != call_cls
        cache[call_vid] = pred
        return pred

    def _py_safe_veto_unanimous(self, call_vid: int) -> bool:
        """Fix 199b (CVE-2026-7873 / GT CVE-2026-10561): may a 'safe' use
        target veto THIS python call?

        The python normalizer binds a bare-name method call to EVERY
        same-named real def (duck-typing fan-out); the scanner's safe-cut
        already treats such a call as provably safe only when ALL candidates
        are safe (Fix 97: "python 侧存在非 safe（含未知/外部占位）候选时保守
        保留"), but the analyzer's veto sites (sink-arg pre-check, Rule 3
        defer + same-name shortcut, assign-RHS, ``_is_safe_function_call``)
        kept ANY-safe.  Langflow 1.9.3: ``python_repl.run(self.python_code)``
        (langchain PythonREPL.run -> exec, the 10561 GT) fans out to 8 real
        `run` defs; three are own-safe (other classes' httpx wrappers) and
        the ANY veto killed the GT on every full-tree scan while the 2-file
        mini (no same-name safe def) still detected it.

        Unanimity is required over REAL in-language defs only (FUNCTION
        nodes with this analyzer's language that are not external
        placeholders): a def is "safe" when func_summary_type or taint_type
        says so, anything else (passthrough / source / unknown / no summary)
        contradicts the veto.  With no real def the question is vacuous
        (True) — external hubs and cross-language nodes keep their calibrated
        semantics.  Non-python callers never reach here (gated at the call
        sites), so PHP/Java keep their anchor-calibrated ANY-safe veto.
        Memoized per call op: summaries are final before analysis starts."""
        cache = getattr(self, "_py_unanimous_199b", None)
        if cache is None:
            cache = self._py_unanimous_199b = {}
        got = cache.get(call_vid)
        if got is not None:
            return got
        ok = True
        for ue in self._edge_out(call_vid, "use"):
            tv = self.graph.vs[ue.target]
            if _vattr(tv, "label", "") != NodeLabel.FUNCTION.value:
                continue
            if (_vattr(tv, "language", "") != self.language
                    or _vattr(tv, "is_external", False)):
                continue
            if (_vattr(tv, "func_summary_type", "") != "safe"
                    and _vattr(tv, "taint_type", "") != "safe"):
                ok = False
                break
        cache[call_vid] = ok
        return ok

    def _cached(self, key, result: AnalysisResult) -> AnalysisResult:
        # Fix 20b: when a pinned concat was traversed on the way to a CTRL
        # decision, remember it.  The verdict itself is resolved by the
        # two-pass logic at the Exhausted block of _parameters_back_impl
        # (path-sensitive: a surviving fully-controlled path stays code=1).
        pin_vids = getattr(self, "_redirect_pin_vids", None)
        if (getattr(self, "_redirect_pin_ctx", False) and result is not None
                and result.code == 1 and pin_vids):
            result._redirect_pinned_seen = bool(pin_vids)
        self._decision_cache[key] = result
        return result

    # ── Fix 42: cross-file property store→load chaining ──────────────────
    #
    # Graph reality: `$this->prop = X` in file A and `$this->prop` read in
    # file B create disjoint property nodes (dfg builder intentionally
    # skips self/this member edges).  This fallback connects a property
    # READ in the reader file to property WRITES (assign lhs) stored in
    # another file, then traces the stored value to a controllable source
    # with _trace_dfg_direct.
    #
    # Precision guards (all must hold):
    #   G1. reader and writer are in DIFFERENT files
    #   G2. property names match exactly
    #   G3. the writer's enclosing class and the reader's enclosing class
    #       are connected by an extends relationship (either direction) —
    #       resolved via class nodes' inherits_from attr / crg edges, with
    #       a same-identifier fallback when class nodes are unavailable
    #   G4. the writer's stored value actually reaches a controllable
    #       source (bounded _trace_dfg_direct, no parameters_back recursion)
    #   G5. the property write is not inside a constructor whitelist guard
    #       (Fix 21h-3 family) — reuse existing guards by keeping this a
    #       plain source search; guards evaluate inside _trace_dfg_direct.
    def _cross_file_property_source(self, start_vid: int, prop_name: str):
        if not prop_name:
            return None
        # Fix 53-perf: recursion brake.  _cross_file_property_source calls
        # parameters_back (52u) which re-enters _cross_file_property_source
        # at BFS property nodes (Fix 42b, L2965) — mutual recursion with NO
        # in-progress guard exploded to 478+ frames on hm115534 (Fix 43's
        # own depth-2 brake covered the db-bridge, not this path).  Skip
        # re-entry entirely: an outer cross-file search for the same
        # property is already running; its G1-G4 candidate scan subsumes
        # anything the inner call would find via this same property.
        _xfp = getattr(self, "_xfp_active_props", None)
        if _xfp is None:
            _xfp = self._xfp_active_props = set()
        if prop_name in _xfp:
            return None
        _xfp.add(prop_name)
        try:
            return self._cross_file_property_source_impl(start_vid, prop_name)
        finally:
            _xfp.discard(prop_name)

    def _cross_file_property_source_impl(self, start_vid: int, prop_name: str):
        sv = self.graph.vs[start_vid]
        reader_fp = _vattr(sv, "file_path", "") or _vattr(sv, "path", "")
        if not reader_fp:
            return None

        reader_class = self._get_enclosing_class_name(start_vid)
        reader_file_classes = self._file_class_names(reader_fp)

        # Iterate same-name property nodes across the whole graph.
        # Fix 170 (perf): only field/property nodes are admitted below, so pull
        # them from the one-shot (type, name) index instead of walking every
        # same-name identifier in the graph (vertex order preserved).
        _cands = sorted(set(self._type_name_index().get(("field", prop_name), ()))
                        | set(self._type_name_index().get(("property", prop_name), ())))
        for cand in _cands:
            if cand == start_vid:
                continue
            cv = self.graph.vs[cand]
            if (_vattr(cv, "label", "") != "identifier"
                    or _vattr(cv, "type", "") not in ("field", "property")):
                continue
            cand_fp = _vattr(cv, "file_path", "") or _vattr(cv, "path", "")
            if not cand_fp:
                continue
            same_file = (cand_fp == reader_fp)
            # G1: cross-file is the primary (SSO-split) case.  Fix 42i:
            # same-file reader/writer pairs (store in LoadPayload L58,
            # read in GetPayload L83 — both inside Apbd_Wps_APIBase.php)
            # are EQUALLY valid property flows; the dfg builder skips
            # this/self member edges there too.  Admit them, but under a
            # stricter contract: G3 inheritance must hold via the
            # resolved enclosing classes (no file-level fallback, which
            # would be vacuous inside one file).
            if same_file and not self._classes_inherit(
                    reader_class, self._get_enclosing_class_name(cand)):
                # Fix 52z-13 (CVE-2026-110185): property READ nodes created
                # by the member-chain normalizer (e.g. ImageHelperTool L38
                # $this->nodeInfoProvider->getData()) have NO ast/own edges
                # — only a member edge from $this — so
                # _get_enclosing_class_name returns '' and same-file stores
                # were rejected.  When the reader class could not be
                # resolved but the writer class is declared in this very
                # file, the write happens inside this file's main class:
                # accept it (same-file contract is already the strict one).
                _writer_cls_52z13 = self._get_enclosing_class_name(cand)
                if not (reader_class == "" and _writer_cls_52z13
                        and _writer_cls_52z13 in reader_file_classes):
                    continue  # G1'
            # must be a WRITE: has an assign parent via ast[lhs]
            is_write = False
            rhs_vid = None
            for e in self._edge_in(cand, "ast"):
                if _vattr(e, "role") != "lhs":
                    continue
                op = self.graph.vs[e.source]
                if (_vattr(op, "label", "") == NodeLabel.OPERATOR.value
                        and _vattr(op, "type", "") == OperatorType.ASSIGN.value):
                    is_write = True
                    for re_ in self.graph.es.select(
                            _source=e.source, label="ast"):
                        if _vattr(re_, "role") == "rhs":
                            rhs_vid = re_.target
                            break
                    break
            if not is_write or rhs_vid is None:
                continue
            # G3: inheritance link between reader class and writer class.
            writer_class = self._get_enclosing_class_name(cand)
            if not self._classes_inherit(reader_class, writer_class):
                # Fallback: writer file declares a class the reader extends,
                # or vice versa (helps when enclosing-class resolution
                # failed for one side, e.g. trait/abstract shapes).
                writer_file_classes = self._file_class_names(cand_fp)
                # Fix 130 (CVE-2026-111217 anchor +458): the intersection
                # term is only sound for a class REALLY DECLARED in one of
                # the two files.  External stub nodes (is_external=True)
                # exist for every referenced base class per file — two
                # sibling classes both extending VerySimpleModel share that
                # stub name in both file sets, so ANY same-name property
                # chained across ANY two osticket model files passed G3
                # (class.dynamic_forms.php `$t->text = $_POST-…` polluted
                # every `->text` read via class.translation.php:942).
                # Require the shared name to be a real declaration in the
                # reader's or the writer's file; the reference-stub clauses
                # below (writer_class in reader_file_classes etc.) carry
                # the legitimate import linkage (Fix 76d-3: -43 if dropped)
                # and are left untouched.
                _real_shared = (
                    (reader_file_classes & writer_file_classes)
                    & (self._file_real_class_names(reader_fp)
                       | self._file_real_class_names(cand_fp))
                )
                linked = bool(
                    _real_shared
                    or (writer_class and writer_class in reader_file_classes)
                    or (reader_class and reader_class in writer_file_classes)
                )
                if not linked:
                    # Fix 147a (CVE-2026-71548): receiver-typed linkage.
                    # The WRITE's LHS receiver is a member chain
                    # `$this-><field>` (SuiteCRM MVC: the module controller
                    # stores `$this->bean->user_parameters = ...`) while the
                    # READ's receiver is `$this` inside the bean class
                    # itself — the two classes share no extends edge, so
                    # every G3 term above rejects what is the SAME object.
                    # Admit the pair when `$this-><field>` resolves to the
                    # reader's class via unique-method-definition inference.
                    linked = self._receiver_typed_store_link(reader_class, cand)
                if not linked:
                    continue
            # Fix 76d-2: constructor-param stores must resolve ONLY through
            # the reader-class-closure-restricted resolver.  The generic
            # parameters_back pass (52u) below binds `new` sites of EVERY
            # subclass of the writer's class — sibling instances never
            # execute the reader's code (osticket: new
            # AttachmentChunkedData($f) polluted OneSixAttachments'
            # $this->meta reads).  When the reader's instance set has no
            # qualifying `new` site the store is untainted FOR THIS READER.
            if self.language == "php":
                _wfn76d = None
                for _e76d in self._edge_in(cand, "ast"):
                    if _vattr(_e76d, "role", "") != "lhs":
                        continue
                    for _oe76d in self._edge_in(_e76d.source, "own"):
                        if _vattr(self.graph.vs[_oe76d.source], "label", "") == NodeLabel.FUNCTION.value:
                            _wfn76d = _oe76d.source
                            break
                    break
                if (_wfn76d is not None
                        and self._php_is_ctor_param_store(rhs_vid, _wfn76d)):
                    _r76 = self._resolve_php_ctor_param_deps(
                        _wfn76d, 24,
                        reader_class_name=self._php_enclosing_class_name(start_vid))
                    if _r76 is not None and _r76.is_controllable:
                        return _r76
                    continue
            # G4: does the stored value derive from a controllable source?
            # Three passes:
            #   a) subtree scan of the assign RHS for any superglobal read
            #      (catches `$_POST[...]` stored directly through wrappers)
            #   b) static/var def-chain: the RHS is often a plain static or
            #      variable read (`$this->payload = &self::$payload_obj`).
            #      Find same-name assign-lhs nodes in the writer's file and
            #      subtree-scan THOSE rhs values — catches branch-merged
            #      stores (if-branch stores $_POST via json_decode, else
            #      branch stores php://input, merged read later)
            #   c) bounded dfg trace as fallback (catches stores whose
            #      source enters via intermediate variables)
            # Fix 216: receiver-shape gate for the subtree-scan passes too.
            # Fix 148d's guard (write $this-rooted + read NOT $this-rooted =
            # different objects) was only applied to the _r147b path; passes
            # (a)/(b) early-returned BEFORE it, so a $this-rooted write was
            # happily linked to a fetch-element read on a different object —
            # osticket `$mo[$msgid]->text` (ORM collection element) chained to
            # CustomDataTranslation::$this->text writes, 284 FP rows.  The
            # same-object shapes ($this write -> $this read) keep their
            # verdicts unchanged.
            _w_this216 = self._member_base_is_this(cand)
            if _w_this216 and self._read_base_is_fetch_element(start_vid):
                # Fix 216: $this-rooted write -> fetch-element read is a
                # different-object shape (record-key-blind).  Skip the whole
                # candidate — every pass (a/b/c/147b/52u) would only be
                # speculatively chaining records that never meet.
                continue
            hit = self._store_value_hits_superglobal(rhs_vid)
            if not hit:
                hit = self._same_name_store_hits_superglobal(rhs_vid)
            if hit:
                return AnalysisResult(
                    code=1,
                    reason=(f"cross-file property store '{prop_name}' → "
                            f"superglobal '{hit}' via member access"),
                    chain=[{"step": "xfile_prop_store", "vid": cand,
                            "name": prop_name, "code": 1}],
                    path=[start_vid, cand, rhs_vid],
                    expr_lineno=_vattr(sv, "lineno", 0))
            r = self._trace_dfg_direct(rhs_vid, max_depth=20)
            if r is None or not r.is_controllable:
                # Fix 147b (CVE-2026-71548): the corpus-wide return DFG
                # (Fix 123) delivers a tainted return DIRECTLY to the WRITE
                # property node, bypassing the RHS call node entirely
                # (`$this->bean->user_parameters = requestToUserParameters()`
                # — the call node carries no dfg in-edge, the write node
                # carries the return edge).  Trace the write node's value
                # dfg sources, skipping the receiver-flow edge from its
                # member base (a tainted base object is not a tainted
                # property value).
                _r147b = self._trace_write_node_value(cand, skip_vid=rhs_vid)
                if _r147b is not None and _r147b.is_controllable:
                    # Fix 148d (CVE-2026-71548 anchor fallout): a $this-
                    # rooted WRITE (self-record save path — osTicket
                    # CustomDataTranslation::save `$this->text =
                    # encodeComplex($this->text)` re-encodes the record that
                    # saveTranslations just tainted) only proves same-OBJECT
                    # flow to reads whose receiver is ALSO $this-rooted
                    # (SuiteCRM GT: write `$this->bean->user_parameters`,
                    # read `$this->user_parameters` @AOR_Report.php:1581).
                    # Fetch-element reads (`$mo[$msgid]->text` from an ORM
                    # collection in translate()) are record-key-blind across
                    # the DB round-trip: the writes only ever store
                    # server-computed object_hash families (form title /
                    # instructions tags) while the echo sinks read disjoint
                    # dept-name tags — no runtime flow exists.
                    _w_this = self._member_base_is_this(cand)
                    _r_this = self._member_base_is_this(start_vid)
                    if not (_w_this and not _r_this):
                        r = _r147b
            if r is None or not r.is_controllable:
                # Fix 52u: full backward analysis (parameters_back) as the
                # 4th pass — the stored value may traverse call chains and
                # constructor param bridges (52s/52t) that _trace_dfg_direct
                # (deliberately non-recursive) cannot follow.
                _r52u = self.parameters_back(rhs_vid, max_depth=24)
                if _r52u is not None and _r52u.is_controllable:
                    return _r52u
            if r is not None and r.is_controllable:
                return AnalysisResult(
                    code=1,
                    reason=(f"cross-file property store '{prop_name}' → {r.reason}"),
                    chain=[{"step": "xfile_prop_store", "vid": cand,
                            "name": prop_name, "code": 1}] + (r.chain or []),
                    path=[start_vid, cand] + (r.path or []),
                    expr_lineno=_vattr(sv, "lineno", 0))
        return None

    # ── Fix 43: stored-XSS DB table bridge ──────────────────────────────
    #
    # Graph reality: stored-XSS splits source and sink across a database.
    #   WRITE: contact.php kirim() { $in['nama'] = $_POST['nama'];
    #                                 $this->db->insert('dlmbg_contact', $in); }
    #   READ:  app_global_admin_model.php generate_index_contact() {
    #                                 $w = $this->db->get('dlmbg_contact',...);
    #                                 foreach ($w->result() as $h)
    #                                     $hasil .= "<td>".$h->nama."</td>"; }
    # The DB is outside the taint graph, so $h->nama traces to code=3
    # exhausted.  Bridge: when a property read's base variable derives
    # from db->get('t') (same-table literal), search the graph for
    # db->insert('t', $data) calls and check whether $data (or its
    # same-name key write, e.g. $in['nama'] = $_POST['nama']) holds a
    # superglobal-sourced value.
    #
    # Precision guards (all must hold):
    #   H1. reader base derives from a db->get/query/get_where whose table
    #       literal matches the writer db->insert table literal exactly
    #   H2. writer insert's data argument contains the SAME key name as the
    #       read property (nama == nama) sourced from a superglobal —
    #       either directly ($in['nama'] = $_POST['nama']) or via a
    #       bounded subtree scan of the array-variable's writes
    #   H3. both sites are inside functions/methods (not top-level noise)
    #   H4. the reported reason names both ends for auditability
    def _ci_view_bridge_source(self, var_vid: int, var_name: str):
        """Fix 43c: CodeIgniter load->view boundary bridge.
        var_vid is a variable node inside a view file with no DFG in-edge.
        Find loader calls `load->view('<name>', $arr)` whose <name> matches
        the view file, then array-key writes `$arr[<var_name minus $>] =
        <rhs>` in the same controller function, and pb() the rhs."""
        _ck = ("_view_bridge", var_vid)
        if _ck in self._decision_cache:
            return self._decision_cache[_ck]
        # Fix 43h: recursion brake — bridging a view var whose controller
        # value is ITSELF a bridged view var (multi-view controller methods)
        # cascades bridge-in-bridge chains. Cap active bridge depth at 2.
        _d = getattr(self, "_view_bridge_depth", 0)
        if _d >= 2:
            return None
        self._view_bridge_depth = _d + 1
        try:
            _r = self._ci_view_bridge_source_uncached(var_vid, var_name)
        finally:
            self._view_bridge_depth = _d
        self._decision_cache[_ck] = _r
        return _r

    def _ci_view_bridge_source_uncached(self, var_vid: int, var_name: str):
        if not var_name or not var_name.startswith("$"):
            return None
        key = var_name[1:]
        sv = self.graph.vs[var_vid]
        view_fp = _vattr(sv, "file_path", "") or ""
        if not view_fp or "/views/" not in view_fp.replace("\\", "/"):
            return None
        # view name candidates from the file path:
        # .../views/contact/bg_home.php → {'contact/bg_home', 'bg_home'}
        rel = view_fp.replace("\\", "/").split("/views/")[-1]
        if rel.endswith(".php"):
            rel = rel[:-4]
        rel_short = rel.rsplit("/", 1)[-1]
        # Fix 43h: precomputed loader index (built once per analyzer)
        if getattr(self, "_view_loader_index", None) is None:
            idx: dict[str, list[tuple[int, str]]] = {}
            for lvv2 in self._nname.get(("operator", "view"), []):
                vv2 = self.graph.vs[lvv2]
                if _vattr(vv2, "type", "") != "method_call":
                    continue
                lfp2 = _vattr(vv2, "file_path", "") or ""
                if not lfp2 or "/views/" in lfp2.replace("\\", "/"):
                    continue
                _a2 = [e2.target for e2 in self._edge_out(lvv2, "ast")
                       if _vattr(e2, "role") == "arg"]
                if not _a2:
                    continue
                _n2 = str(_vattr(self.graph.vs[_a2[0]], "name", "")).strip("'\"")
                if _n2:
                    idx.setdefault(_n2, []).append((lvv2, lfp2))
            self._view_loader_index = idx
        # candidate loaders: exact rel match + bare-name matches filtered
        # by module dir below (Fix 43f)
        cand_loaders = list(self._view_loader_index.get(rel, []))
        for _bn, _lst in self._view_loader_index.items():
            if "/" not in _bn and _bn == rel_short:
                cand_loaders.extend(_lst)
        for lv, lfp in cand_loaders:
            lvv = self.graph.vs[lv]
            if lfp == view_fp:
                continue
            args = [e.target for e in self._edge_out(lv, "ast")
                    if _vattr(e, "role") == "arg"]
            if not args:
                continue
            a0 = self.graph.vs[args[0]]
            vname = str(_vattr(a0, "name", "")).strip("'\"")
            if vname != rel and vname.rsplit("/", 1)[-1] == rel_short:
                # bare-name loader ('bg_input') hits view files in ANY
                # module's views dir — require the loader's module dir to
                # match the view file's module dir (Fix 43f).
                _vm = view_fp.replace("\\", "/").split("/views/")[0].rsplit("/", 1)[-1]
                _lm = lfp.replace("\\", "/").split("/modules/")[-1].split("/")[0] \
                    if "/modules/" in lfp.replace("\\", "/") else _vm
                if _vm != _lm:
                    continue
                vname = rel
            if vname != rel and vname != rel_short:
                # qualified loader name must equal the full relative path
                if "/" in vname:
                    continue
                vname = rel
            # data array arg: $d (or $data).  The graph often omits the
            # second loader arg (only the view-name const survives), so
            # when absent fall back to ANY array variable in the loader's
            # enclosing function that stores this key.
            data_arr = None
            if len(args) >= 2:
                dv = self.graph.vs[args[1]]
                if _vattr(dv, "type", "") == "variable":
                    data_arr = _vattr(dv, "name", "")
            # same enclosing function: array-key writes $data_arr[key]=rhs
            _lf = self._get_enclosing_function_name(lv)
            for kv in self._nname.get(("identifier", key), []):
                kvv = self.graph.vs[kv]
                kfp = _vattr(kvv, "file_path", "") or ""
                if kfp != lfp:
                    continue
                if _lf and self._get_enclosing_function_name(kv) not in ("", _lf):
                    continue
                for me in self._edge_in(kv, "member"):
                    arr_v = self.graph.vs[me.source]
                    if data_arr and _vattr(arr_v, "name", "") != data_arr:
                        continue
                    # the stored value: array var's dfg in-edge source.
                    # For a method_call value (e.g. generate_index_contact()),
                    # pb() traces the CALL ARGS, not the return — use the
                    # function-return analyzer for those (Fix 43e).
                    for de in self._edge_in(me.source, "dfg"):
                        _dvv = self.graph.vs[de.source]
                        if _vattr(_dvv, "type", "") in ("method_call", "static_call", "call"):
                            sub = None
                            _fn = self._resolve_callee_name(de.source) or ""
                            for _fv2 in self._nname.get(("function", _fn.rsplit(".", 1)[-1]), []):
                                sub = self.analyze_function_return(de.source, _fv2)
                                if sub is not None:
                                    break
                            if sub is None:
                                # callee unresolved in graph — fall back to pb
                                sub = self.parameters_back(de.source, context_vid=kv)
                        else:
                            sub = self.parameters_back(de.source, context_vid=kv)
                        if sub is not None and sub.code == 1:
                            sub.reason = (f"CI view bridge '{vname}' key "
                                          f"'{key}' → {sub.reason}")
                            sub.path = [var_vid] + (sub.path or [])
                            return sub
        return None

    def _db_table_bridge_source(self, start_vid: int, prop_name: str):
        _ck = ("_db_bridge", start_vid, prop_name)
        if _ck in self._decision_cache:
            return self._decision_cache[_ck]
        _r = self._db_table_bridge_source_uncached(start_vid, prop_name)
        self._decision_cache[_ck] = _r
        return _r

    def _db_table_bridge_source_uncached(self, start_vid: int, prop_name: str):
        if not prop_name:
            return None
        sv = self.graph.vs[start_vid]
        # Base variable: member in-edge chain start_vid <- base (e.g. $h)
        base_vid = None
        for e in self._edge_in(start_vid, "member"):
            bv = self.graph.vs[e.source]
            if _vattr(bv, "type", "") == "variable":
                base_vid = e.source
                break
        if base_vid is None:
            return None
        # The use-site SSA node ($h@L867) may have no dfg in-edge while the
        # foreach VALUE node ($h@L865, dfg <- result()) does.  Try the base
        # itself first, then same-name SSA siblings in the same file whose
        # dfg in-edge comes from a result() call (the foreach value site) —
        # this keeps the table lookup anchored to the same loop instead of
        # grabbing an unrelated same-name get() elsewhere in the file.
        base_name = _vattr(self.graph.vs[base_vid], "name", "")
        base_fp = _vattr(self.graph.vs[base_vid], "file_path", "") or ""
        cand_bases = [base_vid]
        if base_name and base_fp:
            # Fix 170 (perf): same-file bucket (Fix 128 index); filters kept.
            for sib in self._ensure_nfile().get(("identifier", base_name, base_fp), ()):
                if sib == base_vid:
                    continue
                svv = self.graph.vs[sib]
                if _vattr(svv, "type", "") != "variable":
                    continue
                if (_vattr(svv, "file_path", "") or "") != base_fp:
                    continue
                # same enclosing function as the read site — the same
                # file hosts ~26 generate_index_* helpers each with its
                # own $h loop; only the read site's own function counts
                _bf = self._get_enclosing_function_name(base_vid)
                if _bf:
                    _sf = self._get_enclosing_function_name(sib)
                    if _sf and _sf != _bf:
                        continue
                is_foreach_value = False
                for de in self._edge_in(sib, "dfg"):
                    dv = self.graph.vs[de.source]
                    if _vattr(dv, "label", "") == NodeLabel.OPERATOR.value \
                            and _vattr(dv, "type", "") == "method_call" \
                            and (self._resolve_callee_name(de.source) or "").rsplit(".", 1)[-1] == "result":
                        is_foreach_value = True
                        break
                if is_foreach_value:
                    cand_bases.insert(0, sib)  # foreach-value site wins
        # Collect every candidate table reachable from the base's SSA
        # siblings (same-name foreach values) and try each — the first
        # sibling with a table might be an unrelated loop in the same
        # file (dlmbg_ruang's raw-SQL get); only a table whose insert
        # actually superglobal-stores THIS key counts.
        table_lits = []
        seen_tl = set()
        for cb in cand_bases:
            tl = self._base_table_literal(cb)
            if tl:
                tl = tl.strip("'\"")
                if tl not in seen_tl:
                    seen_tl.add(tl)
                    table_lits.append(tl)
        if not table_lits:
            return None
        # Find db->insert('<same table>', $data) call sites.
        for table_lit in table_lits:
            for cand in self._nname.get(("operator", "insert"), []):
                    cv = self.graph.vs[cand]
                    if _vattr(cv, "type", "") not in ("method_call",):
                        continue
                    # receiver chain must end with 'db' (this->db->insert)
                    recv_ok = False
                    for re_ in self._edge_out(cand, "ast"):
                        if _vattr(re_, "role") == "callee":
                            callee_v = self.graph.vs[re_.target]
                            if _vattr(callee_v, "type", "") in ("field", "property") \
                                    and _vattr(callee_v, "name", "") == "insert":
                                recv_ok = True
                            break
                    if not recv_ok:
                        continue
                    # arg0 must be the same table literal
                    args = [e_.target for e_ in self._edge_out(cand, "ast")
                            if _vattr(e_, "role") == "arg"]
                    if not args:
                        continue
                    arg0 = self.graph.vs[args[0]]
                    if _vattr(arg0, "label", "") != NodeLabel.CONST.value:
                        continue
                    cand_table = str(_vattr(arg0, "name", "")).strip("'\"")
                    if cand_table != table_lit:
                        continue
                    # H2: data argument holds a superglobal-sourced write at the
                    # same key (prop_name).  arg1 is typically a variable ($in):
                    # look for same-name array-key writes $in[<prop_name>] whose
                    # value subtree hits a superglobal.
                    if len(args) < 2:
                        continue
                    data_v = self.graph.vs[args[1]]
                    dname = _vattr(data_v, "name", "")
                    if not dname or _vattr(data_v, "type", "") != "variable":
                        continue
                    for kv in self._nname.get(("identifier", prop_name), []):
                        kvv = self.graph.vs[kv]
                        if _vattr(kvv, "type", "") != "const_key" and _vattr(kvv, "label", "") != "identifier":
                            continue
                        # array-key write $dname[<prop>] = RHS : the key node's
                        # enclosing assign must reference the data variable
                        hit = self._array_key_write_hits_superglobal(kv, dname, _vattr(data_v, "file_path", "") or "")
                        if hit:
                            return AnalysisResult(
                                code=1,
                                reason=(f"stored-XSS DB bridge table '{table_lit}' "
                                        f"key '{prop_name}' → superglobal '{hit}' "
                                        f"(db->insert write, db->get read)"),
                                chain=[{"step": "db_bridge", "vid": cand,
                                        "name": f"{table_lit}.{prop_name}", "code": 1}],
                                path=[start_vid, cand],
                                expr_lineno=_vattr(sv, "lineno", 0))
        return None

    def _base_table_literal(self, base_vid: int):
        """base_vid (e.g. $h) derives from db->get('t')…->result() —
        the foreach value variable often has NO dfg in-edge, so walk a
        wider neighbourhood: dfg in-edges, plus same-function variables
        feeding a ->result() call whose receiver reaches db->get('t').
        Returns the table literal name or None."""
        visited = {base_vid}
        frontier = [base_vid]
        for _ in range(10):
            nxt = []
            for fv in frontier:
                # dfg in-edges
                for e in self._edge_in(fv, "dfg"):
                    if e.source in visited:
                        continue
                    visited.add(e.source)
                    src = self.graph.vs[e.source]
                    if _vattr(src, "label", "") == NodeLabel.OPERATOR.value \
                            and _vattr(src, "type", "") == "method_call":
                        callee = self._resolve_callee_name(e.source)
                        if callee == "result":
                            # result()'s receiver var — continue from it
                            for me in self._edge_in(e.source, "dfg"):
                                if me.source not in visited:
                                    nxt.append(me.source)
                            continue
                        if callee in ("get", "get_where", "query"):
                            args = [x.target for x in self.graph.es.select(
                                _source=e.source, label="ast")
                                if _vattr(x, "role") == "arg"]
                            if args:
                                a0 = self.graph.vs[args[0]]
                                nm = _vattr(a0, "name", "")
                                if nm and _vattr(a0, "label", "") == NodeLabel.CONST.value:
                                    return nm
                    nxt.append(e.source)
                # member in-edges (property reads on this base, e.g.
                # $w->result() links result call to $w) — skip, handled
                # via the result() receiver above
            frontier = list(set(nxt))
            if not frontier:
                break
        # foreach-value fallback: base has no dfg in-edge but a sibling
        # variable in the same function assigns from db->get('t') and the
        # foreach source is <sibling>->result().  Find method_call 'result'
        # nodes in the same file, walk recv → SSA var → assign(lhs)→rhs
        # method_call, and accept db-qualified callees ('db.get').
        base_fp = _vattr(self.graph.vs[base_vid], "file_path", "") or ""
        if not base_fp:
            return None
        _DB_READERS = ("get", "get_where", "query")

        def _is_db_read(callee_name):
            if not callee_name:
                return False
            bare = callee_name.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
            return bare in _DB_READERS

        for rv in self._nname.get(("operator", "result"), []):
            rvv = self.graph.vs[rv]
            if _vattr(rvv, "type", "") != "method_call":
                continue
            rfp = _vattr(rvv, "file_path", "") or ""
            if rfp != base_fp:
                continue
            # scope to the same enclosing function as the property read
            # (same file hosts many generate_index_* helpers; without
            # this the first sibling match wins and picks the wrong
            # table — dlmbg_user instead of dlmbg_contact)
            _base_fn = self._get_enclosing_function_name(base_vid) \
                if hasattr(self, "_get_enclosing_function_name") else None
            if _base_fn:
                _rv_fn = self._get_enclosing_function_name(rv)
                if _rv_fn and _rv_fn != _base_fn:
                    continue
            # receiver variables of result(): dfg in-edge sources
            recv_vars = [e.source for e in self._edge_in(rv, "dfg")
                         if _vattr(self.graph.vs[e.source], "type", "") == "variable"]
            # BFS from receivers through: dfg in-edges (SSA chain) and
            # assign(lhs)→rhs edges, bounded
            seen = set(recv_vars)
            frontier = list(recv_vars)
            for _ in range(6):
                nxt = []
                for fv in frontier:
                    # assign(lhs)→rhs: fv is an assign lhs whose rhs is a
                    # db read call with a const table arg
                    for le in self._edge_in(fv, "ast"):
                        if _vattr(le, "role") != "lhs":
                            continue
                        av = self.graph.vs[le.source]
                        if _vattr(av, "type", "") != "assign":
                            continue
                        for re_ in self._edge_out(le.source, "ast"):
                            if _vattr(re_, "role") != "rhs":
                                continue
                            rhs_v = self.graph.vs[re_.target]
                            if _vattr(rhs_v, "label", "") == NodeLabel.OPERATOR.value \
                                    and _vattr(rhs_v, "type", "") == "method_call" \
                                    and _is_db_read(self._resolve_callee_name(re_.target)):
                                args = [x.target for x in self.graph.es.select(
                                    _source=re_.target, label="ast")
                                    if _vattr(x, "role") == "arg"]
                                if args:
                                    a0 = self.graph.vs[args[0]]
                                    nm = _vattr(a0, "name", "")
                                    if nm and _vattr(a0, "label", "") == NodeLabel.CONST.value:
                                        return nm
                    # SSA chain: continue through dfg in-edges
                    for de in self._edge_in(fv, "dfg"):
                        if de.source not in seen:
                            seen.add(de.source)
                            nxt.append(de.source)
                frontier = nxt
        return None

    def _array_key_write_hits_superglobal(self, key_vid: int, arr_name: str, scope_fp: str = "") -> str:
        """key_vid is an identifier node used as an array key.  Find the
        enclosing assign whose lhs contains this key AND the array
        variable arr_name; return the superglobal hit from the RHS.
        Fallback: array keys often have NO ast parent (they attach via
        member edges to the array variable).  In that case the array
        variable's dfg in-edge sources ARE the stored values — scan
        those subtrees for a superglobal read, but only accept a hit
        whose key name matches key_vid's name (dlmbg_user.nama stores
        $_POST['nama'] but so does dlmbg_contact — the key gate lives
        in the caller; here we just confirm a superglobal flows into
        the array through this key's member site)."""
        key_name = _vattr(self.graph.vs[key_vid], "name", "")
        # Path A: key has an ast parent assign (direct lhs/rhs shapes).
        # Guard: skip self-reference (the $_POST['nama'] key node IS the
        # ast-rhs child of the $in['nama'] assign — rhs == key_vid is the
        # value side, not a stored-array key), and require the assign to
        # live in the same file as the db->insert data arg.
        for pe in self._edge_in(key_vid, "ast"):
            pv = self.graph.vs[pe.source]
            if _vattr(pv, "label", "") != NodeLabel.OPERATOR.value:
                continue
            ptype = _vattr(pv, "type", "")
            if ptype not in ("assign", "binary_op"):
                continue
            if scope_fp and (_vattr(pv, "file_path", "") or "") != scope_fp:
                continue
            # lhs side must reference arr_name variable, rhs checked for superglobal
            lhs_has_arr = False
            rhs_vid = None
            for ce in self._edge_out(pe.source, "ast"):
                role = _vattr(ce, "role", "")
                if role == "lhs":
                    cv = self.graph.vs[ce.target]
                    if _vattr(cv, "name", "") == arr_name:
                        lhs_has_arr = True
                elif role == "rhs":
                    rhs_vid = ce.target
            if lhs_has_arr and rhs_vid is not None and rhs_vid != key_vid:
                hit = self._store_value_hits_superglobal(rhs_vid)
                if hit:
                    return hit
        # Path B: key attaches via member edge to the array variable.
        # The array variable's dfg in-edge source is the stored value
        # node (e.g. $_POST['nama'] key node feeding $in).  Require the
        # stored node's own key/name to match key_name so cross-key
        # stores don't false-bridge.
        if key_name:
            for me in self._edge_in(key_vid, "member"):
                arr_v = self.graph.vs[me.source]
                if _vattr(arr_v, "name", "") != arr_name:
                    continue
                # Fix 43 precision: the array variable must live in the same
                # file as the db->insert data arg ($in is a common name --
                # contact.php's $in is unrelated to data_status.php's $in)
                if scope_fp and (_vattr(arr_v, "file_path", "") or "") != scope_fp:
                    continue
                for de in self._edge_in(me.source, "dfg"):
                    dv = self.graph.vs[de.source]
                    dn = _vattr(dv, "name", "")
                    if _vattr(dv, "type", "") in ("field", "property") and dn == key_name:
                        # this stored value IS <superglobal>[key_name]:
                        # its member in-edge source must be a superglobal
                        for se in self._edge_in(de.source, "member"):
                            sgv = self.graph.vs[se.source]
                            sgn = _vattr(sgv, "name", "")
                            if sgn and sgn in _SUPERGLOBALS:
                                return sgn
        return ""

    def _store_value_hits_superglobal(self, rhs_vid: int,
                                      max_depth: int = 14) -> str:
        """Subtree scan: does the AST subtree at rhs_vid read any known
        superglobal directly?  Returns the superglobal name or ''.

        Superglobal reads surface as a property/offset node whose MEMBER
        in-edge comes from the superglobal variable (e.g. ``$_POST`` is
        connected to ``payload`` via a member edge, NOT via ast), so the
        scan follows both ast children and member in-edges."""
        stack = [(rhs_vid, 0)]
        while stack:
            vid, depth = stack.pop()
            if depth > max_depth:
                continue
            v = self.graph.vs[vid]
            nm = _vattr(v, "name", "")
            if nm and nm in _SUPERGLOBALS:
                return nm
            # member in-edge: $sg --member--> prop/node reads $sg[...]
            for e in self._edge_in(vid, "member"):
                src = self.graph.vs[e.source]
                snm = _vattr(src, "name", "")
                if snm and snm in _SUPERGLOBALS:
                    return snm
            # Fix 217: boolean-context pruning.  A superglobal that only
            # drives a condition contributes NO data to the stored value:
            # `$this->v = ($_POST && $user) ? 'ok' : 'bad'` stores a constant,
            # yet the subtree scan counted the bare `$_POST` in the `&&`
            # operand and reported it as a store source.  Boolean operators
            # and predicate calls yield truth values, never payload — do not
            # descend into their operands/arguments.
            op = _vattr(v, "operator", "") or ""
            nm2 = (nm or "").lower()
            tv = _vattr(v, "type", "") or ""
            if op in _BOOLEAN_OPERATORS or (
                    tv in ("call", "function_call", "method")
                    and nm2 in _BOOLEAN_PREDICATES):
                continue
            for e in self._edge_out(vid, "ast"):
                stack.append((e.target, depth + 1))
        return ""

    def _same_name_store_hits_superglobal(self, rhs_vid: int) -> str:
        """Def-chain pass: rhs_vid is a variable/static read (e.g.
        ``self::$payload_obj``).  Find every same-name identifier in the
        same file that is the LHS of an assignment, and subtree-scan that
        assignment's RHS for superglobal reads.  This bridges SSA-style
        per-assignment node splits across if/else branches."""
        rv = self.graph.vs[rhs_vid]
        rname = _vattr(rv, "name", "")
        rlabel = _vattr(rv, "label", "")
        rfp = _vattr(rv, "file_path", "") or _vattr(rv, "path", "")
        if not rname or not rfp:
            return ""
        # Fix 170 (perf): same-file same-name bucket from the Fix 128 index
        # instead of the whole-graph name bucket + per-candidate Vertex/file
        # compare (common names such as $this/$row carry thousands of
        # foreign-file entries, and this runs once per PB frame).
        for cand2 in self._ensure_nfile().get((rlabel, rname, rfp), ()):
            if cand2 == rhs_vid:
                continue
            # cand2 must be an assign lhs
            for e in self._edge_in(cand2, "ast"):
                if _vattr(e, "role") != "lhs":
                    continue
                op = self.graph.vs[e.source]
                if (_vattr(op, "label", "") != NodeLabel.OPERATOR.value
                        or _vattr(op, "type", "") != OperatorType.ASSIGN.value):
                    continue
                for re_ in self._edge_out(e.source, "ast"):
                    if _vattr(re_, "role") == "rhs":
                        hit = self._store_value_hits_superglobal(re_.target)
                        if hit:
                            return hit
                        break
                break
        return ""

    def _get_enclosing_function_name(self, vid: int) -> str:
        """Nearest FUNCTION ancestor name (climb ast to the own chain, then
        own parents to the first function/method node)."""
        cur = vid
        for _ in range(24):
            if list(self._edge_in(cur, "own")):
                break
            ast_sel = list(self._edge_in(cur, "ast"))
            if not ast_sel:
                return ""
            cur = ast_sel[0].source
        for _ in range(16):
            own_sel = list(self._edge_in(cur, "own"))
            if not own_sel:
                return ""
            parent = self.graph.vs[own_sel[0].source]
            if _vattr(parent, "label", "") == NodeLabel.FUNCTION.value:
                return _vattr(parent, "name", "") or ""
            cur = own_sel[0].source
        return ""

    def _get_enclosing_class_name(self, vid: int) -> str:
        """Nearest CLASS ancestor: property/identifier nodes attach via ast
        edges to statement operators (assign), which then hang off the own
        chain (file→class→method→stmt).  Climb ast first to reach the own
        chain, then walk own parents level by level to the first CLASS."""
        cur = vid
        # Phase 1: climb ast in-edges (bounded) until a vertex has an own
        # in-edge.  Property reads (ast/rhs of an assign) reach the assign
        # operator, whose own parent is the enclosing statement/branch.
        for _ in range(8):
            if list(self._edge_in(cur, "own")):
                break
            ast_sel = list(self._edge_in(cur, "ast"))
            if not ast_sel:
                return ""
            cur = ast_sel[0].source
        # Phase 2: walk own parents upward; return the first CLASS name.
        for _ in range(12):
            own_sel = list(self._edge_in(cur, "own"))
            if not own_sel:
                # Fix 76c-2: expression-level property reads (member-chain
                # normalizer) have neither ast nor own parents — fall back
                # to same-file class declaration order for PHP.
                if self.language == "php":
                    return self._php_class_by_lineorder(vid)
                return ""
            parent = self.graph.vs[own_sel[0].source]
            if _vattr(parent, "label", "") == NodeLabel.CLASS.value:
                return _vattr(parent, "name", "") or ""
            cur = own_sel[0].source
        return ""

    def _file_class_names(self, file_path: str) -> set[str]:
        """Class names declared in a file (via class-node file_path attr).

        NOTE (Fix 76d-3 REVERTED 2026-11-13): an earlier variant skipped
        ``is_external`` stub classes here to kill one sibling-FP, but the
        stub-inclusion is what carries ~43 legitimate osticket cross-file
        property-store detections (reader file imports the writer's class
        → sound linkage).  Removing stubs nuked them all (anchor -43).
        Sibling FPs are handled by the reader-class-closure restriction
        (Fix 76d-2) instead, not by dropping stubs here."""
        _ck = ("_fcls", file_path)
        if _ck in self._decision_cache:
            return self._decision_cache[_ck]
        out: set[str] = set()
        if not file_path:
            return out
        for v in self.graph.vs.select(label=NodeLabel.CLASS.value):
            fp = _vattr(v, "file_path", "") or _vattr(v, "path", "")
            if fp == file_path and v["name"]:
                out.add(v["name"])
        self._decision_cache[_ck] = out
        return out

    def _file_real_class_names(self, file_path: str) -> set[str]:
        """Fix 130 (CVE-2026-111217): class names REALLY DECLARED in a file —
        class nodes whose file_path matches and that are NOT external stubs
        (is_external=True nodes are per-reference stubs, e.g. every file
        extending VerySimpleModel gets its own stub; the real declaration
        lives in a third file)."""
        _ck = ("_fcls_real", file_path)
        if _ck in self._decision_cache:
            return self._decision_cache[_ck]
        out: set[str] = set()
        if not file_path:
            return out
        for v in self.graph.vs.select(label=NodeLabel.CLASS.value):
            fp = _vattr(v, "file_path", "") or _vattr(v, "path", "")
            if (fp == file_path and v["name"]
                    and not _vattr(v, "is_external", False)):
                out.add(v["name"])
        self._decision_cache[_ck] = out
        return out

    def _classes_inherit(self, cls_a: str, cls_b: str) -> bool:
        """True when a and b are non-empty and equal, or linked by an
        extends crg edge / inherits_from chain (either direction)."""
        # Fix 51f: memoize — body does whole-graph vs.select + crg scans;
        # 51d-deepened pb recursion hits this at high frequency.
        _ci_cache = getattr(self, "_classes_inherit_cache", None)
        if _ci_cache is None:
            _ci_cache = self._classes_inherit_cache = {}
        _ck = (cls_a, cls_b)
        if _ck in _ci_cache:
            return _ci_cache[_ck]
        _ci_res = self._classes_inherit_impl(cls_a, cls_b)
        _ci_cache[_ck] = _ci_res
        return _ci_res

    def _classes_inherit_impl(self, cls_a: str, cls_b: str) -> bool:
        if not cls_a or not cls_b:
            return False
        if cls_a == cls_b:
            return True
        # Fix 51g: one-shot extends/inherits index — per-call whole-graph
        # vs/es selects exploded on large graphs (osticket: 369K nodes)
        # after 51d deepened pb recursion.  Build once, answer O(1).
        _idx = getattr(self, "_crg_extends_index", None)
        if _idx is None:
            _idx = {}
            try:
                for v in self.graph.vs.select(label=NodeLabel.CLASS.value):
                    inh = _vattr(v, "inherits_from", "")
                    nm = _vattr(v, "name", "")
                    if inh and nm:
                        _idx.setdefault(nm, set()).add(inh)
            except Exception:
                pass
            try:
                for e in self.graph.es.select(label="crg"):
                    if _vattr(e, "type", "") != "extends":
                        continue
                    _idx.setdefault(
                        _vattr(self.graph.vs[e.source], "name", ""), set()).add(
                        _vattr(self.graph.vs[e.target], "name", ""))
            except Exception:
                pass
            self._crg_extends_index = _idx
        for base, other in ((cls_a, cls_b), (cls_b, cls_a)):
            if other in _idx.get(base, ()):
                return True
        return False

    def _defchain_field_store_killed(self, cand_vid: int, sink_vid: int,
                                     var_name: str) -> bool:
        """Fix 42w: detect a sanitized per-field store (``$b['val'] =
        preg_replace(...)``) on *var_name* whose line sits strictly between
        the def-chain candidate def and the sink use.

        The store's LHS identifier node carries taint_type='safe' (set by
        enrich_taint's safe-callee reassign marking) and is the direct DFG
        source of the sink's container variable. When such a store exists,
        the sink reads the NEW (sanitized) field value — the candidate's
        old container taint is dead. Used to suppress the def-chain fallback
        re-introducing taint that a field-sensitive store already killed.
        """
        try:
            sink_line = int(_vattr(self.graph.vs[sink_vid], "lineno", 0) or 0)
            cand_line = int(_vattr(self.graph.vs[cand_vid], "lineno", 0) or 0)
            if sink_line <= 0 or cand_line <= 0 or cand_line >= sink_line:
                return False
            # Same function scope requirement — mirror the def-chain guards
            _cf = self._get_enclosing_func_vid(cand_vid)
            _sf = self._get_enclosing_func_vid(sink_vid)
            if _cf is not None and _sf is not None and _cf != _sf:
                return False
            # Candidate must be a container def the sink's container reads
            # through: walk same-name identifier nodes with a safe-taint
            # lhs whose line is strictly between cand and sink lines.
            for snv in self._nname.get(
                    (NodeLabel.IDENTIFIER.value, var_name), []):
                if snv == cand_vid or snv == sink_vid:
                    continue
                snv_line = int(_vattr(self.graph.vs[snv], "lineno", 0) or 0)
                # Fix 42w: allow snv_line == cand_line — the store-RHS old-value
                # USE node (e.g. vid19 $b inside preg_replace(..., $b['val']))
                # sits on the SAME line as the store lhs. Its taint is exactly
                # what the store kills; a candidate at that line is the old
                # value, not a live def reaching the sink.
                if not (cand_line <= snv_line < sink_line):
                    continue
                if _vattr(self.graph.vs[snv], "taint_type", "") != "safe":
                    continue
                # The safe node must be the LHS of an assignment whose LHS
                # form is a field/element store (e.g. '$b[val]'), not a
                # whole-variable reassign (that case is handled by the
                # plain SSA kill in the def-chain itself).
                for pe in self._edge_in(snv, "ast"):
                    pv = self.graph.vs[pe.source]
                    if (_vattr(pv, "label", "") == NodeLabel.OPERATOR.value
                            and _vattr(pv, "type", "") in ("assign", "aug_assign")
                            and _vattr(pe, "role", "") == "lhs"):
                        # '$b[val]' style name marks an element store;
                        # whole-var assigns normalize name to '$b' exactly.
                        if _vattr(pv, "name", "") != var_name:
                            return True
                        break
            return False
        except Exception:
            return False

    def _trace_dfg_direct(self, start_vid: int, max_depth: int = 20,
                          file_path: str = "",
                          strict_params: bool = False) -> AnalysisResult | None:
        """Fix 170d (perf): memoized wrapper for the no-source case.

        The trace is a pure function of (start node, depth, file filter); the
        graph is frozen during the sink loop.  Without the memo, every reader
        of the same property re-traces the same stored value from scratch
        (osticket anchor: BigInteger.php ``is_negative`` — 36 stores x every
        reader sink = minutes of identical BFS work)."""
        _cache = getattr(self, "_trace_dfg_memo", None)
        if _cache is None:
            _cache = self._trace_dfg_memo = {}
        _key = (start_vid, max_depth, file_path, strict_params)
        if _key in _cache:
            return _cache[_key]
        _r = self._trace_dfg_direct_uncached(start_vid, max_depth, file_path,
                                             strict_params)
        if len(_cache) >= 30000:
            _cache.clear()
        _cache[_key] = _r
        return _r

    def _trace_dfg_direct_uncached(self, start_vid: int, max_depth: int = 20,
                                   file_path: str = "",
                                   strict_params: bool = False) -> AnalysisResult | None:
        """Simplified DFG backward trace for def-chain resolution.

        Unlike parameters_back(), this does NOT trigger def-chain recursion,
        preventing infinite loops. Used only by the def-chain fallback in
        parameters_back() when SSA-style graphs create disconnected
        identifier nodes (e.g., $x = f($x) cycles).

        When file_path is provided, the trace is restricted to vertices in
        the same file — preventing cross-file DFG backtracking from
        reaching superglobals defined in unrelated files (e.g. model.php).
        """
        visited: set[int] = {start_vid}
        queue: deque[tuple[int, int]] = deque()
        queue.append((start_vid, 0))
        # Format-sanitizer verdict remembered across the BFS (the block
        # below assigns these); without the init an UnboundLocalError is
        # raised — swallowed upstream it silently kills the whole trace.
        repaired_result: AnalysisResult | None = None
        path: list[int] = [start_vid]
        while queue:
            cur_vid, depth = queue.popleft()
            _srcs224e = self._get_dfg_sources(cur_vid)
            # Fix 224e (leak channel #5): the weak walker follows raw dfg
            # edges, and a formal parameter's in-edges are the actuals of
            # EVERY call site (cross-caller merge).  At an ambiguous
            # parameter (actuals from more than one call site) there is no
            # call-site context here to choose with — merging one caller's
            # tainted actual into another caller's verdict is exactly the
            # pfSense lookup-family FP (fixture :21 leaked :41's $_POST['d']
            # through the '$def' formal this way).  Follow actuals only when
            # they all belong to a single call site; otherwise stop this
            # branch (the authoritative scoping lives in Rule 0 / AFR).
            if (strict_params and _srcs224e
                    and _vattr(self.graph.vs[cur_vid], "label", "")
                    == NodeLabel.PARAMETER.value):
                _owners24e = set()
                for _s24e in _srcs224e:
                    _o24e = None
                    for _pe24e in self._et(_s24e, "ast"):
                        _pv24e = self.graph.vs[_pe24e]
                        if (_vattr(_pv24e, "label", "") == NodeLabel.OPERATOR.value
                                and _vattr(_pv24e, "type", "") in _CALL_TYPES):
                            _o24e = _pe24e
                            break
                    _owners24e.add(_o24e)
                if len(_owners24e) > 1:
                    _srcs224e = []
            for up_vid in _srcs224e:
                if up_vid in visited:
                    continue
                # Fix 198b (CVE-2026-45744 Termix): never walk the INDEX of a
                # TypeScript `obj[key]` upward (see _ts_subscript_index_vids);
                # weak walker shares the main BFS verdict (Fix 105 discipline).
                if up_vid in self._ts_subscript_index_vids(cur_vid):
                    continue
                # Fix 224b: weak walker shares the call-node pt filter
                # (Fix 105 discipline) — see _call_pt_keep_set.
                _pt_keep224w = self._call_pt_keep_set(cur_vid)
                if _pt_keep224w is not None and up_vid not in _pt_keep224w:
                    continue
                if up_vid in self._dfg_binding_drop_set(cur_vid):
                    continue
                # 文件限制：如果指定了 file_path，跳过不同文件的节点
                if file_path:
                    up_fp = _vattr(self.graph.vs[up_vid], "file_path", "") or _vattr(self.graph.vs[up_vid], "path", "")
                    if up_fp and up_fp != file_path:
                        continue
                visited.add(up_vid)
                uv = self.graph.vs[up_vid]
                # Safe node — taint propagation stops here
                up_taint = _vattr(uv, "taint_type", "")
                if up_taint == "safe":
                    continue
                # Fix 14: type cast operators also sanitize taint.
                # (int), (float), (bool) etc. destroy string content.
                if _vattr(uv, "type", "") == "type_cast" and _vattr(uv, "name", "") in _TYPE_CAST_SAFE:
                    continue
                # Fix 191d (CVE-2025-67325): PHP arithmetic operators yield a
                # number — prune like a sanitizer (weak walker must share the
                # main BFS verdicts, Fix 105 discipline).
                # Fix 191d2: numeric-literal evidence only (array union keeps
                # its element taint).
                if (self.language == "php"
                        and _vattr(uv, "type", "") == "binary_op"
                        and _vattr(uv, "name", "") in _PHP_ARITH_BINARY_OPS
                        and self._php_arith_yields_number(up_vid)):
                    continue
                # Format-string sanitizer call node on the BFS path
                # (e.g. echo sprintf('%d', $x)): prune like a sanitizer when
                # the constant format is numeric-only.
                if (_vattr(uv, "label", "") == NodeLabel.OPERATOR.value
                        and _vattr(uv, "type", "") in _CALL_TYPES):
                    _fc = self._resolve_callee_name(up_vid)
                    if _fc and _fc in _FORMAT_STRING_SANITIZERS:
                        _ff = self._format_string_arg0(up_vid)
                        if _ff is not None and not re.search(
                                r"%[-+ 0#]*[.]?\d*[sfeEgGu]", _ff):
                            if repaired_result is None:
                                repaired_result = AnalysisResult(
                                    code=2,
                                    reason=f"format-string sanitizer '{_fc}({_ff!r})' — numeric-only format",
                                    chain=[{"step": "format_sanitizer", "vid": up_vid,
                                            "name": _fc, "code": 2}],
                                    path=path + [up_vid],
                                    expr_lineno=_vattr(uv, "lineno", 0))
                            continue
                    # Fix 105: the weak def-chain tracer must honor repair
                    # semantics exactly like the main BFS — reaching a call
                    # whose callee is a repair function means the value was
                    # sanitized; do NOT walk into its arguments for sources.
                    # org-profile.tmpl.php:2: $info = c ? Format::input($_POST)
                    # : Format::htmlchars(...) — the raw walk previously
                    # entered Format.input's arg and returned "superglobal
                    # $_POST" (FP; both arms are encoders).  Record the
                    # repair proof; it only becomes the verdict if every
                    # route ends clean (exhaustion returns repaired_result).
                    if _fc and self._is_repair_function(_fc):
                        if repaired_result is None:
                            repaired_result = AnalysisResult(
                                code=2,
                                reason=f"repair '{_fc}' (def-chain weak trace)",
                                chain=[{"step": "repair", "vid": up_vid,
                                        "name": _fc, "code": 2}],
                                path=path + [up_vid],
                                expr_lineno=_vattr(uv, "lineno", 0))
                        continue
                uname = _vattr(uv, "name", "")
                ulabel = _vattr(uv, "label", "")
                utype = _vattr(uv, "type", "")
                # Source variable
                if self._is_source_variable(uname):
                    if self._is_superglobal_only_non_source_members(up_vid):
                        continue
                    # $_FILES bare form is an array, not a scalar source.
                    # Only $_FILES[x]['name'] or $_FILES[x]['type'] are user-controlled.
                    # Block $_FILES itself; member-chain sources (via Rule 1b/5)
                    # will be caught separately with _is_superglobal_member_blocked.
                    if uname == "$_FILES":
                        continue
                    return AnalysisResult(
                        code=1, reason=f"superglobal '{uname}'",
                        chain=[{"step": "dfg", "vid": up_vid, "name": uname, "code": 1}],
                        path=[start_vid, up_vid],
                        expr_lineno=_vattr(uv, "lineno", 0))
                # Member access source (e.g., $_REQUEST['ip'])
                if ulabel == NodeLabel.IDENTIFIER.value and utype in ("field", "property"):
                    full_text = _vattr(uv, "full_text", "")
                    if full_text and full_text != uname and self._is_source_variable(
                            full_text,
                            _vattr(uv, "file_path", "") or _vattr(uv, "path", "")):
                        # $_SERVER has mixed controllability — check member chain for uncontrolled keys
                        if self._is_superglobal_member_blocked(up_vid):
                            pass
                        else:
                            return AnalysisResult(
                                code=1,
                                reason=f"superglobal '{full_text}' (via member '{uname}')",
                                chain=[{"step": "member_source", "vid": up_vid,
                                        "name": full_text, "code": 1}],
                                path=[start_vid, up_vid],
                                expr_lineno=_vattr(uv, "lineno", 0))
                    # Also check member edges for source objects (e.g., $_REQUEST → member → 'ip')
                    for me in self._edge_in(up_vid, "member"):
                        obj_vid = me.source
                        obj_name = _vattr(self.graph.vs[obj_vid], "name", "")
                        if self._is_source_variable(obj_name):
                            # $_SERVER has mixed controllability — check member chain
                            if self._is_superglobal_member_blocked(up_vid):
                                pass
                            elif self._is_subscript_key_of_non_superglobal(obj_vid):
                                pass
                            elif _vattr(self.graph.vs[obj_vid], "taint_type", "") == "safe":
                                # Sanitized by safe-function reassignment
                                pass
                            # Function-level guard: superglobal member may be
                            # validated by a whitelist guard in an enclosing
                            # branch — check before reporting member source.
                            elif self.language in ("python", "php") and (
                                    self._extract_member_key(obj_vid) or obj_name).strip("'\"") and \
                                    self._has_function_level_guard(
                                        start_vid,
                                        (self._extract_member_key(obj_vid) or obj_name).strip("'\"")):
                                _gname = (self._extract_member_key(obj_vid) or obj_name).strip("'\"")
                                return AnalysisResult(
                                    code=-1,
                                    reason=f"source '{obj_name}[{_gname}]' guarded by function-level validation",
                                    chain=[{"step": "source_guard", "vid": obj_vid,
                                            "name": obj_name, "code": -1}],
                                    path=[start_vid, up_vid, obj_vid],
                                    expr_lineno=_vattr(self.graph.vs[obj_vid], "lineno", 0))
                            else:
                                return AnalysisResult(
                                    code=1,
                                    reason=f"superglobal '{obj_name}' via member access",
                                    chain=[{"step": "member_source", "vid": obj_vid,
                                            "name": obj_name, "code": 1}],
                                    path=[start_vid, up_vid, obj_vid],
                                    expr_lineno=_vattr(self.graph.vs[obj_vid], "lineno", 0))
                # Continue BFS
                if depth + 1 < max_depth:
                    queue.append((up_vid, depth + 1))
        if repaired_result is not None:
            return repaired_result
        return None

    def _check_safe_param_annotation(self, param_vid: int) -> str | None:
        """Check if a parameter node has a safe annotation (e.g. @CurrentUsername).

        Returns the annotation name if found safe, else None.
        """
        for e in self._edge_out(param_vid, "own"):
            tgt = self.graph.vs[e.target]
            if _vattr(tgt, "label") == "annotation":
                ann_name = _vattr(tgt, "name", "")
                # Check both with and without @ prefix
                check = ann_name if not ann_name.startswith("@") else ann_name
                for safe in _SAFE_PARAM_ANNOTATIONS:
                    safe_check = safe.lstrip("@")
                    if check == safe_check or ann_name == safe:
                        return safe
        return None

    def _has_user_controlled_annotation(self, param_vid: int) -> bool:
        """Check if a Java/Kotlin parameter has a user-controlled annotation.

        Spring annotations like @RequestParam, @PathVariable, @RequestBody
        indicate that the parameter carries user-supplied HTTP input.
        JAX-RS annotations (@QueryParam, @PathParam, @FormParam) similarly.

        Returns False for parameters whose java_type is a numeric primitive
        or wrapper (int, long, float, double, Integer, Long, Float, Double,
        Short, Byte, BigInteger, BigDecimal) — these cannot carry injection
        payloads regardless of annotation.
        """
        # Numeric types are not injectable even if annotated
        _NON_INJECTABLE_TYPES = frozenset({
            "int", "long", "float", "double", "short", "byte",
            "Integer", "Long", "Float", "Double", "Short", "Byte",
            "BigInteger", "BigDecimal", "Number",
        })
        param_v = self.graph.vs[param_vid]
        jtype = _vattr(param_v, "java_type", "")
        if jtype in _NON_INJECTABLE_TYPES:
            return False

        for e in self._edge_out(param_vid, "own"):
            tgt = self.graph.vs[e.target]
            if _vattr(tgt, "label") == "annotation":
                ann_name = _vattr(tgt, "name", "").lstrip("@")
                if ann_name in _USER_CONTROLLED_ANNOTATIONS:
                    return True
        return False

    # Fix 46c: PHP apps commonly wrap superglobals in accessor objects at
    # bootstrap (phpIPAM: $POST = new Params($_POST, null, true) with a
    # magic __get), then read $POST->key everywhere.  The wrapper's
    # property reads are request data.  Recognised by the conventional
    # global wrapper names (case-insensitive, $_-less).
    _PHP_REQUEST_WRAPPERS: frozenset[str] = frozenset({
        "$POST", "$GET", "$REQUEST", "$COOKIE",
    })

    def _is_java_call_source(self, name: str) -> bool:
        """Fix 68: Java framework call-source check.

        The Java SourceRegistry has no ``is_source_member`` (that is the PHP
        registry API) — ``_is_source_variable``'s registry consults raise
        AttributeError and swallow to False for every Java query.  Use the
        Java registry's real query API: ``is_source_producer`` already
        implements bare-name + qualified-name matching with the request-
        prefix guard (request.getInputStream → Servlet API source;
        tree.getInputStream → None).
        """
        if self._source_registry is None:
            return False
        try:
            info = self._source_registry.is_source_producer(name)
            return info is not None
        except Exception:
            return False

    def _framework_source_callee(self, callee: str) -> bool:
        """Fix 169e (CVE-2024-44065): is this resolved callee a framework
        request-source accessor (``$this->input->post(...)`` → 'input.post')?

        The framework cross-product (request_object_names x request_methods)
        is registered in the SourceRegistry as *member* names, and the
        member-chain walk only consults it for a VARIABLE read
        (``_is_source_via_member_chain``).  A call operator node is not a
        member read: the PHP normalizer gives it the bare method name
        ('post') and the receiver chain (``$this->input``) is a separate
        sibling path, so the walk at the call evaluates 'post' — no hit —
        and the CI3 Input accessor returned code 3 (unresolved) at every
        call site.  Passing the resolved qualified callee down the member
        walk would match, but that walk also applies member-only semantics
        (subscript-key guards, chain pruning) that a call node does not
        share; ask the registry directly instead.

        Framework-gated by the registry itself: ``is_framework_request_method``
        returns False unless a framework config was applied, so a project
        with no detected framework never matches here.

        PHP-only (review note, 167h2 doctrine: every new short-circuit gets
        an explicit language gate).  The PHP registry keys request
        accessors by request-OBJECT name (``$this->input`` is the CI_Input
        instance by framework convention, CI_Model::__get), so the
        qualified callee alone is proof.  Java/JavaScript registries key by
        bare ``(qualifier, member)`` pairs and their engines deliberately
        require a typed-receiver proof before ``request.getParameter`` /
        ``req.query`` counts as a source (Fix 133 / Fix 139a) — this
        name-only short-circuit would bypass that precision gate there.
        """
        if not callee or self._source_registry is None:
            return False
        if self.language != 'php':
            return False
        clean = callee.replace("::", ".").lstrip("\\")
        if "." not in clean:
            return False
        obj, _, method = clean.rpartition(".")
        if not obj or not method:
            return False
        # The receiver may carry its own qualifier ('$this.input.post' /
        # 'CI_Input.post'); the registry keys request objects by bare name.
        tails = [obj.rsplit(".", 1)[-1].lstrip("$"), obj.lstrip("$")]
        try:
            is_req = getattr(self._source_registry,
                             "is_framework_request_method", None)
            if is_req is None:
                return False
            for tail in tails:
                if tail and is_req(tail, method):
                    return True
        except Exception:
            return False
        return False

    def _is_source_variable(self, name: str, file_path: str = "") -> bool:
        if not name:
            return False
        if name in _SUPERGLOBALS:
            return True
        if self.language == "php" and name in self._PHP_REQUEST_WRAPPERS:
            # Wrapper object holding request data ($POST->deviceid).
            # Legitimate PHP code never names an unrelated variable $POST.
            return True
        if "[" in name:
            if name.split("[", 1)[0] in _SUPERGLOBALS:
                return True
            # Ruby-style: ARGV[0], ENV['X'] → check "ARGV", "ENV[]", etc.
            base = name.split("[", 1)[0]
            if self._source_registry is not None:
                try:
                    # Check base name directly (e.g., "ARGV")
                    if self._source_registry.is_source_member(base):
                        return True
                    # Check base+[] pattern (e.g., "ENV[]")
                    if self._source_registry.is_source_member(f"{base}[]"):
                        return True
                except Exception:
                    pass
        if "." in name:
            # Support dotted paths like "request.GET"
            if name in _SUPERGLOBALS:
                return True
            # Don't short-circuit — SourceRegistry may recognize it (e.g., params.key)
        # JS/TS: bare "location"/"document"/"window" are NOT sources (FP guard).
        # All legitimate JS/TS sources are registered in SourceRegistry (e.g.
        # location.hash, document.cookie, window.name, process.env).
        if self.language in ("javascript", "typescript"):
            if name in _JS_SOURCE_ROOTS:
                return True
        # C: argv/argc is CLI-only, not web-controllable (removed from sources)
        # SourceRegistry: builtin source members for all languages
        # (e.g., Go: os.Args, os.Getenv; C: argv, getenv; Python: sys.argv, os.environ)
        if self._source_registry is not None:
            try:
                # Fix 119g: scoped consult — gated property members (CakePHP
                # $this->params et al.) only match in their class context.
                # file_path flows from the member-read node; registries
                # whose is_source_member takes no second arg (js/ts/java
                # closure) fall back to the unscoped call.
                if file_path:
                    try:
                        _hit119g = self._source_registry.is_source_member(name, file_path)
                    except TypeError:
                        _hit119g = self._source_registry.is_source_member(name)
                else:
                    _hit119g = self._source_registry.is_source_member(name)
                if _hit119g:
                    # Java: bare method names like "getParameter" / "getCookies"
                    # are in source_members for suffix fallback, but exact
                    # match on bare names bypasses the _JAVA_REQUEST_PREFIXES
                    # prefix gate (Direction 1).  Require the name to contain
                    # at least one "." (qualified name) for direct match, or
                    # fall through to Direction 1/2 which enforce the prefix.
                    if self.language == 'java' and '.' not in name:
                        pass  # fall through to Direction 1/2 with prefix gate
                    else:
                        return True
                # Prefix-stripping fallback: Rust normalizer may strip "std::"
                # producing "env::var" while SR has "std::env::var".
                # Also: Java normalizer strips class prefix producing "getParameter"
                # while SR has "getParameter" — but sometimes SR has longer form.
                # Try BOTH directions: strip leading segments from name, AND
                # check if any SR entry ends with the current name.
                for sep in ("::", "."):
                    if sep in name:
                        parts = name.split(sep)
                        # Direction 1: strip leading segments → suffix in SR
                        for i in range(1, len(parts)):
                            sfx = sep.join(parts[i:])
                            if file_path:
                                try:
                                    _sfx_hit119g = self._source_registry.is_source_member(sfx, file_path)
                                except TypeError:
                                    _sfx_hit119g = self._source_registry.is_source_member(sfx)
                            else:
                                _sfx_hit119g = self._source_registry.is_source_member(sfx)
                            if _sfx_hit119g:
                                # Java: suffix match alone is too broad (e.g.
                                # tree.getParameter matches getParameter).
                                # Require prefix (root object) to be a known
                                # request type. Apply to ALL suffix positions,
                                # not just the last segment — otherwise
                                # nameToken.getInputStream.getSourceName
                                # matches getInputStream at position i=1
                                # without checking that nameToken is a request.
                                if self.language == 'java':
                                    prefix = parts[0]
                                    if prefix not in _JAVA_REQUEST_PREFIXES:
                                        continue
                                return True
                        # Direction 2: check if any SR entry ends with
                        # sep+name (e.g., env::var → std::env::var)
                        try:
                            sr_set = getattr(
                                self._source_registry, 'source_members',
                                getattr(self._source_registry, '_source_members', None),
                            )
                            if sr_set:
                                for sr_entry in sr_set:
                                    if sr_entry.endswith(sep + name) or sr_entry == name:
                                        # Java: bare names matched via Direction 2
                                        # also need prefix guard to prevent
                                        # context.getParameter() matching
                                        # request.getParameter.
                                        if self.language == 'java' and '.' not in name:
                                            # For bare names, require that
                                            # the original caller prefix
                                            # (parts[0]) is a known request.
                                            if parts[0] not in _JAVA_REQUEST_PREFIXES:
                                                continue
                                        # Fix 119g: the raw set hit bypassed
                                        # the member-scope gate — re-verify
                                        # through is_source_member so gated
                                        # property members ($this->params)
                                        # still require their class context.
                                        try:
                                            if not self._source_registry.is_source_member(sr_entry, file_path):
                                                continue
                                        except TypeError:
                                            pass
                                        return True
                        except (AttributeError, TypeError):
                            pass
                        break
            except Exception:
                pass
        return False

    def _ts_subscript_index_vids(self, op_vid: int) -> frozenset[int]:
        """Fix 198b (CVE-2026-45744 Termix): INDEX operands of a TypeScript
        computed member access ``obj[key]`` (normalizer: ``[]`` binary_op,
        raw_type ``subscript_expression``, ast[operand] children in source
        order — object first).

        The selected VALUE comes from ``obj``; the key only selects it.
        Walking the key upward reports the lookup TABLE row as attacker
        data whenever the key is a request parameter — Termix reads
        ``sshSessions[sessionId]`` / ``hosts[req.params.id]`` on nearly
        every route (70 ``req.params.id`` uses), each would have become a
        9702/9705 row.  Same doctrine the DFG builder applies to PHP
        array-offset member edges ("the subscript value comes from the
        array, not from the index key").  A source CONTAINER stays
        reportable through its own object operand (``req.body[k]`` →
        field 'body', full_text ``req.body``).
        """
        if self.language != "typescript":
            return frozenset()
        _memo = getattr(self, "_ts198_idx_memo", None)
        if _memo is None:
            _memo = {}
            self._ts198_idx_memo = _memo
        if op_vid in _memo:
            return _memo[op_vid]
        uv = self.graph.vs[op_vid]
        idx: frozenset[int] = frozenset()
        if (_vattr(uv, "label", "") == NodeLabel.OPERATOR.value
                and _vattr(uv, "raw_type", "") == "subscript_expression"):
            operands = [ae.target for ae in self._edge_out(op_vid, "ast")
                        if _vattr(ae, "role", "") == "operand"]
            if len(operands) >= 2:
                idx = frozenset(operands[1:])
        _memo[op_vid] = idx
        return idx

    def _is_subscript_key_of_non_superglobal(self, vid: int) -> bool:
        """Check if a superglobal node (e.g., $_GET['format']) is used as an
        array-offset subscript of a non-superglobal variable.

        When ``$export_formats[$_GET['format']]['extension']`` is modeled in
        the graph, the member chain is:

            $export_formats --member(array_offset)--> $_GET[format]
                                              --member(array_offset)--> extension

        The superglobal ``$_GET[format]`` appears as a *child* (via array_offset
        member edge) of ``$export_formats`` — meaning it is a subscript key
        selector, not a direct data source. The returned value comes from the
        predefined ``$export_formats`` array, not from user input.

        Returns True if this node has an incoming member edge with
        ``access_type == 'array_offset'`` from a non-superglobal parent.
        """
        if not self.graph:
            return False
        for e in self._edge_in(vid, "member"):
            at = e["access_type"] if "access_type" in e.attribute_names() else ""
            if at != "array_offset":
                continue
            parent_name = _vattr(self.graph.vs[e.source], "name", "")
            if parent_name and not self._is_source_variable(parent_name):
                return True
        return False

    def _is_superglobal_member_blocked(self, vid: int) -> bool:
        """Generalized version of _is_server_member_blocked.
        Checks member chains on $_SERVER and $_FILES for non-source keys."""
        if not self.graph:
            return False
        cur_vid = vid
        chain_names = []
        for _ in range(10):
            member_in = list(self._edge_in(cur_vid, "member"))
            if not member_in:
                break
            parent_vid = member_in[0].source
            parent_name = _vattr(self.graph.vs[parent_vid], "name", "")
            cur_name = _vattr(self.graph.vs[cur_vid], "name", "")
            chain_names.append(cur_name)
            if parent_name == "$_SERVER":
                for key in chain_names:
                    if key in _SERVER_UNCONTROLLED_KEYS:
                        return True
                return False
            if parent_name == "$_FILES":
                has_source_member = False
                # Fix 191c (CVE-2025-67325): the PHP normalizer flattens
                # ``$_FILES[$k]['name'][$i]`` into the ``$k`` property node
                # with 'name' / $i as member-OUT children and the call-arg
                # edge lands on the ``$k`` node — in the upload DESTINATION
                # walk the source member ('name') therefore sits BELOW vid,
                # so the key scan must include that bounded subtree (same
                # shape Fix 106 handled in _uploaded_file_tmp_name_source).
                # Legacy context keeps the upward-chain-only verdict.
                _keys191 = list(chain_names)
                if getattr(self, "_upload_dst_arg_depth", 0) > 0:
                    _stack191 = [vid]
                    for _ in range(16):
                        if not _stack191:
                            break
                        _c191 = _stack191.pop()
                        for _e191 in self._edge_out(_c191, "member"):
                            _n191 = str(_vattr(self.graph.vs[_e191.target], "name", "")).strip("'\"")
                            if _n191:
                                _keys191.append(_n191)
                            _stack191.append(_e191.target)
                for key in _keys191:
                    if key in self._files_source_members():
                        has_source_member = True
                    if key in self._files_non_source_members():
                        return True
                # $_FILES requires a source member (name/type) in the chain.
                # Bare $_FILES[key] with a dynamic key is not a scalar source.
                if not has_source_member:
                    return True
                return False
            cur_vid = parent_vid
        return False

    def _is_upload_dst_filename_extractor(self, callee: str) -> bool:
        """Fix 191f/191i (CVE-2025-67325): inside the DESTINATION-path walk of
        an upload sink, ``pathinfo()`` / ``basename()`` are NOT sanitizers —
        the extension / trailing name they return IS the client-chosen
        payload (QloApps qlohotelreview ``$ext = pathinfo($file['rename'],
        PATHINFO_EXTENSION); $imgPath = $dir.($key+1).'.'.$ext`` →
        ``ImageManager::resize``).  Outside this context both keep the
        builtin_knowledge ``safe=True`` verdict, where they are ordinary
        filename juggling for XSS/path sinks.  Single source of truth for
        every site that has to make this decision (call-site knowledge gate,
        repair-function gate, assign-RHS bridge)."""
        if self.language != "php":
            return False
        if getattr(self, "_upload_dst_arg_depth", 0) <= 0:
            return False
        if not callee:
            return False
        tail = str(callee).replace("::", ".").lstrip("\\").rsplit(".", 1)[-1]
        return tail.lower() in ("pathinfo", "basename")

    def _files_non_source_members(self) -> frozenset:
        """Fix 191c (CVE-2025-67325): the $_FILES keys treated as
        server-generated non-sources, context-sensitively.  Inside the
        DESTINATION-path walk of an upload sink (``_upload_dst_arg_depth >
        0``) the client-supplied original filename 'name' is a SOURCE — it
        is the CWE-434 payload (the extension the attacker picked lands
        under the web root: QloApps qlohotelreview ``$ext = pathinfo(
        Tools::substr($_FILES[$input]['name'][$key], -5), ...); $imgPath =
        $dir.($key+1).'.'.$ext; ImageManager::resize($tmp, $imgPath)``).
        Outside that context the module default applies unchanged: 'name'
        is a client filename, not a server path, and must not fire path
        traversal / RFI / XSS sinks (the pre-Fix-191c doctrine)."""
        if getattr(self, "_upload_dst_arg_depth", 0) > 0:
            return _FILES_NON_SOURCE_MEMBERS - {"name"}
        return _FILES_NON_SOURCE_MEMBERS

    def _files_source_members(self) -> frozenset:
        """Fix 191c: the $_FILES member keys that ARE user-controlled — see
        ``_files_non_source_members`` ('name' joins only inside an upload
        destination walk)."""
        if getattr(self, "_upload_dst_arg_depth", 0) > 0:
            return _FILES_SOURCE_MEMBERS | {"name"}
        return _FILES_SOURCE_MEMBERS

    def _is_server_member_blocked(self, vid: int) -> bool:
        return self._is_superglobal_member_blocked(vid)

    def _uploaded_file_tmp_name_source(self, vid: int) -> str | None:
        """Fix 106 (CVE-2026-126482): inside a file-content reader's path
        argument (see _FILE_CONTENT_READERS), a ``$_FILES[...]['tmp_name']``
        member chain is an UPLOADED-FILE source: the tmp_name path value is
        server-generated, but the file CONTENT it addresses is fully
        attacker-controlled (835 upload → fopen → fread → SQL injection).

        Returns the chain text (e.g. ``$_FILES['form_erafile']['tmp_name']``)
        when ``vid`` sits on a ``$_FILES`` member chain that carries
        ``tmp_name`` and NO other non-source key; ``None`` otherwise
        (including every context outside a file-content reader's path
        argument, where tmp_name stays a server-generated non-source).
        """
        if self._file_read_arg_depth <= 0:
            return None
        if not self.graph:
            return None
        # walk UP the member chain to the $_FILES root
        cur = vid
        up_names: list[str] = []
        found_root = False
        for _ in range(10):
            member_in = list(self._edge_in(cur, "member"))
            if not member_in:
                break
            parent = member_in[0].source
            up_names.append(
                str(_vattr(self.graph.vs[cur], "name", "")).strip("'\""))
            if str(_vattr(self.graph.vs[parent], "name", "")) == "$_FILES":
                found_root = True
                break
            cur = parent
        if not found_root or not up_names:
            return None
        # gather the whole bounded member subtree below vid (the tmp_name
        # leaf is often a member-OUT child of the node dfg attaches to)
        names = set(up_names)
        stack = [vid]
        for _ in range(16):
            if not stack:
                break
            child = stack.pop()
            for e in self._edge_out(child, "member"):
                nm = str(_vattr(self.graph.vs[e.target], "name", "")).strip("'\"")
                if nm:
                    names.add(nm)
                stack.append(e.target)
        non_source = {k for k in names if k in _FILES_NON_SOURCE_MEMBERS}
        if "tmp_name" in names and non_source == {"tmp_name"}:
            first_key = up_names[-1] or "…"
            return f"$_FILES['{first_key}']['tmp_name']"
        return None

    def _is_superglobal_only_non_source_members(self, sg_vid: int) -> bool:
        """Generalized version of _is_server_only_uncontrolled_members.
        Returns True if ALL outgoing member children of a superglobal node
        ($_SERVER or $_FILES) are non-source keys."""
        if not self.graph:
            return False
        vid_name = _vattr(self.graph.vs[sg_vid], "name", "")
        if vid_name == "$_SERVER":
            non_source_set = _SERVER_UNCONTROLLED_KEYS
        elif vid_name == "$_FILES":
            non_source_set = _FILES_NON_SOURCE_MEMBERS
        else:
            return False
        for e in self._edge_out(sg_vid, "member"):
            child_name = _vattr(self.graph.vs[e.target], "name", "")
            if child_name and child_name not in non_source_set:
                return False
        return True

    def _is_server_only_uncontrolled_members(self, server_vid: int) -> bool:
        return self._is_superglobal_only_non_source_members(server_vid)

    def _extract_member_key(self, vid: int) -> str:
        """Extract the first subscript key from a superglobal variable.

        For ``$_GET['dl']`` — given the ``$_GET`` vid — returns ``"dl"``.
        Returns ``""`` if no member child is found.
        """
        for e in self._edge_out(vid, EdgeLabel.MEMBER.value):  # Fix 170 (perf)
            _mn = _vattr(self.graph.vs[e.target], "name", "")
            if _mn:
                return _mn.strip("'\"")
        return ""

    # --- Path-traversal jail guard (strpos blacklist + die/exit) ----------

    _PATH_JAIL_PROBE_FUNCS = frozenset({
        "strpos", "str_contains", "substr_count", "stripos", "strripos",
        "strncmp", "substr", "mb_strpos", "mb_substr_count",
    })
    _PATH_JAIL_CONSTS = ("../", "..\\", "./", ".\\", "/", "\\")

    def _branch_is_path_jail(self, branch_vid: int, member_key: str) -> bool:
        """Check if a branch condition is a path-traversal blacklist jail for
        ``<superglobal>[member_key]`` and the branch body terminates execution
        (die/exit).

        Recognized pattern (Responsive FileManager execute.php and many
        PHP file managers)::

            if (strpos($_POST['path'], '../') !== FALSE
                || strpos($_POST['path'], '/') === 0
                || ...) {
                die('wrong path');
            }

        A value that reaches code after this block cannot contain ``../`` —
        downstream file operations on it are jailed to the base directory.

        Args:
            branch_vid: branch node vid (type ``if``).
            member_key: subscript key of the superglobal in the taint chain
                        (e.g. ``"path"``, ``"path_thumb"``).

        Returns True if the condition probes the same superglobal member with
        a blacklist const AND the body contains die/exit.
        """
        if not member_key:
            return False

        cond_vid = self._get_condition_root(branch_vid)
        if cond_vid is None:
            return False

        # 1. Condition must contain a jail probe call on the same member key.
        probe_found = False
        stack = [cond_vid]
        visited = set()
        while stack:
            sv = stack.pop()
            if sv in visited:
                continue
            visited.add(sv)
            v = self.graph.vs[sv]
            if (_vattr(v, "label") == NodeLabel.OPERATOR.value
                    and _vattr(v, "type", "") in _CALL_TYPES
                    and _vattr(v, "name", "") in self._PATH_JAIL_PROBE_FUNCS):
                # Look for a property child whose member-source is a superglobal
                # with the matching key, plus a blacklist const arg.
                has_member = False
                has_blacklist_const = False
                for ae in self._edge_out(sv, "ast"):
                    child = self.graph.vs[ae.target]
                    child_label = _vattr(child, "label", "")
                    if child_label == NodeLabel.IDENTIFIER.value:
                        cname = _vattr(child, "name", "")
                        ctype = _vattr(child, "type", "")
                        if ctype in ("property", "field", "const_fetch") or \
                                (cname and not cname.startswith("$")):
                            # property node: member edge FROM superglobal INTO
                            # this property node ($_POST --member--> 'path')
                            for me in self.graph.es.select(
                                    _target=ae.target,
                                    label=EdgeLabel.MEMBER.value):
                                msrc = self.graph.vs[me.source]
                                mname = str(_vattr(msrc, "name", ""))
                                if mname.startswith("$"):
                                    if _vattr(child, "name", "").strip("'\"") == member_key:
                                        has_member = True
                                        break
                        # direct superglobal (e.g. strpos($_GET, ...))
                        if cname in ("$_GET", "$_POST", "$_REQUEST", "$_COOKIE",
                                     "$_SERVER", "$_FILES", "$_SESSION"):
                            has_member = True
                    elif child_label == NodeLabel.CONST.value:
                        cval = str(_vattr(child, "value", "") or _vattr(child, "name", ""))
                        cval = cval.strip("'\"")
                        if cval in self._PATH_JAIL_CONSTS:
                            has_blacklist_const = True
                if has_member and has_blacklist_const:
                    probe_found = True
                    break
            for e in self._edge_out(sv, "ast"):
                stack.append(e.target)

        if not probe_found:
            return False

        # 2. Branch body must contain die/exit (terminate on blacklisted path).
        for oe in self._edge_out(branch_vid, EdgeLabel.OWN.value):  # Fix 170 (perf)
            body_vid = oe.target
            body_stack = [body_vid]
            body_visited = set()
            while body_stack:
                bv = body_stack.pop()
                if bv in body_visited:
                    continue
                body_visited.add(bv)
                bv_node = self.graph.vs[bv]
                if (_vattr(bv_node, "label") == NodeLabel.OPERATOR.value
                        and _vattr(bv_node, "type", "") in _CALL_TYPES
                        and _vattr(bv_node, "name", "") in ("die", "exit")):
                    return True
                for e in self._edge_out(bv, "ast"):
                    body_stack.append(e.target)
                # own edges cover nested blocks
                for e in self._edge_out(bv, EdgeLabel.OWN.value):  # Fix 170 (perf)
                    body_stack.append(e.target)
                # don't descend into nested branches' conditions — handled by
                # their own branch nodes (stop at first level of die search)
        return False

    def _has_path_jail_guard(self, source_vid: int, member_key: str) -> bool:
        """Check if the taint source ``<superglobal>[member_key]`` is jailed by
        a path-traversal blacklist guard in the same file before the source's
        lineno (file-scope code) or in the same function before it.

        This is the interprocedural counterpart of ``check_branch_constraint``:
        the guard runs in the caller (e.g. execute.php top-level code), while
        the sink is deep in a callee (e.g. utils.php deleteDir).  parameters_back
        crosses the call edge and reaches the superglobal; the guard on the
        superglobal member must be checked at the point where the taint
        originates.
        """
        sv = self.graph.vs[source_vid]
        src_file = (_vattr(sv, "file_path", "")
                    or _vattr(sv, "path", ""))
        if not src_file or not member_key:
            return False
        src_lineno = int(_vattr(sv, "lineno", 0) or 0)

        branch_list = self._nfile_lineno.get((NodeLabel.BRANCH.value, src_file), [])
        for b_lineno, bvid in branch_list:
            if b_lineno >= src_lineno:
                break  # guards must run BEFORE the tainted assignment
            btype = _vattr(self.graph.vs[bvid], "type", "")
            if btype != "if":
                continue
            if self._branch_is_path_jail(bvid, member_key):
                return True
        return False

    def _is_inside_safe_call_ast(self, vid: int) -> bool:
        """Check if *vid* is nested inside a safe function call's AST subtree.

        Walks up the AST parent chain from *vid*. If any ancestor is a call
        operator whose callee is a known safe function, returns True.
        """
        cur = vid
        # Fix 224c: a param-bridge sub-pb (52t: formal → call-site actual)
        # answers "does this actual flow into the callee's BODY sinks?" —
        # the callee's return-value safety says nothing about its params
        # (osticket User::importFromPost($_POST['pasted']) → fopen($stuff
        # ['tmp_name']) inside the body).  The call node entered by the
        # bridge is exempt from the arg-swallow; nested genuine sanitizers
        # in the actual expression still apply.
        _exempt224 = getattr(self, "_safe_call_exempt_vids", None) or ()
        for _ in range(15):  # max AST depth
            parents = [e.source for e in self._edge_in(cur, "ast")]
            if not parents:
                break
            for p_vid in parents:
                if p_vid in _exempt224:
                    continue
                pv = self.graph.vs[p_vid]
                plabel = _vattr(pv, "label", "")
                ptype = _vattr(pv, "type", "")
                if plabel == NodeLabel.OPERATOR.value and ptype in ("call", "method_call", "static_call"):
                    if self._is_safe_function_call(p_vid):
                        return True
            cur = parents[0]
        return False

    _DEAD_CODE_FALSY = frozenset({"false", "0", "null", "nil", "none", "''", '""'})

    def _build_dead_code_index(self):
        """Pre-compute falsy BRANCH nodes grouped by file for O(1) lookup.

        Returns a dict: file_path -> list of (b_lineno, b_end) tuples.
        Called once and cached in ``self._dead_code_index``.
        """
        if hasattr(self, '_dead_code_index'):
            return self._dead_code_index

        index = {}  # file -> [(b_lineno, b_end), ...]
        for bv in self.graph.vs:
            if _vattr(bv, "label", "") != NodeLabel.BRANCH.value:
                continue
            cond = _vattr(bv, "condition", "").strip().lower()
            if cond not in self._DEAD_CODE_FALSY:
                continue
            b_lineno = int(_vattr(bv, "lineno", 0) or 0)
            if b_lineno <= 0:
                continue
            b_end = int(_vattr(bv, "end_lineno", 0) or 0)
            b_file = _vattr(bv, "file_path", "") or _vattr(bv, "path", "")

            # Compute b_end from body children if unknown
            if b_end <= 0:
                bvid = bv.index
                body_linenos = []
                _visited = {bvid}
                _queue = [bvid]
                while _queue:
                    _cur = _queue.pop(0)
                    # Fix 170 (perf): ast/own out-edges in edge order via the index
                    for _ae in sorted((e for _lb in ("ast", "own") for e in self._edge_out(_cur, _lb)),
                                      key=lambda _e: _e.index):
                        _el = _vattr(_ae, "label", "")
                        if _el not in ("ast", "own"):
                            continue
                        _tgt = _ae.target
                        if _tgt in _visited:
                            continue
                        _visited.add(_tgt)
                        _child_ln = int(
                            _vattr(self.graph.vs[_tgt], "lineno", 0) or 0)
                        if _child_ln > 0:
                            body_linenos.append(_child_ln)
                        _queue.append(_tgt)
                if body_linenos:
                    b_end = max(body_linenos)
                else:
                    b_end = b_lineno + 3

            index.setdefault(b_file, []).append((b_lineno, b_end))

        self._dead_code_index = index
        return index

    def _is_in_dead_code(self, vid: int) -> bool:
        """Check if *vid* is inside a dead-code branch (e.g. ``if (false)``).

        Tries two methods:
        1. Walk up the AST parent chain to find a BRANCH with falsy condition.
        2. If no AST chain (orphan node), use the pre-computed dead-code index
           to check lineno overlap with falsy branches in the same file.
        """
        # Method 1: AST parent chain
        cur = vid
        for _ in range(20):
            parents = [(e.source, _vattr(e, "role", "")) for e in self._edge_in(cur, "ast")]
            if not parents:
                break
            for p_vid, edge_role in parents:
                pv = self.graph.vs[p_vid]
                if _vattr(pv, "label", "") == NodeLabel.BRANCH.value:
                    cond = _vattr(pv, "condition", "").strip().lower()
                    if cond in self._DEAD_CODE_FALSY:
                        if edge_role in ("body", "condition", ""):
                            return True
            cur = parents[0][0]

        # Method 2: use pre-computed index (O(branches_in_same_file) per call)
        try:
            sv = self.graph.vs[vid]
            s_lineno = int(_vattr(sv, "lineno", 0) or 0)
            s_file = _vattr(sv, "file_path", "") or _vattr(sv, "path", "")
            if s_lineno > 0:
                index = self._build_dead_code_index()
                for b_lineno, b_end in index.get(s_file, ()):
                    if b_lineno <= s_lineno <= b_end:
                        return True
        except Exception:
            pass

        return False

    def _is_safe_function_call(self, call_vid: int) -> bool:
        """Check if the call at *call_vid* targets a function whose return
        value is safe (sanitized).        Checks three sources in order:
        1. builtin_knowledge (safe=True)
        2. taint_type='safe' on the call node (set by enrich_taint)
        3. func_summary_type='safe' on the function node (set by
           build_function_summaries) via use edge
        """
        # 1. builtin_knowledge
        _callee = self._resolve_callee_name(call_vid)
        # Fix 191f (CVE-2025-67325): in an upload DESTINATION walk the
        # extension/filename extractors are passthrough, never sanitizers
        # (the extracted extension is the client-chosen payload).
        if (_callee and self.language == "php"
                and getattr(self, "_upload_dst_arg_depth", 0) > 0
                and _callee.replace("::", ".").rsplit(".", 1)[-1]
                in ("pathinfo", "basename")):
            return False
        _reg_verdict = None
        _reg_knows = False
        if _callee:
            # Fix 48a/48b: registry binding (if any) takes precedence over
            # the svid-blind builtin_knowledge safe=True flag AND over the
            # svid-blind enrich-time taint_type/safe marks below.
            _clean = _callee.replace("::", ".").rsplit("\\", 1)[-1]
            _reg_verdict = self._registry_safe_for_sink(_clean)
            _reg_knows = self._registry_knows(_clean)
            if _reg_verdict is True:
                return True
            _bk = self._load_builtin_knowledge(self.language)
            if _bk and _callee in _bk:
                _entry = _bk[_callee]
                if isinstance(_entry, dict) and _entry.get("safe"):
                    if _reg_verdict is False and _reg_knows:
                        return False
                    return True
        # 2. taint_type on call node — set at enrich time from the svid-blind
        # global set; when the registry knows this function and does not
        # bind it to the current sink svid, the registry wins.
        cv = self.graph.vs[call_vid]
        if _vattr(cv, "taint_type", "") == "safe":
            if _reg_verdict is False and _reg_knows:
                return False
            return True
        # 3. func_summary_type via use edge
        _any_safe_199b = False
        for ue in self._edge_out(call_vid, "use"):
            fvid = ue.target
            if fvid < self.graph.vcount():
                fv = self.graph.vs[fvid]
                if _vattr(fv, "func_summary_type", "") == "safe":
                    _any_safe_199b = True
                    break
        if _any_safe_199b:
            # Fix 199b (CVE-2026-7873 / GT CVE-2026-10561): python bare-name
            # fan-out — the call is provably safe only when every real
            # same-named def is safe (Fix 97 unanimity, the scanner's
            # calibration); one same-name safe def is a hijack otherwise.
            if (self.language == "python"
                    and not self._py_safe_veto_unanimous(call_vid)):
                return False
            return True
        return False

    def _callback_arg_is_safe(self, call_vid: int) -> bool:
        """Fix 21b-2: for an _ARRAY_CALLBACK_FUNCS call, resolve the callback
        (arg0) to its function definition and check safety via the same
        three sources as _is_safe_function_call. First-first-first semantics:
        string callback 'hsc' / first-class callable hsc(...) / arrow fn are
        resolved through ast[role=arg idx=0] then the callee name lookup.
        """
        callback_vid = None
        arg_counter = 0
        for ae in self._edge_out(call_vid, "ast"):
            if _vattr(ae, "role") != "arg":
                continue
            # index attr is '' on most graphs (probe 25); positional
            # enumeration with arg_index fallback mirrors Rule 4c.
            idx = _vattr(ae, "index")
            actual_idx = int(idx) if idx else arg_counter
            arg_counter += 1
            if actual_idx == 0:
                callback_vid = ae.target
                break
        if callback_vid is None:
            return False
        cb = self.graph.vs[callback_vid]
        # Case 1: first-class callable / direct call node — reuse the
        # standard safe-call check on the callback node itself.
        if _vattr(cb, "label") == NodeLabel.OPERATOR.value:
            return self._is_safe_function_call(callback_vid)
        # Case 2: bare identifier naming the callback (string 'hsc',
        # [Instance, 'method'] is not handled — conservative False).
        if _vattr(cb, "label") == NodeLabel.IDENTIFIER.value:
            cname = _vattr(cb, "name", "").lstrip("$'\"")
            if not cname:
                return False
            _bk = self._load_builtin_knowledge(self.language)
            if _bk:
                _entry = _bk.get(cname)
                if isinstance(_entry, dict) and _entry.get("safe"):
                    return True
            # func_summary safe via use edge from the OUTER call is for the
            # callee, not the callback — resolve callback def by name.
            # Fix 126 (CVE-2026-111217 perf): this was a linear scan over
            # every graph vertex per invocation.  Fix 123/124's corpus-wide
            # return/bind edges made PB recursion reach array-callback call
            # sites far more often (pfsense full scan 34min -> >90min,
            # py-spy 74.5% here).  Memoize name -> FIRST function vid
            # (vertex order) — identical first-match semantics, built once.
            fv = self._first_function_by_name(cname)
            if fv is not None and _vattr(
                    self.graph.vs[fv], "func_summary_type", "") == "safe":
                return True
        return False

    def _first_function_by_name(self, name: str) -> int | None:
        cache = getattr(self, "_fn_name_idx", None)
        if cache is None:
            cache = {}
            for v in self.graph.vs:
                if _vattr(v, "label") == NodeLabel.FUNCTION.value:
                    nm = _vattr(v, "name", "")
                    if nm and nm not in cache:
                        cache[nm] = v.index
            self._fn_name_idx = cache
        return cache.get(name)

    def _fn_with_body_by_name(self, name: str) -> bool:
        """Fix 128 (CVE-2026-111217 perf): does any function node with this
        (short) name own a body?  Replaces the per-frame linear scan over all
        function nodes in the 52z-5 known-callee probe.  Semantics identical
        to the original loop: a name match without a body does NOT stop the
        scan — the answer is 'exists a same-name function with a body'."""
        cache = getattr(self, "_fn_body_idx128", None)
        if cache is None:
            cache = self._fn_body_idx128 = {}
        got = cache.get(name)
        if got is None:
            got = False
            for _nv in self._nlbl.get(NodeLabel.FUNCTION.value, []):
                if str(_vattr(self.graph.vs[_nv], "name", "")) == name:
                    if any(True for _ in self._edge_out(_nv, "own")):
                        got = True
                        break
            cache[name] = got
        return got

    def _condition_call_is_negated(self, call_vid: int, max_up: int = 3) -> bool:
        """Check if *call_vid* sits directly under a unary '!' / 'not' node.

        Used by the Fix 20a safe-predicate guard: entering the branch taken
        when ``!pred($x)`` means the predicate returned FALSE, so the call
        must NOT count as a satisfied guard.
        """
        cur = call_vid
        for _ in range(max_up):
            parents = [e.source for e in self._edge_in(cur, "ast")]
            if not parents:
                return False
            for p_vid in parents:
                pv = self.graph.vs[p_vid]
                if (_vattr(pv, "label", "") == NodeLabel.OPERATOR.value
                        and _vattr(pv, "type", "") == "unary_op"
                        and _vattr(pv, "name", "") in ("!", "not", "neg")):
                    return True
            # stop at binary ops — above that, negation context is gone
            pv0 = self.graph.vs[parents[0]]
            if _vattr(pv0, "label", "") == NodeLabel.OPERATOR.value and \
                    _vattr(pv0, "type", "") == "binary_op":
                return False
            cur = parents[0]
        return False

    # -- Fix 21a: negated safe-predicate predecessor guard --------------------

    _TERMINATOR_FUNCS = frozenset({"die", "exit"})

    def _array_literal_is_const_whitelist(self, call_vid: int) -> bool:
        """For ``in_array($var, <arg2>)`` — does arg2 resolve to a constant
        array literal (Fix 21-1 normalizer now keeps its elements)?

        Accepts:
        - the array() literal node itself (ast/arg children all CONST)
        - an identifier/subscript node (e.g. $Config['ConfigAllowedTypes'])
          whose DFG writer is such an array() literal
        Returns False when the candidate set is dynamic (variable array,
        function call return, etc.) — membership then proves nothing.
        """
        candidates = []
        for ae in self._edge_out(call_vid, "ast"):
            if _vattr(ae, "role", "") == "arg":
                candidates.append(ae.target)
        if len(candidates) < 2:
            return False
        wl_vid = candidates[1]
        wl = self.graph.vs[wl_vid]

        # Case 1: direct array() literal
        if (_vattr(wl, "label") == NodeLabel.OPERATOR.value
                and _vattr(wl, "name") == "array"):
            elems = [e.target for e in self.graph.es.select(
                _source=wl_vid, label="ast")
                if _vattr(e, "role", "") == "arg"]
            if not elems:
                return False
            return all(_vattr(self.graph.vs[el], "label")
                       == NodeLabel.CONST.value for el in elems)

        # Case 2: identifier/subscript → chase DFG upstream to the writer.
        # dfg edges point writer → reader, so follow INCOMING edges
        # (Bug C fix — b10 probe: chasing _source is a self-loop).
        seen = set()
        frontier = [wl_vid]
        for _ in range(6):
            nxt = []
            for fv in frontier:
                if fv in seen:
                    continue
                seen.add(fv)
                for de in self._edge_in(fv, "dfg"):
                    sv = de.source
                    svv = self.graph.vs[sv]
                    if (_vattr(svv, "label") == NodeLabel.OPERATOR.value
                            and _vattr(svv, "name") == "array"):
                        elems = [e.target for e in self.graph.es.select(
                            _source=sv, label="ast")
                            if _vattr(e, "role", "") == "arg"]
                        if elems and all(
                                _vattr(self.graph.vs[el], "label")
                                == NodeLabel.CONST.value for el in elems):
                            return True
                    elif _vattr(svv, "label", "") in (
                            NodeLabel.IDENTIFIER.value,):
                        nxt.append(sv)
            frontier = nxt
            if not frontier:
                break
        return False

    def _terminator_dominates_body(self, ev_vid: int, branch_vid: int) -> bool:
        """Fix 141b (CVE-2026-111216): is the terminator evidence at
        *ev_vid* UNCONDITIONAL inside the guarded body of *branch_vid*?

        Walk up the ancestor chain (own/ast parents) from the evidence
        node; the innermost enclosing conditional (label == BRANCH — if,
        else-if, loops, ternaries all normalize to branch nodes) must be
        *branch_vid* itself.  A ``continue``/``return``/``die`` buried in
        a NESTED conditional (pfSense gwlb.inc setup_gateways_monitor:

            if (empty($gw['monitor']) || !is_ipaddr($gw['monitor'])) {
                if (is_ipaddr($gw['gateway'])) {
                    $monitor = $gw['gateway'];      // falls through!
                } else {
                    continue;                        // nested terminator
                }
            }

        ) only terminates ONE path — the sibling path falls through and
        reaching a later sink proves NOTHING about the guard predicate.
        Fix 42u's flat subtree scan accepted any continue/return/die in
        the subtree, so the guard above was scored "always terminates"
        and `_negated_whitelist_guard_before` killed the whole gateway
        Monitor-IP taint chain ($gateway judged whitelist-constrained)
        before start_dpinger() -> mwexec() -> exec().
        """
        frontier = {ev_vid}
        seen = {ev_vid}
        for _ in range(32):
            nxt = set()
            for cur in frontier:
                for lbl in ("own", "ast"):
                    for e in self._edge_in(cur, lbl):
                        p = e.source
                        if p in seen:
                            continue
                        seen.add(p)
                        if p == branch_vid:
                            return True
                        # an intervening conditional shields the terminator
                        if _vattr(self.graph.vs[p], "label", "") == \
                                NodeLabel.BRANCH.value:
                            continue
                        nxt.add(p)
            if not nxt:
                return False
            frontier = nxt
        return False

    def _branch_body_always_terminates(self, branch_vid: int) -> bool:
        """Does the guarded branch body provably terminate execution?

        True when the body calls die/exit directly, or calls a function
        whose execution cannot return past its end (bare ``exit;``/
        ``die;`` as the final statement — e.g. CouchCMS SendError()).
        Returns False on any doubt (unknown callee, conditional exit).
        """
        stack = [branch_vid]
        seen = set()
        calls = []
        while stack:
            sv = stack.pop()
            if sv in seen:
                continue
            seen.add(sv)
            svv = self.graph.vs[sv]
            if (_vattr(svv, "label") == NodeLabel.OPERATOR.value
                    and _vattr(svv, "type", "") in _CALL_TYPES):
                calls.append(sv)
            for ee in self._edge_out(sv, "own"):
                stack.append(ee.target)
            for ee in self._edge_out(sv, "ast"):
                stack.append(ee.target)
        if not calls:
            # Source-level goto fallback: the PHP graph builder drops
            # `goto label;` statements entirely, so a guard body of the form
            # `if (!pred($x) or !pred2($x)) { goto reject; }` looks empty
            # here and would be rejected as non-terminating — yet a goto IS
            # an unconditional control transfer out of the guard body
            # (izend fileupload.php:58-59).  When the branch body holds no
            # calls, check the source lines right after the branch for a
            # goto statement.
            bv = self.graph.vs[branch_vid]
            b_file = _vattr(bv, "file_path", "") or _vattr(bv, "path", "")
            b_lineno = int(_vattr(bv, "lineno", 0) or 0)
            if b_file and b_lineno and os.path.isfile(b_file):
                try:
                    with open(b_file, "r", encoding="utf-8",
                              errors="replace") as _fh:
                        for _ in range(3):
                            _line = _fh.readline()
                            if not _line:
                                break
                            _stripped = _line.strip()
                            if not _stripped or _stripped.startswith("<?php"):
                                continue
                            if re.match(r"goto \w\+\s*\;", _stripped):
                                return True
                            break
                except OSError:
                    pass
            return False
        for cv in calls:
            cname = _vattr(self.graph.vs[cv], "name", "")
            if cname in self._TERMINATOR_FUNCS:
                # Fix 141b: the die/exit call must not itself be nested
                # under another conditional inside the guard body.
                if self._terminator_dominates_body(cv, branch_vid):
                    return True
            # one-level callee expansion: does control return past the
            # callee's end?  "Not" iff the callee's LAST top-level
            # statement is a bare die/exit call.
            for ue in self._edge_out(cv, "use"):
                # Bug A fix: wrap int index in Vertex — b15 trace showed
                # _vattr(int, "label") silently failing the FUNCTION check
                fv = self.graph.vs[ue.target]
                if _vattr(fv, "label") != NodeLabel.FUNCTION.value:
                    continue
                last_top_stmt = None
                top_stmts = []
                for oe in self._edge_out(fv, "own"):
                    top_stmts.append((int(_vattr(oe, "index", 0) or 0),
                                      oe.target))
                if not top_stmts:
                    continue
                top_stmts.sort()
                last_top_stmt = top_stmts[-1][1]
                lv = self.graph.vs[last_top_stmt]
                # bare exit/die call statement
                if (_vattr(lv, "label") == NodeLabel.OPERATOR.value
                        and _vattr(lv, "type", "") in _CALL_TYPES
                        and _vattr(lv, "name", "") in self._TERMINATOR_FUNCS):
                    # Fix 141b: the terminating CALL SITE must be
                    # unconditional in the guard body (not nested under
                    # another conditional).
                    if self._terminator_dominates_body(cv, branch_vid):
                        return True
                # return-statement wrapper: return exit(); (rare)
                if _vattr(lv, "label") == NodeLabel.RETURN.value:
                    for re_ in self.graph.es.select(
                            _source=last_top_stmt, label="ast"):
                        rv = self.graph.vs[re_.target]
                        if (_vattr(rv, "label") == NodeLabel.OPERATOR.value
                                and _vattr(rv, "name", "")
                                in self._TERMINATOR_FUNCS):
                            return True
        # Fix 27c: a plain `return;` inside the guarded body is just as
        # terminating as die/exit — control cannot fall through to any
        # later sink (phplist3 configure.php:9
        # `if (!isset($default_config[$id])) { ...; return; }`).
        # Walk the branch subtree for a RETURN node.
        stack2 = [branch_vid]
        seen2 = set()
        while stack2:
            sv = stack2.pop()
            if sv in seen2:
                continue
            seen2.add(sv)
            if self.graph.vs[sv].attributes().get("label") == \
                    NodeLabel.RETURN.value:
                # Fix 141b: return nested under another conditional only
                # terminates one path.
                if self._terminator_dominates_body(sv, branch_vid):
                    return True
                continue
            # Fix 42u: `continue` inside the guarded body terminates the
            # CURRENT LOOP ITERATION — for sinks later in the same loop
            # body the guard is just as absolute as die/exit (sgx-1.4.55
            # L93: `if (!is_array($src_item) || ... || !in_array(
            # $src_item['prop'], [...], true)) { continue; }` before the
            # L96 dynamic-dispatch sink).
            _sv_attrs = self.graph.vs[sv].attributes()
            if (_sv_attrs.get("label") == NodeLabel.OPERATOR.value
                    and _sv_attrs.get("type", "") == "continue"):
                # Fix 141b: continue nested under ANOTHER conditional
                # (pfSense gwlb.inc inner else-continue) terminates only
                # the sibling-fallthrough path — not the whole body.
                if self._terminator_dominates_body(sv, branch_vid):
                    return True
                continue
            for ee in self._edge_out(sv, "own"):
                stack2.append(ee.target)
            for ee in self._edge_out(sv, "ast"):
                stack2.append(ee.target)
        return False

    def _unconditional_terminate_before(self, sink_vid: int) -> bool:
        """Fix 21h-2: dead code after unconditional die/exit.

        True when, in the function (or file top-level scope) owning
        *sink_vid*, some top-level statement BEFORE the statement
        containing the sink unconditionally calls die()/exit() at its
        top level.  Execution can never reach the sink, so any taint
        verdict for it is vacuous (imcat userc.php: ``die();`` then
        ``print_r(@$_GET)`` etc.).
        Only BARE die/exit statements count — an exit inside an if-body
        is conditional and does NOT make later code unreachable.
        """
        sv = self.graph.vs[sink_vid]
        s_lineno = int(_vattr(sv, "lineno", 0) or 0)
        # owner: walk up via own AND ast edges (21a Bug B pattern)
        owner_vid = None
        cur = sink_vid
        for _ in range(30):
            up = None
            for e in self._edge_in(cur, "own"):
                up = e.source
                break
            if up is None:
                for e in self._edge_in(cur, "ast"):
                    up = e.source
                    break
            if up is None:
                break
            ulabel = _vattr(self.graph.vs[up], "label")
            if ulabel in (NodeLabel.FUNCTION.value, NodeLabel.FILE.value):
                owner_vid = up
                break
            cur = up
        if owner_vid is None:
            return False
        top_stmts = []
        for oe in self._edge_out(owner_vid, "own"):
            top_stmts.append((int(_vattr(oe, "index", 0) or 0), oe.target))
        if not top_stmts:
            return False
        top_stmts.sort()

        def _stmt_contains(vid: int, target: int) -> bool:
            stack = [vid]
            seen = set()
            while stack:
                w = stack.pop()
                if w in seen:
                    continue
                seen.add(w)
                if w == target:
                    return True
                for ee in self._edge_out(w, "own"):
                    stack.append(ee.target)
                for ee in self._edge_out(w, "ast"):
                    stack.append(ee.target)
            return False

        # which top-level statement contains the sink?  A sink sub-expression
        # can be owned by MORE than one top-level entry: the normalizer may
        # hoist an operand (e.g. the ``@`` unary_op of ``print_r(@$_GET)``)
        # as its own index=0 statement alongside the real call statement.
        # The real enclosing statement carries the LARGER own-index, so pick
        # the container with the max index, not the first match — otherwise
        # the truncated limit hides the die/exit that precedes the real
        # statement (imcat userc.php:9 FP survived exactly this way).
        sink_stmt_idx = None
        best_idx = -1
        for idx, (_i, stmt) in enumerate(top_stmts):
            if _stmt_contains(stmt, sink_vid) and _i > best_idx:
                best_idx = _i
                sink_stmt_idx = idx
        limit = sink_stmt_idx if sink_stmt_idx is not None else len(top_stmts)
        for idx in range(limit):
            lv = self.graph.vs[top_stmts[idx][1]]
            # bare terminator call as the statement itself.  Must have NO
            # ast parent: the normalizer hoists sub-expressions of
            # short-circuit guards (!defined(...) && die(...)) into their
            # own index=0 top-level entries, so a die/exit operand of
            # && would otherwise masquerade as a bare terminator
            # statement and kill every live sink after it (imcat
            # fields.php:24/25 TP regression).
            if (_vattr(lv, "label") == NodeLabel.OPERATOR.value
                    and _vattr(lv, "type", "") in _CALL_TYPES
                    and _vattr(lv, "name", "") in self._TERMINATOR_FUNCS
                    and not self.graph.es.select(
                        _target=lv.index, label="ast")):
                return True
            # return-statement wrapper: return exit(); (rare, still bare)
            if _vattr(lv, "label") == NodeLabel.RETURN.value:
                for re_ in self.graph.es.select(
                        _source=top_stmts[idx][1], label="ast"):
                    rv = self.graph.vs[re_.target]
                    if (_vattr(rv, "label") == NodeLabel.OPERATOR.value
                            and _vattr(rv, "name", "")
                            in self._TERMINATOR_FUNCS):
                        return True
        return False

    # -- Fix 21h-3: constructor property-write whitelist guard ---------------

    def _ctor_property_whitelist_guard(self, sink_vid: int) -> bool:
        """True when *sink_vid* reads ``$obj->prop`` where $obj was created
        with ``new C(...)``, and C's constructor assigns ``$this->prop``
        under a whitelist ternary/conjunction on a constructor parameter
        (``$this->end = array_key_exists($end, choices) ? $end : 'now';``).

        The whitelist constrains the stored value regardless of what the
        caller passed, so the property read cannot return attacker
        content (osTicket dashboard.inc.php:178 ``echo $report->end``).
        """
        sv = self.graph.vs[sink_vid]
        prop_vid = sink_vid
        if _vattr(sv, "type", "") not in ("field", "property"):
            return False
        obj_vid = None
        for me in self._edge_in(sink_vid, "member"):
            obj_vid = me.source
            break
        if obj_vid is None:
            return False
        prop_name = _vattr(self.graph.vs[prop_vid], "name", "")
        if not prop_name:
            return False
        obj_name = _vattr(self.graph.vs[obj_vid], "name", "")
        if not obj_name:
            return False
        # find the assign whose LHS is this object variable.
        # The dfg edge lands on the LHS identifier node (e.g. 23 '$report'),
        # not the assign operator itself — climb to the ast parent and
        # verify the identifier is the assign's LHS child.
        def _assign_of_lhs(lhs_vid: int):
            for pe in self._edge_in(lhs_vid, "ast"):
                parent = pe.source
                pv = self.graph.vs[parent]
                if (_vattr(pv, "label") == NodeLabel.OPERATOR.value
                        and _vattr(pv, "type", "") == "assign"):
                    # confirm lhs role
                    for le in self._edge_out(parent, "ast"):
                        if (_vattr(le, "role", "") == "lhs"
                                and le.target == lhs_vid):
                            return parent
            return None

        ctor_fn = None
        for de in self._edge_in(obj_vid, "dfg"):
            src = de.source
            svv = self.graph.vs[src]
            assign_vid = None
            if (_vattr(svv, "label") == NodeLabel.OPERATOR.value
                    and _vattr(svv, "type", "") == "assign"):
                assign_vid = src
            elif _vattr(svv, "label") == NodeLabel.IDENTIFIER.value:
                assign_vid = _assign_of_lhs(src)
            if assign_vid is None:
                continue
            src = assign_vid
            # RHS: new call with a linked ctor function
            for re_ in self._edge_out(src, "ast"):
                if _vattr(re_, "role", "") != "rhs":
                    continue
                rhs_v = self.graph.vs[re_.target]
                if (_vattr(rhs_v, "label") == NodeLabel.OPERATOR.value
                        and _vattr(rhs_v, "type", "") == "new"):
                    class_name = _vattr(rhs_v, "name", "")
                    for fe in self.graph.es.select(
                            _source=re_.target, label="use"):
                        fv = self.graph.vs[fe.target]
                        if _vattr(fv, "label") == NodeLabel.FUNCTION.value:
                            ctor_fn = fe.target
                            break
                    # Stub fallback: the use edge may land on an external
                    # stub (own_edges=0) when the class body lives in
                    # another file of the same graph.  Locate the real
                    # constructor by its qualified fullname
                    # '<Class>.__construct' (probe4: new OverviewReport
                    # → stub 1202, real ctor 293 in class.report.php).
                    if ctor_fn is not None and not any(
                            True for _ in self.graph.es.select(
                                _source=ctor_fn, label="own")):
                        ctor_fn = None
                    if ctor_fn is None and class_name:
                        want_fullname = f"{class_name.lstrip(chr(39)).rstrip(chr(39))}.__construct"
                        # Fix 170 (perf): exact-fullname function bucket from
                        # the Fix 63 index instead of walking every vertex.
                        for fvi in self._ffull.get(want_fullname, ()):
                            if any(True for _ in self._edge_out(fvi, "own")):
                                ctor_fn = fvi
                                break
            if ctor_fn is not None:
                break
        if ctor_fn is None:
            return False
        # walk ctor body: find `$this->prop = ...` assign
        for oe in self._edge_out(ctor_fn, "own"):
            stack = [oe.target]
            seen = set()
            while stack:
                w = stack.pop()
                if w in seen:
                    continue
                seen.add(w)
                wv = self.graph.vs[w]
                if (_vattr(wv, "label") == NodeLabel.OPERATOR.value
                        and _vattr(wv, "type", "") == "assign"):
                    lhs_name = None
                    rhs_vid = None
                    for ae in self._edge_out(w, "ast"):
                        if _vattr(ae, "role", "") == "lhs":
                            av = self.graph.vs[ae.target]
                            if _vattr(av, "type", "") in ("field", "property"):
                                lhs_name = _vattr(av, "name", "")
                        elif _vattr(ae, "role", "") == "rhs":
                            rhs_vid = ae.target
                    if lhs_name == prop_name and rhs_vid is not None:
                        if self._rhs_is_whitelist_ternary(rhs_vid):
                            return True
                        return False
                for ce in self._edge_out(w, "ast"):
                    stack.append(ce.target)
                for ce in self._edge_out(w, "own"):
                    stack.append(ce.target)
        return False

    def _rhs_is_whitelist_ternary(self, rhs_vid: int) -> bool:
        """Does this expression constrain its value to a whitelist?

        Accepted shape: an expression containing array_key_exists($p, <const
        array>) or in_array($p, <const array>) — the tested parameter can
        only contribute a whitelisted value (ternary true-branch echoes the
        parameter back, false-branch is a constant).
        """
        calls = []
        stack = [rhs_vid]
        seen = set()
        while stack:
            w = stack.pop()
            if w in seen:
                continue
            seen.add(w)
            wv = self.graph.vs[w]
            if (_vattr(wv, "label") == NodeLabel.OPERATOR.value
                    and _vattr(wv, "type", "") in _CALL_TYPES):
                calls.append(w)
            for ee in self._edge_out(w, "ast"):
                stack.append(ee.target)
        for cv in calls:
            cname = _vattr(self.graph.vs[cv], "name", "")
            if cname == "array_key_exists":
                args = [e.target for e in self.graph.es.select(
                    _source=cv, label="ast")
                    if _vattr(e, "role", "") == "arg"]
                if len(args) >= 2 and self._array_literal_is_const_whitelist(
                        args[1]):
                    return True
                # static prop as key set (self::$end_choices): class-static
                # arrays are fixed at load time, the request cannot alter
                # them — treat as whitelist (osTicket OverviewReport).
                if len(args) >= 2:
                    a1 = self.graph.vs[args[1]]
                    if (_vattr(a1, "type", "") == "static"
                            and "$" in _vattr(a1, "name", "")):
                        return True
            elif cname == "in_array":
                if self._array_literal_is_const_whitelist(cv):
                    return True
                args = [e.target for e in self.graph.es.select(
                    _source=cv, label="ast")
                    if _vattr(e, "role", "") == "arg"]
                if len(args) >= 2:
                    a1 = self.graph.vs[args[1]]
                    if (_vattr(a1, "type", "") == "static"
                            and "$" in _vattr(a1, "name", "")):
                        return True
        return False


    def _new_arg_constrained_by_ctor(self, arg_vid: int) -> bool:
        """arg_vid is an `arg` child of a `new C(...)` operator.  True when
        ctor param i (matching this arg position) is only stored into
        $this-><prop> through a whitelist ternary (Fix 21h-3b)."""
        new_vid = None
        arg_idx = None
        for pe in self._edge_in(arg_vid, "ast"):
            parent = pe.source
            if _vattr(self.graph.vs[parent], "type", "") != "new":
                continue
            new_vid = parent
            arg_idx = _vattr(pe, "arg_index", None)
            break
        if new_vid is None:
            return False
        # locate ctor function node (reuse the stub-fallback lookup pattern)
        class_name = _vattr(self.graph.vs[new_vid], "name", "")
        if not class_name:
            return False
        ctor_fn = None
        want_fullname = f"{class_name.strip(chr(39)).strip(chr(34))}.__construct"
        # Fix 170 (perf): exact-fullname function bucket from the Fix 63
        # index instead of walking every vertex per call.
        for fvi in self._ffull.get(want_fullname, ()):
            if any(True for _ in self._edge_out(fvi, "own")):
                ctor_fn = fvi
                break
        if ctor_fn is None:
            return False
        # param i of the ctor
        params = []
        for oe in self._edge_out(ctor_fn, "own"):
            pv_ = self.graph.vs[oe.target]
            if _vattr(pv_, "label", "") == NodeLabel.PARAMETER.value:
                params.append(oe.target)
        try:
            arg_idx = int(arg_idx)
        except (TypeError, ValueError):
            return False
        if arg_idx < 0 or arg_idx >= len(params):
            return False
        param_vid = params[arg_idx]
        # does the ctor store THIS param through a whitelist ternary?
        # walk the ctor body: find assigns whose RHS ternary contains a dfg
        # edge from param_vid and passes _rhs_is_whitelist_ternary.
        for oe in self._edge_out(ctor_fn, "own"):
            stack = [oe.target]
            seen = set()
            while stack:
                w = stack.pop()
                if w in seen:
                    continue
                seen.add(w)
                wv = self.graph.vs[w]
                if (_vattr(wv, "label") == NodeLabel.OPERATOR.value
                        and _vattr(wv, "type", "") == "assign"):
                    rhs_vid = None
                    for ae in self._edge_out(w, "ast"):
                        if _vattr(ae, "role", "") == "rhs":
                            rhs_vid = ae.target
                    if rhs_vid is not None:
                        # any dfg edge from the param into the rhs subtree?
                        stack2 = [rhs_vid]
                        seen2 = set()
                        hits_param = False
                        while stack2:
                            w2 = stack2.pop()
                            if w2 in seen2:
                                continue
                            seen2.add(w2)
                            if w2 == param_vid:
                                hits_param = True
                                break
                            for e2 in self.graph.es.select(
                                    _target=w2, label="dfg"):
                                stack2.append(e2.source)
                            for e2 in self.graph.es.select(
                                    _source=w2, label="ast"):
                                stack2.append(e2.target)
                        if hits_param and self._rhs_is_whitelist_ternary(
                                rhs_vid):
                            return True
                for ce in self._edge_out(w, "ast"):
                    stack.append(ce.target)
        return False

    def _precompute_f23_relevant(self) -> set:
        """Fix 48q helper: one-time reverse marking of every vid from which
        _fixed_host_url_guard could possibly find a curl_setopt owner —
        the curl_setopt calls themselves, their ast argument children, and
        the 5-level dfg neighborhood around each (mirroring the guard's own
        ast-parent + bidirectional-dfg walk).  Entries outside this set can
        never satisfy the guard."""
        rel: set = set()
        setopts = [v.index for v in self.graph.vs
                   if _vattr(v, "type", "") == "call"
                   and str(_vattr(v, "name", "")).lower() == "curl_setopt"]
        for c in setopts:
            rel.add(c)
            for e in self._edge_out(c, "ast"):  # Fix 170 (perf)
                rel.add(e.target)
        frontier = list(rel)
        for _ in range(5):
            nxt = []
            for u in frontier:
                for e in self._edge_in(u, "dfg"):  # Fix 170 (perf)
                    if e.source not in rel:
                        rel.add(e.source); nxt.append(e.source)
                for e in self._edge_out(u, "dfg"):  # Fix 170 (perf)
                    if e.target not in rel:
                        rel.add(e.target); nxt.append(e.target)
            if not nxt:
                break
            frontier = nxt
        return rel

    def _fixed_host_url_guard(self, sink_vid: int) -> bool:
        """Fix 23 helper: sink is curl_setopt($ch, CURLOPT_URL, $url) and
        $url's defining assign is a concat whose leftmost ast child is a
        const scalar matching  scheme://host  (host chars inside the same
        literal).  Verified graph shape (probe /tmp/t_curl):
        call curl_setopt --ast/arg--> const 'CURLOPT_URL', var '$url';
        assign('$url') --ast--> binary_op '.' --> [const 'http://...', var].
        """
        sv = self.graph.vs[sink_vid]
        setopt_vid = sink_vid
        if (_vattr(sv, "type", "") != "call"
                or _vattr(sv, "name", "") != "curl_setopt"):
            # scanner may enter pb at a sensitive-call ARGUMENT: the $url of
            # CURLOPT_URL (ast parent is the curl_setopt call) or the $ch
            # handle of curl_exec (the curl_setopt reaches $ch via dfg).
            # Search: ast parent first, then dfg-feeder variables' ast
            # parents, depth 2.
            entry_file = _vattr(sv, "file_path", "") or _vattr(
                sv, "path", "")

            def _owning_setopt(vid):
                for e in self._edge_in(vid, "ast"):
                    pv = self.graph.vs[e.source]
                    if (_vattr(pv, "type", "") == "call"
                            and _vattr(pv, "name", "") == "curl_setopt"):
                        # scope to the entry's file: cross-file same-name
                        # dfg edges (global name matching) otherwise let
                        # the walk land on unrelated curl_setopt calls in
                        # other files whose $url has no pinned host.
                        pf = _vattr(pv, "file_path", "") or _vattr(
                            pv, "path", "")
                        if not entry_file or pf == entry_file:
                            return e.source
                return None
            parent = _owning_setopt(sink_vid)
            if parent is None:
                # walk BOTH dfg directions from the entry: toward taint
                # sources (dfg in-edges) and toward the sink (dfg out-edges,
                # e.g. entry=$query feeding $url feeding curl_setopt).
                seen = {sink_vid}
                frontier = [sink_vid]
                for _depth in range(5):
                    nxt = []
                    for u in frontier:
                        cand = [e.source for e in self.graph.es.select(
                                    _target=u, label="dfg")]
                        cand += [e.target for e in self.graph.es.select(
                                     _source=u, label="dfg")]
                        for src in cand:
                            if src in seen:
                                continue
                            seen.add(src)
                            parent = _owning_setopt(src)
                            if parent is not None:
                                break
                            nxt.append(src)
                        if parent is not None:
                            break
                    if parent is not None:
                        break
                    frontier = nxt
            if parent is None:
                return False
            setopt_vid = parent
        args = [e.target for e in self.graph.es.select(
            _source=setopt_vid, label="ast")
            if _vattr(e, "role", "") == "arg"]
        if len(args) < 3:
            return False
        opt = self.graph.vs[args[1]]
        # phply renders class constants as type 'constant' (not 'const')
        if (_vattr(opt, "type", "") not in ("const", "constant")
                or _vattr(opt, "name", "") != "CURLOPT_URL"):
            return False
        urlv = self.graph.vs[args[2]]
        if _vattr(urlv, "label", "") != NodeLabel.IDENTIFIER.value:
            return False
        url_name = _vattr(urlv, "name", "")
        if not url_name:
            return False
        # find the assign that defines $url (same file as the curl_setopt
        # call, before it — global name matching otherwise picks same-name
        # assigns from unrelated files)
        setopt_file = _vattr(self.graph.vs[setopt_vid], "file_path", "") \
            or _vattr(self.graph.vs[setopt_vid], "path", "")
        setopt_line = int(_vattr(self.graph.vs[setopt_vid], "lineno", 0)
                          or 0)
        # Fix 170 (perf): candidate assigns from the one-shot (type, name)
        # index; the file/line filters below are unchanged.  ast kids via the
        # label adjacency index instead of an edge-table scan per candidate.
        for vi in self._type_name_index().get(("assign", url_name), ()):
            v = self.graph.vs[vi]
            vf = _vattr(v, "file_path", "") or _vattr(v, "path", "")
            vln = int(_vattr(v, "lineno", 0) or 0)
            if setopt_file and vf != setopt_file:
                continue
            if setopt_line and vln and vln > setopt_line:
                continue
            kids = [e.target for e in self._edge_out(vi, "ast")]
            rhs = None
            for k in kids:
                if _vattr(self.graph.vs[k], "label", "") !=                             NodeLabel.IDENTIFIER.value:
                    rhs = k
                    break
            if rhs is None:
                continue
            rv = self.graph.vs[rhs]
            if _vattr(rv, "type", "") != "binary_op":
                continue
            # leftmost ast child of the concat (earliest ast edge =
            # leftmost operand in phply insertion order)
            subs = sorted(((e.index, e.target) for e in
                           self._edge_out(rhs, "ast")))
            if not subs:
                continue
            left = self.graph.vs[subs[0][1]]
            if _vattr(left, "type", "") not in ("const", "constant",
                                                "string"):
                continue
            # const node names carry their PHP quotes ('...' or "...")
            lit = (_vattr(left, "name", "") or "").strip("'\u0022")
            if re.match(
                    r"^[a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s<>()"
                    u"\u005c\u005c]+", lit):
                return True
        return False

    @staticmethod
    def _relative_location_query_prefix(literal: str) -> bool:
        """仅匹配以本地相对路径和查询分隔符开头的固定 Location 字符串。"""
        # PHP 图中的字符串节点保留外层引号。第一个路径段必须已完整落入
        # 常量，禁止双斜线、反斜线、协议、插值或仅有 Location 头部。
        if len(literal) < 2 or literal[0] not in ('"', "'") or literal[-1] != literal[0]:
            return False
        return bool(re.match(
            r"^location:[ \t]*/?[a-z0-9_-][a-z0-9_.-]*(?:/[a-z0-9_.-]+)*\?",
            literal[1:-1], re.I | re.ASCII))

    def _fixed_host_location_guard(self, header_vid: int, *, allow_relative=False) -> bool:
        """Fix 23 extension: header('Location: http://host/...') where the
        scheme://host lives inside the same string literal as the
        'Location:' prefix — the redirect target host is pinned by the
        literal, only the query/path can carry taint, so this is not an
        open redirect.  Handles three arg0 shapes: const with full URL,
        concat whose leftmost const child carries 'Location: scheme://host',
        and an identifier whose defining assign's concat does the same."""
        hv = self.graph.vs[header_vid]
        if _vattr(hv, "type", "") != "call" or \
                _vattr(hv, "name", "") != "header":
            return False
        args = [e.target for e in self.graph.es.select(
            _source=header_vid, label="ast")
            if _vattr(e, "role", "") == "arg"]
        if not args:
            return False
        a0 = self.graph.vs[args[0]]

        def _lit_pinned(lit: str) -> bool:
            m = re.match(r"^[\s]*[Ll]ocation[\s]*:[\s]*"
                         r"([a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s<>()"
                         u"\u005c\u005c]+)", lit)
            return bool(m)

        if _vattr(a0, "label", "") == NodeLabel.CONST.value:
            return _lit_pinned(_vattr(a0, "name", "") or "")
        if _vattr(a0, "type", "") == "binary_op":
            if allow_relative and self.language == "php":
                # 多段拼接和插值会嵌套成左结合的点运算。只看最左字符串，
                # 完整站内路径和问号必须同在该字面量中。
                prefix = a0
                while (_vattr(prefix, "type", "") == "binary_op"
                       and _vattr(prefix, "name", "") == "."):
                    lefts = [e.target for e in self._edge_out(prefix.index, "ast")
                             if _vattr(e, "role", "") == "left"]
                    if len(lefts) != 1:
                        break
                    prefix = self.graph.vs[lefts[0]]
                if (_vattr(prefix, "label", "") == NodeLabel.CONST.value
                        and _vattr(prefix, "type", "") == "string"
                        and self._relative_location_query_prefix(_vattr(prefix, "name", "") or "")):
                    return True
            subs = sorted(((e.index, e.target) for e in
                           self.graph.es.select(
                               _source=args[0], label="ast")))
            if subs:
                left = self.graph.vs[subs[0][1]]
                if _vattr(left, "label", "") == NodeLabel.CONST.value:
                    literal = _vattr(left, "name", "") or ""
                    return _lit_pinned(literal)
        if _vattr(a0, "label", "") == NodeLabel.IDENTIFIER.value:
            url_name = _vattr(a0, "name", "")
            hfile = _vattr(hv, "file_path", "") or _vattr(hv, "path", "")
            hline = int(_vattr(hv, "lineno", 0) or 0)
            # Fix 170 (perf): candidate assigns from the one-shot (type, name)
            # index; the file/line filters below are unchanged.
            for vi in self._type_name_index().get(("assign", url_name), ()):
                v = self.graph.vs[vi]
                vf = _vattr(v, "file_path", "") or _vattr(v, "path", "")
                vln = int(_vattr(v, "lineno", 0) or 0)
                if hfile and vf != hfile:
                    continue
                if hline and vln and vln > hline:
                    continue
                kids = [e.target for e in self._edge_out(vi, "ast")]
                rhs = None
                for k in kids:
                    if _vattr(self.graph.vs[k], "label", "") != \
                            NodeLabel.IDENTIFIER.value:
                        rhs = k
                        break
                if rhs is None:
                    continue
                rv = self.graph.vs[rhs]
                if _vattr(rv, "type", "") != "binary_op":
                    continue
                subs = sorted(((e.index, e.target) for e in
                               self._edge_out(rhs, "ast")))
                if not subs:
                    continue
                left = self.graph.vs[subs[0][1]]
                if _vattr(left, "label", "") == NodeLabel.CONST.value:
                    if _lit_pinned(_vattr(left, "name", "") or ""):
                        return True
        return False

    def _isset_dim_literal_whitelist(self, call_vid: int,
                                     var_name: str) -> bool:
        """Fix 22a helper: is this isset() call of the form
        isset($some_array[$var]) where $some_array is assigned an array
        literal somewhere in the graph?  Graph shape (verified on
        phplist3 configure.php): isset call --ast/arg--> identifier
        base ('$default_config') --member--> property dim ('$id').
        The base's literal-ness is checked by finding an
        operator/assign named '$base' whose ast rhs is a call to
        'array' (phply renders array literals as array() calls)."""
        args = [e.target for e in self.graph.es.select(
            _source=call_vid, label="ast")
            if _vattr(e, "role", "") == "arg"]
        if not args:
            return False
        base_vid = args[0]
        bv = self.graph.vs[base_vid]
        if _vattr(bv, "label", "") != NodeLabel.IDENTIFIER.value:
            return False
        base_name = _vattr(bv, "name", "")
        if not base_name:
            return False
        # dim must reference var_name (member edge from base)
        dim_ok = False
        for me in self._edge_out(base_vid, "member"):
            dv = self.graph.vs[me.target]
            dname = _vattr(dv, "name", "")
            if dname in (var_name, var_name.lstrip("$"),
                         "$" + var_name.lstrip("$")):
                dim_ok = True
                break
        if not dim_ok:
            return False
        # base must be assigned an array literal somewhere
        # Fix 170 (perf): same-name assigns from the one-shot (type, name) index
        for v in (self.graph.vs[_vi] for _vi in self._type_name_index().get(("assign", base_name), ())):
            av = v.attributes()
            for ae in self._edge_out(v.index, "ast"):
                if _vattr(ae, "role", "") != "rhs":
                    continue
                rv = self.graph.vs[ae.target]
                if (_vattr(rv, "type", "") == "call"
                        and _vattr(rv, "name", "") == "array"):
                    return True
        return False

    def _negated_whitelist_guard_before(self, sink_vid: int,
                                        var_name: str,
                                        sink_lineno: int | None = None) -> bool:
        """Fix 21a: CouchCMS whitelist pattern.

        In the function owning *sink_vid*, an if-branch BEFORE the sink
        lineno has condition ``!pred($var)`` where pred is either
        ``in_array`` with a constant whitelist (Fix 21-1 keeps the literal
        in the graph) or a user predicate with a 'safe' summary (Fix 20a
        infrastructure), and the guarded body provably terminates.

        Reaching the sink therefore proves pred($var) == TRUE — the
        variable is whitelist-constrained, so taint from ``$var`` is not
        attacker-controlled content at the sink.
        *sink_lineno* overrides the sink position for the branch-order
        test (the post-check probes path nodes created BEFORE the guard —
        e.g. `$in` at L31 guarded at L35, sink at L43 — where the guard
        must be ordered against the real sink, not the probe node).
        """
        sv = self.graph.vs[sink_vid]
        s_file = _vattr(sv, "file_path", "") or _vattr(sv, "path", "")
        if not s_file:
            return False
        if sink_lineno is not None:
            s_lineno = int(sink_lineno)
        else:
            s_lineno = int(_vattr(sv, "lineno", 0) or 0)

        # the function owning the sink — guards must live in the same one.
        # Walk up via own AND ast edges (identifier/operand nodes have no
        # own parent; Bug A fix — b15/b16 probes).
        owner_fn = None
        cur = sink_vid
        for _ in range(30):
            up = None
            for e in self._edge_in(cur, "own"):
                up = e.source
                break
            if up is None:
                for e in self._edge_in(cur, "ast"):
                    up = e.source
                    break
            if up is None:
                break
            if _vattr(self.graph.vs[up], "label") == NodeLabel.FUNCTION.value:
                owner_fn = up
                break
            if _vattr(self.graph.vs[up], "label") == NodeLabel.FILE.value:
                # Bug E fix: top-level script scope (getsimple api.php) —
                # the file itself is the enclosing "function"; branch
                # lookup below is already file-scoped.
                owner_fn = up
                break
            cur = up
        if owner_fn is None:
            return False

        branch_list = self._nfile_lineno.get(
            (NodeLabel.BRANCH.value, s_file), [])
        # Fix 52w: same-file sibling METHODS share the file-level branch
        # list — a guard on a same-named parameter of ANOTHER method
        # (fileToBase64's $filePath killed by L380 !file_exists in a
        # sibling method) must not protect this sink.  Restrict to
        # branches inside the sink's owner function subtree.
        if owner_fn is not None and _vattr(
                self.graph.vs[owner_fn], "label", "") == NodeLabel.FUNCTION.value:
            _fn_branches = set()
            _stk = [owner_fn]
            while _stk:
                _x = _stk.pop()
                for _be in self._edge_out(_x, "own"):
                    if _be.target not in _fn_branches:
                        _fn_branches.add(_be.target)
                        _stk.append(_be.target)
            branch_list = [(l, v) for (l, v) in branch_list
                           if v in _fn_branches]
        for b_lineno, bvid in branch_list:
            if b_lineno >= s_lineno:
                break  # guards must run BEFORE the sink
            bv = self.graph.vs[bvid]
            if _vattr(bv, "type", "") != "if":
                continue
            cond_vid = self._get_condition_root(bvid)
            if cond_vid is None:
                continue
            # Expect unary '!' wrapping a call — OR a disjunction of
            # negated predicates (`!pred($x) or !pred2($x)`, izend
            # fileupload.php:58).  With `or`, reaching the sink proves
            # EVERY operand predicate true (any false operand would have
            # terminated), so each operand must independently qualify.
            cv = self.graph.vs[cond_vid]
            _pred_calls = []
            if (_vattr(cv, "label") == NodeLabel.OPERATOR.value
                    and _vattr(cv, "type", "") == "binary_op"
                    and _vattr(cv, "name", "") in ("or", "||")):
                for _oe in self._edge_out(cond_vid, "ast"):
                    # Fix 52v: phply renders || operands as left/right
                    # (bit-pi ImageHelperTool L488) — accept both roles.
                    if _vattr(_oe, "role", "") in ("operand", "left", "right"):
                        _ov = self.graph.vs[_oe.target]
                        if (_vattr(_ov, "label") == NodeLabel.OPERATOR.value
                                and _vattr(_ov, "type", "") == "unary_op"):
                            for _ie in self.graph.es.select(
                                    _source=_oe.target, label="ast"):
                                if _vattr(_ie, "role", "") == "operand":
                                    _pred_calls.append(_ie.target)
                                    break
            if not _pred_calls:
                if (_vattr(cv, "label") != NodeLabel.OPERATOR.value
                        or _vattr(cv, "type", "") != "unary_op"):
                    continue
                for ce in self._edge_out(cond_vid, "ast"):
                    if _vattr(ce, "role", "") == "operand":
                        _pred_calls.append(ce.target)
                        break
            if not _pred_calls:
                continue
            # Fix 27: iterate every negated predicate — with `or`, EACH
            # operand must independently qualify, so ANY failing predicate
            # disqualifies the whole branch.  (This block previously
            # referenced an undefined `call_vid` — NameError on every
            # single-predicate guard, so the whitelist guard never fired.)
            # Fix 42u: existence/type predicates (isset/is_array/is_scalar/
            # is_string/...) referencing var_name are NEUTRAL in an or-chain:
            # they impose no value constraint themselves, but reaching the
            # sink past them (each false operand would have terminated)
            # does not weaken the in_array/whitelist operand's constraint.
            # A branch qualifies when at least one operand is a CONSTRAINT
            # predicate and none is a disqualifying unknown predicate.
            _branch_pred_ok = False
            _has_constraint = False
            for call_vid in _pred_calls:
                _pv = self._pred_qualifies_state(call_vid, var_name, bvid)
                if _pv == "constraint":
                    _has_constraint = True
                elif _pv == "neutral":
                    continue
                else:  # "disqualify"
                    _branch_pred_ok = False
                    break
            else:
                _branch_pred_ok = _has_constraint
            if not _branch_pred_ok:
                continue
            return True
        return False

    _URLENCODE_FUNCS = frozenset({"urlencode", "rawurlencode"})

    def _defining_assign_of(self, var_vid: int) -> int | None:
        """Nearest own-subtree assign writing this variable name BEFORE
        the variable's use line (def-chain head)."""
        sv = self.graph.vs[var_vid]
        v_name = _vattr(sv, "name", "")
        v_file = _vattr(sv, "file_path", "") or _vattr(sv, "path", "")
        v_line = int(_vattr(sv, "lineno", 0) or 0)
        if not v_name or not v_file:
            return None
        best = None
        best_ln = -1
        # Fix 170 (perf): same-name assigns from the one-shot (type, name) index
        for ve in (self.graph.vs[_vi] for _vi in self._type_name_index().get(("assign", v_name), ())):
            ve_file = _vattr(ve, "file_path", "") or _vattr(ve, "path", "")
            ve_line = int(_vattr(ve, "lineno", 0) or 0)
            if ve_file == v_file and 0 < ve_line < v_line and ve_line > best_ln:
                best = ve.index
                best_ln = ve_line
        return best

    def _subtree_has_superglobal(self, vid: int, depth: int = 0) -> bool:
        if depth > 12:
            return False
        v = self.graph.vs[vid]
        nm = _vattr(v, "name", "") or ""
        if nm.startswith("$_"):
            return True
        for e in self._edge_out(vid, "ast"):
            if self._subtree_has_superglobal(e.target, depth + 1):
                return True
        return False

    def _urlencoded_output_guard(self, sink_vid: int, r1) -> str | None:
        """Fix 28: every tainted operand of the echo output is wrapped in
        urlencode — the value charset cannot break out of an HTML
        attribute (no quote/angle/space chars), so this is not XSS."""
        # Fix 43k-3: memoize on (sink_vid, path head) — the guard's result
        # depends only on the graph and those inputs.
        _pkey = tuple((r1.path or [])[:6]) if r1 is not None else ()
        _ck = ("_uog", sink_vid, _pkey)
        if _ck in self._decision_cache:
            return self._decision_cache[_ck]
        _r = self._urlencoded_output_guard_uncached(sink_vid, r1)
        self._decision_cache[_ck] = _r
        return _r

    def _urlencoded_output_guard_uncached(self, sink_vid: int, r1) -> str | None:
        # find the defining assign of the sink variable itself (or of any
        # def-chain variable in the reported path) whose RHS fully
        # encodes the superglobal-derived operands.
        sv = self.graph.vs[sink_vid]
        s_file = _vattr(sv, "file_path", "") or _vattr(sv, "path", "")
        s_line = int(_vattr(sv, "lineno", 0) or 0)
        candidates = [sink_vid]
        for pv in list(r1.path or [])[:6]:
            try:
                candidates.append(pv if isinstance(pv, int) else int(pv))
            except (TypeError, ValueError):
                continue
        seen_vars = set()
        for cv in candidates:
            try:
                cvs = self.graph.vs[cv]
            except Exception:
                continue
            # Fix 28 (revised 2): evaluate ALL same-file definitions of
            # the variable before the use -- the value may come from any
            # branch (osticket $url is defined at both L7 urlencode form
            # and L27 const form), so every definition must be safe.
            v_name = _vattr(cvs, "name", "")
            if not v_name or v_name in seen_vars:
                continue
            seen_vars.add(v_name)
            all_defs_ok = None  # None = no definitions found
            any_encoded = False
            # Fix 53-perf: full-graph scan (`for ve in self.graph.vs`) ran
            # per candidate variable per guard call — osticket (370k nodes)
            # burned minutes here on repeated linear scans.  Use the
            # existing _nname index: assign operators are labeled
            # "operator" with name = assigned variable name.
            _cand_vids = self._nname.get(("operator", v_name), [])
            for ve_vid in _cand_vids:
                ve = self.graph.vs[ve_vid]
                if (_vattr(ve, "type", "") != "assign"):
                    continue
                ve_file = _vattr(ve, "file_path", "") or _vattr(ve, "path", "")
                ve_line = int(_vattr(ve, "lineno", 0) or 0)
                if ve_file != s_file or not (0 < ve_line < s_line):
                    continue
                dav = ve
                da = ve.index
                # RHS = ast children that are not the LHS variable
                rhs_vids = [e.target for e in self.graph.es.select(
                    _source=da, label="ast")
                    if _vattr(self.graph.vs[e.target], "name", "")
                    != v_name]
                # Fix 28 (revised): the RHS tree must contain at least one
                # urlencode call AND no bare non-const leaf outside one --
                # the PHP graph keeps member-access BASE nodes (($_REQUEST))
                # out of the ast subtree (21h-3d probe), so "no superglobal
                # in tree" proves nothing; leaf-level accounting is what
                # works on both the encoded and the unencoded shape.
                saw_encoded = any(self._rhs_tree_has_urlencode(rv)
                                  for rv in rhs_vids)
                leaves_ok = all(self._rhs_leaves_all_encoded(rv)
                                for rv in rhs_vids)
                if all_defs_ok is None:
                    all_defs_ok = bool(rhs_vids) and leaves_ok
                else:
                    all_defs_ok = all_defs_ok and (
                        bool(rhs_vids) and leaves_ok)
                any_encoded = any_encoded or saw_encoded
            if not all_defs_ok or not any_encoded:
                continue
            return ("urlencoded output: tainted operand wrapped in "
                    "urlencode before echo (charset cannot escape "
                    "HTML attribute context)")
        return None

    def _rhs_tree_has_urlencode(self, vid: int, depth: int = 0) -> bool:
        if depth > 14:
            return False
        v = self.graph.vs[vid]
        if (_vattr(v, "type", "") in _CALL_TYPES
                and (_vattr(v, "name", "") or "")
                in self._URLENCODE_FUNCS):
            return True
        return any(self._rhs_tree_has_urlencode(e.target, depth + 1)
                   for e in self._edge_out(vid, "ast"))

    def _rhs_leaves_all_encoded(self, vid: int, in_enc: bool = False,
                                depth: int = 0) -> bool:
        """Every non-const ast leaf must sit inside a urlencode call."""
        if depth > 14:
            return False
        v = self.graph.vs[vid]
        if _vattr(v, "label") == NodeLabel.CONST.value:
            return True
        v_type = _vattr(v, "type", "")
        v_name = _vattr(v, "name", "") or ""
        if v_type in _CALL_TYPES and v_name in self._URLENCODE_FUNCS:
            return True
        kids = [e.target for e in self.graph.es.select(
            _source=vid, label="ast")]
        if not kids:
            return in_enc
        # function-name identifiers of plain calls are graph artifacts,
        # not data leaves (probe: urlencode node's ast kids include an
        # identifier named 'urlencode')
        kids = [k for k in kids if not (
            _vattr(self.graph.vs[k], "type", "") == "identifier"
            and _vattr(self.graph.vs[k], "name", "") == v_name
            and v_type in _CALL_TYPES)]
        return all(self._rhs_leaves_all_encoded(k, in_enc, depth + 1)
                   for k in kids)


    def _pred_qualifies(self, call_vid: int, var_name: str,
                        bvid: int) -> bool:
        """Fix 27 helper (extracted from _negated_whitelist_guard_before):
        does ONE negated predicate `!pred(...)` qualify as a value
        constraint on var_name whose guarded branch bvid terminates?"""
        return self._pred_qualifies_state(call_vid, var_name, bvid) == "constraint"

    # Fix 42u: existence/type-check predicates that reference var_name.
    # In a disjunction guard (each false operand terminates), reaching
    # the sink proves every operand TRUE — an existence/type predicate
    # being TRUE constrains shape, not content: NEUTRAL (no value
    # constraint contributed, but no reason to distrust sibling
    # whitelist operands either).
    _NEUTRAL_GUARD_PREDS = frozenset({
        "isset", "empty", "is_null", "array_key_exists", "property_exists",
        "is_array", "is_scalar", "is_string", "is_int", "is_integer",
        "is_numeric", "is_float", "is_double", "is_bool", "is_callable",
        "is_object", "is_iterable", "is_countable", "is_long",
    })

    def _pred_qualifies_state(self, call_vid: int, var_name: str,
                              bvid: int) -> str:
        """Fix 42u tri-state variant of _pred_qualifies:
        'constraint' — the predicate pins var_name's value/content,
        'neutral'    — shape/existence check on var_name (no content claim),
        'disqualify' — unknown predicate; the guard proves nothing safe."""
        _ck = ("_pqs", call_vid, var_name, bvid)
        _hit = self._decision_cache.get(_ck, None)
        if _hit is not None:
            return _hit
        _r = self._pred_qualifies_state_uncached(call_vid, var_name, bvid)
        self._decision_cache[_ck] = _r
        return _r

    def _pred_qualifies_state_uncached(self, call_vid: int, var_name: str,
                                       bvid: int) -> str:
        callee = _vattr(self.graph.vs[call_vid], "name", "")
        # neutral predicates must actually reference var_name to be
        # relevant; a neutral check on an unrelated variable neither
        # constrains nor weakens var_name's guard chain
        _refs_var = False
        _nargs = [e.target for e in self.graph.es.select(
            _source=call_vid, label="ast")
            if _vattr(e, "role", "") == "arg"]
        if _nargs and any(self._subtree_contains_name(a, var_name, depth=0,
                                                        follow_dfg=False)
                          for a in _nargs):
            _refs_var = True
        if callee in self._NEUTRAL_GUARD_PREDS:
            return "neutral" if _refs_var else "disqualify"
        # NOTE: in_array is listed in _EXISTENCE_CHECK_FUNCS ("membership
        # only — content unchanged"), but HERE membership in a constant
        # whitelist IS the value constraint this guard encodes.  Accept
        # it explicitly BEFORE the existence-check exclusion.
        if callee == "in_array":
            if not self._array_literal_is_const_whitelist(call_vid):
                return "disqualify"
        elif callee in _EXISTENCE_CHECK_FUNCS:
            # isset/empty etc. only prove existence, not value
            # constraint — excluding them here mirrors the 20a
            # predicate-guard exclusion (@4738).
            # Fix 22a: EXCEPT isset($LITERAL_ARRAY[$var]) — when the
            # probed argument is an array-dim whose base variable is
            # assigned an array literal, isset IS a key-whitelist
            # constraint.
            if (callee == "isset"
                    and self._isset_dim_literal_whitelist(
                        call_vid, var_name)
                    and self._branch_body_always_terminates(bvid)):
                return "constraint"
            return "disqualify"
        elif not (callee and self._is_safe_function_call(call_vid)):
            return "disqualify"
        # arg0 must reference var_name
        args = [e.target for e in self.graph.es.select(
            _source=call_vid, label="ast")
            if _vattr(e, "role", "") == "arg"]
        if not args:
            return False
        if not self._subtree_contains_name(args[0], var_name, depth=0,
                                              follow_dfg=False):
            # Bug D fix: `$in->method` guards use the PROPERTY name
            # ('method') as arg0, while the path carries '$in'.  Accept
            # when arg0 is a property whose member-parent is var_name.
            prop_ok = False
            a0 = self.graph.vs[args[0]]
            if (_vattr(a0, "type", "") == "property"):
                for me in self._edge_in(args[0], "member"):
                    if _vattr(self.graph.vs[me.source], "name", "") == var_name:
                        prop_ok = True
                        break
            if not prop_ok:
                # Fix 27b: INDIRECT constraint — the predicate binds a
                # derivative of var_name, e.g. phpcms search
                #   $urm_md5 = md5($url); if (!in_array($urm_md5,$wl)) exit;
                # md5 is a one-way function with a unique preimage, so
                # membership of md5($url) in a constant whitelist pins $url
                # to a single value.
                # Fix 104 (CVE-2026-126483): the old acceptance — ANY
                # same-named assign anywhere in the graph whose RHS merely
                # REACHED var_name through dfg edges — was data-flow in the
                # wrong direction. openemr ippf_statistics.php:
                # `$patient_id = $row['pid']` with $row from
                # sqlFetchArray(sqlStatement($query)) made
                # `!hadRecentAbService($patient_id)` a "whitelist guard on
                # $query", silently killing every sqlStatement chain in the
                # file. A derivative only pins var_name when it is a ONE-WAY
                # DIGEST CALL whose direct argument subtree (no dfg) holds
                # var_name, assigned in the same file BEFORE the guard.
                indir = False
                a0_name = _vattr(a0, "name", "")
                b_line = int(_vattr(self.graph.vs[bvid], "lineno", 0) or 0)
                b_file = (_vattr(self.graph.vs[bvid], "file_path", "")
                          or _vattr(self.graph.vs[bvid], "path", ""))
                if a0_name and b_file:
                    # Fix 170 (perf): same-file same-name assigns before the
                    # guard line come from the one-shot (type, name) index
                    # instead of a whole-graph walk; ast kids via the label
                    # adjacency index.  Predicate unchanged.
                    for vei in self._type_name_index().get(("assign", a0_name), ()):
                        ve = self.graph.vs[vei]
                        if (0 < int(_vattr(ve, "lineno", 0) or 0) < b_line
                                and (_vattr(ve, "file_path", "")
                                     or _vattr(ve, "path", "")) == b_file):
                            for ke in self._edge_out(vei, "ast"):
                                if (_vattr(ke, "role", "") == "rhs"
                                        and self._is_one_way_digest_of(
                                            ke.target, var_name)):
                                    indir = True
                                    break
                        if indir:
                            break
                if not indir:
                    return "disqualify"
            else:
                pass
        # whitelist form needs a constant array; user predicates don't
        if callee == "in_array":
            if not self._array_literal_is_const_whitelist(call_vid):
                return "disqualify"
        # guarded body must provably terminate (else fall-through is
        # NOT proven pred()==true)
        if not self._branch_body_always_terminates(bvid):
            return "disqualify"
        return "constraint"

    # Fix 104: one-way digest builtins — deterministic with unique
    # preimage per output value, so whitelist membership of the digest
    # pins var_name. crc32 (collisions) and password_hash (random salt:
    # same input → different outputs) are deliberately excluded.
    _ONE_WAY_DIGEST_FUNCS = frozenset(
        {"md5", "sha1", "sha256", "hash", "hash_hmac", "hash_pbkdf2"})

    def _is_one_way_digest_of(self, expr_vid: int, var_name: str) -> bool:
        """Fix 104 helper: is *expr_vid* (an assign RHS expression) a call
        to a one-way digest builtin whose direct argument AST subtree
        contains *var_name*?  Nested digests (md5(md5($x))) qualify — the
        inner variable is inside the outer call's arg subtree.  No dfg
        following: data that merely derives from var_name elsewhere does
        not pin its value."""
        ev = self.graph.vs[expr_vid]
        if (_vattr(ev, "label") != NodeLabel.OPERATOR.value):
            return False
        if str(_vattr(ev, "name", "")) not in self._ONE_WAY_DIGEST_FUNCS:
            return False
        for ae in self._edge_out(expr_vid, "ast"):  # Fix 170 (perf)
            if _vattr(ae, "role", "") == "arg":
                if self._subtree_contains_name(
                        ae.target, var_name, depth=0, follow_dfg=False):
                    return True
        return False

    def _redirect_base_pinned_by_const(self, op_vid: int) -> bool:
        """Fix 20b: is this binary_op's Location/redirect base pinned to an
        internal path by a constant left-most operand?

        Redirect chains like zblog's ``Redirect('./user.php?id=' . $_GET['id'])``
        → Redirect302 → header only let the attacker control the query
        string — the Location base is a relative site-internal path, so this
        is not an open redirect.  A constant operand pins the base when it
        starts with './', '../', or a single '/' (root-relative, not '//'
        protocol-relative), or looks like an absolute URL whose host part is
        already fixed (contains '://' — host present before any tainted
        part).  Pure concatenations of tainted parts without such a prefix
        are NOT pinned.
        """
        op = self.graph.vs[op_vid]
        if _vattr(op, "type", "") != "binary_op":
            return False
        # left-most operand: walk left children of nested binary_ops
        cur = op_vid
        for _ in range(20):
            left_vid = None
            for e in self._edge_out(cur, "ast"):
                if _vattr(e, "role", "") == "left":
                    left_vid = e.target
                    break
            if left_vid is None:
                return False
            lv = self.graph.vs[left_vid]
            ltype = _vattr(lv, "type", "")
            if ltype == "binary_op":
                cur = left_vid
                continue
            if _vattr(lv, "label", "") == NodeLabel.CONST.value:
                raw = str(_vattr(lv, "name", "") or "").strip("'\"")
                if raw.startswith("./") or raw.startswith("../"):
                    return True
                # root-relative path: '/admin/x' pins the base.  A bare '/'
                # does NOT — '/' . $x with x='/evil.com' yields '//evil.com',
                # a protocol-relative open redirect.
                if len(raw) > 1 and raw.startswith("/") and not raw.startswith("//"):
                    return True
                # absolute URL: only pinned when the host is COMPLETE inside
                # the constant ('http://x.com/p...'); a bare scheme prefix
                # ('http://' . $host) leaves the host attacker-controlled.
                if "://" in raw:
                    rest = raw.split("://", 1)[1]
                    if "/" in rest and rest.split("/", 1)[0]:
                        return True
            return False
        return False

    _REDIRECT_SINK_CALLEES = {
        "redirect", "redirect302", "wp_redirect", "wp_safe_redirect",
        "redirectto", "redirect_to", "location",
    }

    def _start_is_redirect_sink(self, vid: int, max_up: int = 5) -> bool:
        """Fix 20b: is *vid* an argument of a redirect-type sink call?

        True for header('Location: ...'), Redirect302($url), Redirect($x),
        wp_redirect($x), ...  Used to scope the constant-prefix redirect
        analysis so non-redirect sinks (rmdir, system, ...) are untouched.
        """
        cur = vid
        for _ in range(max_up):
            parents = [e.source for e in self._edge_in(cur, "ast")]
            found_call = None
            for p_vid in parents:
                pv = self.graph.vs[p_vid]
                if (_vattr(pv, "label", "") == NodeLabel.OPERATOR.value
                        and _vattr(pv, "type", "") in _CALL_TYPES):
                    found_call = p_vid
                    break
            if found_call is None:
                if not parents:
                    return False
                # climb through cast/paren wrappers
                p0 = parents[0]
                if _vattr(self.graph.vs[p0], "label", "") == NodeLabel.OPERATOR.value:
                    cur = p0
                    continue
                return False
            callee = (self._resolve_callee_name(found_call) or "").strip("\\")
            low = callee.lower()
            if low in self._REDIRECT_SINK_CALLEES:
                return True
            if low == "header":
                # header() is a redirect sink only for Location targets:
                # first arg must reference a 'Location:'-style const.
                for ae in self._edge_out(found_call, "ast"):
                    if _vattr(ae, "role", "") != "arg":
                        continue
                    return self._const_in_subtree_starts_with(
                        ae.target, ("location", "content-location", "uri", "refresh"))
            return False
        return False

    def _const_in_subtree_starts_with(self, root_vid: int,
                                      prefixes: tuple[str, ...],
                                      depth: int = 0) -> bool:
        """True if any CONST in the AST subtree starts with one of *prefixes*
        (case-insensitive)."""
        if depth > 6:
            return False
        v = self.graph.vs[root_vid]
        if _vattr(v, "label", "") == NodeLabel.CONST.value:
            nm = str(_vattr(v, "name", "") or "").strip("'\"").lower()
            return any(nm.startswith(p) for p in prefixes)
        for e in self._edge_out(root_vid, "ast"):
            if self._const_in_subtree_starts_with(e.target, prefixes, depth + 1):
                return True
        return False

    def _get_member_chain_parent_taint(self, vid: int) -> str:
        """Walk the incoming member chain from *vid* and return the
        ``taint_type`` of the first ancestor that has one.

        enrich_taint marks the superglobal node (e.g. ``$_GET``) as
        ``safe`` when it is reassigned by a sanitizer, but the property
        child (e.g. ``'package'``) is left untouched.  Callers that detect
        a source *via* a member chain should use this helper to honour the
        parent's ``taint_type`` annotation.
        """
        if self.graph is None:
            return ""
        cur_vid = vid
        for _ in range(10):
            member_in = list(self._edge_in(cur_vid, "member"))
            if not member_in:
                break
            parent_vid = member_in[0].source
            tt = _vattr(self.graph.vs[parent_vid], "taint_type", "")
            if tt:
                return tt
            cur_vid = parent_vid
        return ""

    def _file_scoped_source_named(self, vid: int, name: str) -> bool:
        """Fix 49d-v2: 检查「同文件内是否存在同名 identifier 且带
        taint_type='source' 标注」(enrich_taint 3z 的 file-scoped 源,
        如 Vue props)。同名实例共享同一变量语义。
        """
        try:
            cache = getattr(self, "_fssn_cache", None)
            if cache is None:
                cache = {}
                self._fssn_cache = cache
            key = (vid, name)
            if key in cache:
                return cache[key]
            fp = _vattr(self.graph.vs[vid], "file_path", "")
            found = False
            if fp and name:
                # Fix 53-perf: graph.vs.select(label=..., name=...) is a
                # full-node linear scan (O(V) per call, igraph seq select).
                # The _nname index already buckets identifiers by name —
                # iterate only same-name candidates instead.
                # Fix 170 (perf): same-file bucket (Fix 128 index); filter kept.
                for ov_vid in self._ensure_nfile().get((NodeLabel.IDENTIFIER.value, name, fp), ()):
                    ov = self.graph.vs[ov_vid]
                    if _vattr(ov, "file_path", "") == fp and _vattr(ov, "taint_type", "") == "source":
                        found = True
                        break
            cache[key] = found
            return found
        except Exception:
            return False

    def _owning_function(self, vid: int):
        """Nearest enclosing function/method node (Fix 149f).

        Returns the innermost function whose [start, end] line range in
        the same file contains vid's line, or None for file-level code.
        Used to scope name-approximate heuristics to one function body
        instead of one file.

        Why line ranges and not graph edges: the identifiers this must
        classify are exactly the ones WITHOUT reliable structural
        parents — method-call receivers (``$seed->retrieve(...)``) hang
        off member edges only, and string-interpolation property reads
        (``"... {$seed->table_name} ..."``) carry no ast/own edges at
        all.  Function extents are computed once from the own-subtree of
        each function/method node (max descendant lineno), so edge-less
        reads still resolve.  Innermost match wins (closures nest inside
        their host's range).
        """
        try:
            ranges = getattr(self, "_fnrange_cache", None)
            if ranges is None:
                ranges = self._fnrange_cache = self._build_function_ranges()
            v = self.graph.vs[vid]
            fp = _vattr(v, "file_path", "")
            ln = _vattr(v, "lineno", 0) or 0
            if not fp or not ln:
                return None
            best = None
            for start, end, fvid in ranges.get(fp, ()):  # sorted by start
                if start > ln:
                    break
                if ln <= end:
                    best = fvid  # keep innermost (largest start ≤ ln)
            return best
        except Exception:
            return None

    def _build_function_ranges(self):
        """{file_path: [(start, end, vid)] sorted by start} (Fix 149f)."""
        by_fp = {}
        for i, v in enumerate(self.graph.vs):
            if _vattr(v, "label", "") not in ("function", "method"):
                continue
            fp = _vattr(v, "file_path", "")
            if not fp:
                continue
            by_fp.setdefault(fp, []).append(
                (_vattr(v, "lineno", 0) or 0, i))
        out = {}
        for fp, items in by_fp.items():
            rng = []
            for start, fvid in items:
                end = start
                seen = {fvid}
                stack = [fvid]
                while stack:
                    cur = stack.pop()
                    ln = _vattr(self.graph.vs[cur], "lineno", 0) or 0
                    if ln > end:
                        end = ln
                    for e in self._edge_out(cur, "own"):
                        if e.target not in seen:
                            seen.add(e.target)
                            stack.append(e.target)
                rng.append((start, end, fvid))
            rng.sort()
            out[fp] = rng
        return out

    def _mutator_loaded_bean(self, vid: int, name: str) -> bool:
        """Fix 146c (CVE-2026-100365): ORM mutator receiver taint.

        Under a framework registering orm_mutator_methods (SuiteCRM
        SugarBean::retrieve), a local bean variable that calls a mutator
        (``$field->retrieve($field_id)``) has the DB row copied INTO its
        properties (populateFromRow) — every subsequent property read on
        the same variable is second-order DB-stored data.

        Precision: same-name identifier occurrences within the SAME FILE
        (the _nname index walk, same approximation as Fix 49d-v2).  The
        receiver must literally call ->retrieve() somewhere in the file,
        so unrelated locals never qualify.

        ``$this`` receivers are excluded: SugarBean.php itself calls
        ``$this->retrieve($row['id'])`` (:4549 @ 7.15.1) and marking
        ``$this`` loaded would taint every class-internal property read
        (table_name / field_defs / db handle) inside the 6k-line bean
        base class — the loaded row is consumed by retrieve() *callers*,
        not by the class's own internals.
        """
        try:
            reg = self._source_registry
            if reg is None:
                return False
            muts = getattr(reg, 'orm_mutator_methods', None)
            if not muts:
                return False
            if not name or name.lstrip('$') in ('this', ''):
                return False
            cache = getattr(self, "_mlb_cache", None)
            if cache is None:
                cache = {}
                self._mlb_cache = cache
            key = (vid, name)
            if key in cache:
                return cache[key]
            fp = _vattr(self.graph.vs[vid], "file_path", "")
            found = False
            if fp:
                # Fix 149f (CVE-2026-63214): the file-scoped approximation
                # cross-pollutes same-NAME locals across sibling functions.
                # SuiteCRM's service layer reuses `$seed` in a dozen
                # methods: `get_entry` calls `$seed->retrieve($id)` (:123)
                # while `get_entries_count` reads `$seed->table_name` from
                # a FRESHLY constructed bean and other methods read
                # `$seed->db` / `$seed->module_dir` — every such property
                # read was branded a second-order source by the file-wide
                # walk (task7387: :1203 GT reason shadowed by
                # `$seed.table_name`, :1058 receiver `$seed.db`,
                # :1005/:1007 RFI `$seed.module_dir` — none of those beans
                # ever loaded a row).  The mutator call and the property
                # read must live in the SAME function scope (own-parent
                # chain), matching the docstring's own claim ("a local
                # bean variable that calls a mutator ... subsequent
                # property read on the same variable").
                read_fn = self._owning_function(vid)
                read_ln = _vattr(self.graph.vs[vid], "lineno", 0) or 0
                # Fix 170 (perf): same-file bucket (Fix 128 index); filter kept.
                _ov_bucket = (self._ensure_nfile().get((NodeLabel.IDENTIFIER.value, name, fp), ())
                              if fp else self._nname.get((NodeLabel.IDENTIFIER.value, name), []))
                for ov_vid in _ov_bucket:
                    ov = self.graph.vs[ov_vid]
                    if _vattr(ov, "file_path", "") != fp:
                        continue
                    if self._owning_function(ov_vid) != read_fn:
                        continue
                    # Fix 149g (CVE-2026-63214): the mutator call must
                    # precede (or share) the property-read line — the
                    # docstring's "SUBSEQUENT property read".  Order-blind
                    # matching branded pre-mutator reads as stored data:
                    # SugarBean::build_related_list reads
                    # `$template->object_name` at :5573 (inside the
                    # limitQuery die-message string) while the row loop's
                    # `$template->retrieve()` sits at :5586 — the read
                    # observes a freshly-passed template bean, not a
                    # DB-loaded one (task7392 row :5568 FP).  AOR chain
                    # reads (:223/:441/:499/:692) all follow their
                    # retrieve (:206/:439/:675) and stay admitted.
                    if (_vattr(ov, "lineno", 0) or 0) > read_ln:
                        continue
                    for e in self._edge_out(ov_vid, "member"):
                        if _vattr(self.graph.vs[e.target], "name", "") in muts:
                            found = True
                            break
                    if found:
                        break
            cache[key] = found
            return found
        except Exception:
            return False

    def _is_source_via_member_chain(self, vid: int, name: str) -> str | None:
        """从节点沿 incoming member 边重建组合名，
        检查 source_registry / superglobals。

        支持两种 member chain 图结构:
        1. Python-style: identifier(os) --member--> identifier(environ) --member--> ...
           成员链是 identifier 之间的 member 边。
        2. JS-style: identifier(process) --member--> operator(process.env)
                    --member--> operator(process.env.INPUT)
           成员链是 identifier/operator 交替的 member 边，operator 通过
           ast 边连接内部 property identifier。

        Returns: 第一个匹配 source_registry 的组合名，或 None。
        """
        if not name or self.graph is None:
            return None
        # Fix 119g: the scope of every chain built below is the file where
        # the member READ lives (the origin node) — gated property members
        # ($this->params etc.) consult the registry with it.
        _fpath119g = (_vattr(self.graph.vs[vid], "file_path", "")
                      or _vattr(self.graph.vs[vid], "path", ""))
        # 快速检查：name 本身就是 source
        if self._is_source_variable(name, _fpath119g):
            return name

        # 沿 incoming member 边回溯，逐步拼接组合名
        chain = name
        cur_vid = vid
        for _ in range(10):  # 最多 10 级，防止循环
            member_in = list(self._edge_in(cur_vid, "member"))
            if not member_in:
                break
            parent_vid = member_in[0].source
            parent_v = self.graph.vs[parent_vid]
            parent_name = _vattr(parent_v, "name", "")
            if not parent_name:
                break
            # Fix 49d: 链顶 parent 若带 enrich_taint 3z 的节点级 source 标注
            # (file-scoped 源变量,如 Vue props 'settings'),链上任意后代访问
            # (settings.dataset.name)都源自它 —— 名字查询覆盖不到,必须消费标注。
            if _vattr(parent_v, "taint_type", "") == "source":
                return parent_name
            # Avoid double-counting when chain already starts with parent_name
            if chain.startswith(parent_name + "."):
                # chain already has parent as prefix — the parent itself
                # might be the source (e.g., chain="process.env.INPUT",
                # parent="process.env" is in source_registry)
                if self._is_source_variable(parent_name, _fpath119g):
                    # Subscript key check (same as below)
                    if self._is_subscript_key_of_non_superglobal(parent_vid):
                        break
                    return parent_name
                break  # no further useful chain to build
            chain = f"{parent_name}.{chain}"
            if self._is_source_variable(chain, _fpath119g):
                # Check if the matched superglobal is a subscript key of a
                # non-superglobal (e.g., $export_formats[$_GET['format']]).
                # If so, it selects a predefined value — not a data source.
                if self._is_subscript_key_of_non_superglobal(parent_vid):
                    continue
                return chain
            # Fix 149a (CVE-2026-63214): PHP global-snapshot store — the
            # chain roots at $GLOBALS (e.g. "$GLOBALS.RAW_REQUEST.rest_data").
            # If the second segment names a global var that stores a
            # superglobal snapshot (`global $X; $X = $_REQUEST;`), every
            # subscript read under $GLOBALS['X'] is snapshotted user input.
            if (self.language == "php" and parent_name == "$GLOBALS"
                    and chain.count(".") >= 2):
                _gvar149 = chain.split(".", 2)[1]
                if _gvar149 and self._global_snapshot_store_source(_gvar149):
                    return chain
            # Fix 146c (CVE-2026-100365): ORM mutator receiver — the chain
            # root is a bean variable that called ->retrieve() somewhere in
            # this file (SugarBean mutator loads the DB row into the
            # object's properties), so every property read under it is
            # second-order DB-stored data.
            if self._mutator_loaded_bean(parent_vid, parent_name):
                return chain
            cur_vid = parent_vid

        # Fix 198a (CVE-2026-45744 Termix): tree-sitter TypeScript member
        # chain — third graph structure.  The TS normalizer renders every
        # member_expression as a field identifier whose BASE hangs off it
        # via ast[role=operand] (`req.query.path` = field 'path'
        # --ast(operand)--> field 'req.query' --ast(operand)--> 'req') and
        # emits no `member` edge, so neither structure above ever fires:
        # `req.query` alone resolved code=1 while every property read of a
        # request container (`req.query.path`, `req.body.cmd`,
        # `req.params.id`) parked inconclusive, and a whole Express app
        # produced zero taint verdicts (Termix task 10020: 97 rows, all
        # presence-of-sink; JS twin of the same handler is reported via
        # the operator member chain).  Walk the operand chain: the first
        # base whose dotted path is a registered source makes the read a
        # source.  Depth 1 (`req.query.<anything>`) is a request
        # parameter under ANY name; deeper reads (`req.body.a.b`) are
        # attacker-chosen JSON structure too, except numeric leaves
        # (`.length`) that carry no request value.
        if (self.language == "typescript"
                and _vattr(self.graph.vs[vid], "label", "") == NodeLabel.IDENTIFIER.value
                and _vattr(self.graph.vs[vid], "type", "") in ("field", "property")):
            _cur198 = vid
            _seen198 = {_cur198}
            _depth198 = 0
            _ft198 = _vattr(self.graph.vs[vid], "full_text", "")
            if (_ft198 and _ft198 != str(name)
                    and self._is_source_variable(_ft198, _fpath119g)):
                # the dotted path itself is the registered source
                # (`req.query` read as the OBJECT of `req.query[key]`:
                # Rule 2b passes the bare property name only)
                return _ft198
            for _ in range(10):
                _base198 = None
                for _ae in self._edge_out(_cur198, "ast"):
                    if _vattr(_ae, "role", "") != "operand":
                        continue
                    _tv198 = self.graph.vs[_ae.target]
                    if (_vattr(_tv198, "label", "") == NodeLabel.IDENTIFIER.value
                            and _vattr(_tv198, "type", "") in ("field", "property")):
                        _base198 = _ae.target
                        break
                if _base198 is None or _base198 in _seen198:
                    break
                _seen198.add(_base198)
                _depth198 += 1
                _bft198 = _vattr(self.graph.vs[_base198], "full_text", "")
                if (_bft198 and self._is_source_variable(_bft198, _fpath119g)):
                    if (_depth198 > 1
                            and str(name).rsplit(".", 1)[-1] in _TS_MEMBER_NON_VALUE_LEAVES):
                        return None
                    return _bft198
                _cur198 = _base198

        return None

    def _format_string_arg0(self, call_vid: int):
        """Return the *constant* format-string value of call arg0, else None."""
        if self.language == "php":
            # 仅接受完整的整数格式。拼接、翻译调用和多来源变量里的局部
            # 常量无法证明整个格式串，位置参数及精度也不能遗漏字符串转换。
            call = self.graph.vs[call_vid]
            if (_vattr(call, "type", "") != "call"
                    or _vattr(call, "name", "") not in ("sprintf", "printf", "vsprintf")):
                return None
            first = [e.target for e in self._edge_out(call_vid, "ast")
                     if _vattr(e, "role", "") == "arg"
                     and str(_vattr(e, "arg_index", "")) == "0"]
            if len(first) != 1:
                return None
            arg = self.graph.vs[first[0]]
            if _vattr(arg, "label", "") != "const" or _vattr(arg, "type", "") != "string":
                return None
            raw = _vattr(arg, "name", "") or ""
            if (not 2 < len(raw) <= 130 or raw[0] not in "'\"" or raw[-1] != raw[0]
                    or "\\" in raw or (raw[0] == '"' and "$" in raw)):
                return None
            fmt = raw[1:-1]
            if "%" not in fmt or not re.fullmatch(
                    r"(?:[^%]|%%|%(?:[1-9]\d*\$)?[-+ 0]*\d*[dboxX])+", fmt):
                return None
            return fmt
        fmt = None
        arg_counter = 0
        for ae in self._edge_out(call_vid, "ast"):
            if _vattr(ae, "role") != "arg":
                continue
            idx = _vattr(ae, "index")
            actual_idx = int(idx) if idx else arg_counter
            arg_counter += 1
            if actual_idx != 0:
                break
            av = self.graph.vs[ae.target]
            label = _vattr(av, "label", "")
            if label == "const":
                fmt = _vattr(av, "name", "") or ""
            elif label == "operator":
                for ce in self._edge_out(ae.target, "ast"):
                    cv = self.graph.vs[ce.target]
                    if _vattr(cv, "label", "") == "const":
                        fmt = _vattr(cv, "name", "") or ""
                        break
            if fmt is None:
                # One DFG hop back (const → $fmt); if that hop lands on an
                # identifier (the assignment LHS $fmt at its definition
                # site), take a second hop to reach the const — handles
                # `$fmt = '%d'; printf($fmt, $x);` where the call arg is a
                # *use site* and the const connects to the *definition*.
                for de in self._edge_in(ae.target, "dfg"):
                    dv = self.graph.vs[de.source]
                    if _vattr(dv, "label", "") == "const":
                        fmt = _vattr(dv, "name", "") or ""
                        break
                    if _vattr(dv, "label", "") == "identifier":
                        for de2 in self._edge_in(dv.index, "dfg"):
                            dv2 = self.graph.vs[de2.source]
                            if _vattr(dv2, "label", "") == "const":
                                fmt = _vattr(dv2, "name", "") or ""
                                break
                        if fmt is not None:
                            break
            break
        if not fmt or len(fmt) > 128 or "%" not in fmt:
            return None
        return fmt.strip().strip("\'")

    def _dyn_call_receiver_classes(self, call_vid: int) -> list[int] | None:
        """Fix 42t: class-node closure (class + crg base chain) for the
        receiver of a dynamic-dispatch method call.

        Resolves ``$obj->{$expr}(...)``'s receiver: find the member-edge
        parent identifier (e.g. ``$mainobj``), then the most recent
        ``$mainobj = new <Class>`` assign BEFORE the call line in the
        same file.  Returns None when the receiver cannot be resolved
        (unknown class, stdClass, param, cross-file) — callers keep the
        un-narrowed full whitelist expansion.
        """
        # 1) receiver identifier vid: member-edge source of the callee
        #    property node, or dfg source of the call
        recv_vids: list[int] = []
        for e in self._edge_in(call_vid, "ast"):
            if _vattr(e, "role", "") == "callee":
                for me in self._edge_in(e.target, "member"):
                    recv_vids.append(me.source)
                break
        if not recv_vids:
            for e in self._edge_in(call_vid, "dfg"):
                sv = self.graph.vs[e.source]
                if (_vattr(sv, "label", "") == NodeLabel.IDENTIFIER.value
                        or _vattr(sv, "type", "") in ("variable", "identifier")):
                    if str(_vattr(sv, "name", "")).startswith("$"):
                        recv_vids.append(e.source)
        if not recv_vids:
            return None
        call_line = int(_vattr(self.graph.vs[call_vid], "lineno", 0) or 0)

        for recv_vid in recv_vids:
            recv_name = _vattr(self.graph.vs[recv_vid], "name", "")
            if not recv_name:
                continue
            recv_file = _vattr(self.graph.vs[recv_vid], "file_path", "") or \
                _vattr(self.graph.vs[recv_vid], "path", "")

            # 2) most recent `recv = new Class` assign before call_line
            best_line, best_new = -1, None
            for av in self._nlbl.get(NodeLabel.OPERATOR.value, []):
                ov = self.graph.vs[av]
                if _vattr(ov, "type", "") != "assign":
                    continue
                if _vattr(ov, "name", "") != recv_name:
                    continue
                if (recv_file and
                        (_vattr(ov, "file_path", "") or _vattr(ov, "path", ""))
                        != recv_file):
                    continue
                aline = int(_vattr(ov, "lineno", 0) or 0)
                if aline >= call_line or aline <= best_line:
                    continue
                for ae in self._edge_out(av, "ast"):
                    if _vattr(ae, "role", "") != "rhs":
                        continue
                    rv = self.graph.vs[ae.target]
                    if _vattr(rv, "type", "") == "new":
                        best_line, best_new = aline, ae.target
                    break
            if best_new is None:
                continue

            # 3) class node by NAME — the new node's use edge points at a
            #    constructor FUNCTION stub, never the class node (phply);
            #    match `new <Class>` against class nodes' names instead.
            cls_name = str(_vattr(self.graph.vs[best_new], "name", "")
                           or "").strip("'\"").lower()
            if not cls_name:
                continue
            cls_vid = None
            for cv in self._nlbl.get(NodeLabel.CLASS.value, []):
                cn = str(_vattr(self.graph.vs[cv], "name", "")
                         or _vattr(self.graph.vs[cv], "fullname", "")
                         or "").strip("'\"").lower()
                if cn == cls_name:
                    cls_vid = cv
                    break
            if cls_vid is None:
                continue
            out, stack, seen = [], [cls_vid], set()
            while stack:
                cv = stack.pop()
                if cv in seen:
                    continue
                seen.add(cv)
                out.append(cv)
                for ce in self._edge_out(cv, "crg"):
                    stack.append(ce.target)
            return out
        return None

    def _preg_replace_whitelist_pattern(self, call_vid: int) -> bool:
        """Fix 42v: does this preg_replace call carry a whitelist
        charset-strip pattern as its FIRST argument?

        Accepted form: ``preg_replace('#[^a-z0-9@ _\\-\\.]#i', '', $x)``
        — pattern begins with a delimiter, then ``[^...]`` (negated
        character class) whose members are literal/escape-only (no
        metacharacter reuse like ``\\w`` which re-imports broad classes),
        and replacement is a constant (usually '').  Every character
        outside the class is deleted, confining the output to the class.
        """
        args = [e.target for e in self.graph.es.select(
            _source=call_vid, label="ast")
            if _vattr(e, "role", "") == "arg"]
        if len(args) < 2:
            return False
        pat = _vattr(self.graph.vs[args[0]], "value", "") or \
            _vattr(self.graph.vs[args[0]], "name", "") or ""
        if not isinstance(pat, str):
            return False
        pat = pat.strip().strip("'\"")
        # Same shape as verified by /tmp/fix42_probe58.py (PAT_RE/BODY_OK)
        m = re.match(r'^([^a-zA-Z0-9\s])\^?\[\^([^\]]*)\]\1[a-zA-Z]*$',
                     pat)
        if not m:
            return False
        body = m.group(2)
        # Only literal chars, escapes of punctuation (\- \. \\ \/), and
        # explicit ranges a-z0-9A-Z — reject \w \s \d . * etc. that keep
        # broad classes alive.
        if not re.fullmatch(
                r'(?:[a-zA-Z0-9@ _\-#&=,;:!?/().\[\]{}~^$+*%|<>]'
                r'|\\[-./\\]|[a-z]-[a-z]|[A-Z]-[A-Z]|[0-9]-[0-9])*',
                body):
            return False
        # replacement (arg1) must be a constant (usually empty)
        rep = _vattr(self.graph.vs[args[1]], "value", "") or ""
        rep_name = _vattr(self.graph.vs[args[1]], "name", "") or ""
        if _vattr(self.graph.vs[args[1]], "type", "") == "const" or rep == "":
            return True
        if rep_name in ("''", '""', ""):
            return True
        return False

    def _qualify_callee(self, op_vid: int, callee: str) -> str:
        """Fix 78e (CVE-2026-41478): prefer the receiver-qualified operator
        name when the resolved callee is only its bare tail.

        An ``Object.entries(...)`` call whose use edge resolved to the
        short name 'entries' would otherwise hit the Array.prototype
        'entries' builtin entry (safe) inside _is_repair_function and be
        misjudged as a sanitizer, killing the taint chain at the binding.
        """
        if not callee or "." in callee or "::" in callee:
            return callee
        try:
            uname = _vattr(self.graph.vs[op_vid], "name", "") or ""
        except Exception:
            return callee
        if uname.endswith("." + callee):
            return uname
        return callee

    def _is_repair_function(self, name: str) -> bool:
        if not name:
            return False
        clean = name.lstrip("\\")
        # Normalize PHP static-call separator to the dotted form used in
        # graph fullname attributes ('Format.input' on the wire vs
        # 'Format::input' in the knowledge sets) — same normalization
        # _locate_sinks applies.  (Fix 21h)
        clean = clean.replace("::", ".")
        if "\\" in clean:
            clean = clean.rsplit("\\", 1)[-1]
        # Fix 191f (CVE-2025-67325): extension/filename extractors are NOT
        # repairs inside an upload DESTINATION walk — the extension they
        # extract from the client filename is the CWE-434 payload itself.
        # Outside that context they keep their repair verdict.
        if (self.language == "php"
                and getattr(self, "_upload_dst_arg_depth", 0) > 0
                and clean.rsplit(".", 1)[-1] in ("pathinfo", "basename")):
            return False
        # Fix 48a: registry-first semantics.  If the L1/L2/L3 registry has a
        # binding for this function, its per-svid verdict is authoritative —
        # the svid-blind global set must NOT override it (strip_tags is
        # registry-bound to XSS-family svids only, so it must not kill SQLi
        # taint).  Functions absent from the registry keep the legacy global
        # behavior (historic FP fixes: cleanValue, Format.input, ...).
        _reg_verdict = self._registry_safe_for_sink(clean)
        if _reg_verdict is not None:
            if _reg_verdict:
                return True
            if self._registry_knows(clean):
                return False
        # Fix 162f: union this analyzer's language-scoped bare names
        # (Rails 'tag' must not repair PHP html::tag).
        _rep162f = _repair_set_for_lang(self.language)
        if clean in _rep162f:
            return True
        # For fluent API chains (e.g. "EntityQuery.use().from().where().queryOne"),
        # check the final method segment.
        dot = clean.rfind(".")
        tail = clean[dot + 1:] if dot >= 0 else clean
        if tail != clean and tail in _rep162f:
            return True
        # Fix 42v: bare 'preg_replace' is NOT unconditionally safe (an
        # arbitrary pattern can pass anything through), but the whitelist
        # charset-strip form is:
        #   preg_replace('#[^a-z0-9@ _\-\.]#i', "", $x)
        # A leading-^ negated character class with only literal members
        # DELETES every character outside the class — the output is
        # confined to the class.  Callers must verify the pattern via
        # _preg_replace_whitelist_pattern before trusting this name.
        # Also check builtin_knowledge for this language — any function
        # marked safe=True is a repair/sanitizer function.
        # Fix 69: a name the source registry explicitly registered as a
        # framework source member is NOT a repair, even when a builtin
        # generic-getter entry ('get' => safe) matches by tail.  One name,
        # two meanings: Laravel ->get() (collection fetch, safe) vs
        # WP $wp_query->get() (query-var read, source).  The registry is
        # framework-aware and wins.
        if self._source_registry is not None and "." in clean:
            try:
                _sr_set = getattr(self._source_registry, 'source_members',
                                  getattr(self._source_registry, '_source_members', None))
                if _sr_set:
                    _base = clean.lstrip('$').split('.')[0]
                    _member = clean.rsplit('.', 1)[-1]
                    for _cand in (clean, _base + '.' + _member, '$' + _base + '.' + _member):
                        if _cand in _sr_set:
                            return False
            except Exception:
                pass
        bk = self._load_builtin_knowledge()
        if bk:
            entry = bk.get(clean)
            if entry is not None:
                # Fix 78e (CVE-2026-41478): a QUALIFIED builtin_knowledge
                # entry is authoritative — "Object.entries" (safe: False)
                # must not be overridden by the bare tail "entries" (Array
                # prototype iterator, safe: True).  Mirror of the dfg
                # builder's _is_safe_callee qualified precedence (Fix 78).
                return bool(entry.get("safe"))
        # Fix 150 (CVE-2026-69134): registry short-tail fallback.  The
        # per-svid repair registry (L1/L2/L3) is keyed by the names tamper
        # FILTER_FUNCTIONS declares — short names like suitecrm's
        # quote/quoteIdentifier.  A property-receiver method call reaches
        # this check as a QUALIFIED rendered name ("$seed.db.quote",
        # "Variable($seed).db.quote"), so the registry-first lookup on the
        # full name missed and the svid-scoped framework sanitizer was
        # silently ignored: SoapHelperWebService :1109/:1111/:1121 wrap
        # every interpolation in $seed->db->quote(...) yet rows :1113/:1122
        # still fired (task7412).  Mirrors the existing GLOBAL-set tail
        # check above, but against the registry so per-svid semantics hold
        # (quote is bound to {1005,1006} only — XSS/other families keep
        # tracing).  Placed AFTER the Fix 69 source-member veto and the
        # Fix 78e qualified builtin authority so both keep precedence.
        if tail != clean:
            _t150 = self._registry_safe_for_sink(tail)
            if _t150 is not None:
                if _t150:
                    return True
                if self._registry_knows(tail):
                    return False
        if bk:
            if tail != clean:
                entry = bk.get(tail)
                if entry and entry.get("safe"):
                    # Fix 142j (CVE-2026-104126): a bare MODULE-LEVEL python
                    # builtin key (all/any/callable — safe=True because the
                    # builtin returns a bool/int) must never qualify the
                    # qualified TAIL of a method-call callee.  ``asset
                    # .protocols.all()`` is a Django queryset fetch, not the
                    # builtin all(); the tail match judged it a repair and
                    # killed the whole JMSInventory generate→hosts ladder
                    # (ladD repro: L389 filter code=2 "repair
                    # 'protocols.all'").  Bare keys are only valid exact
                    # callees (bk.get(clean) above); method semantics live
                    # in receiver-qualified keys ('str.x', '__method__.x')
                    # which a bare-tail get can never match anyway.
                    if (self.language or "") == "python":
                        return False
                    return True
        return False

    # Fix 48a: per-svid repair registry (core/filter_functions L1/L2/L3).
    # The graph engine historically used a svid-blind global frozenset
    # (_REPAIR_FUNCTIONS) — strip_tags/trim killed SQLi taint although the
    # L1 registry only binds them to XSS-family svids.  The analyzer now
    # consults the registry first when a sink svid is set; the global set
    # remains the fallback for functions the registry doesn't know (historic
    # FP fixes like cleanValue / Format.input stay effective, zero
    # regression).
    def _set_sink_svid(self, svid, candidates=None):
        """Scanner sets the current sink's CVI id before taint analysis.

        Fix 169b2: *candidates* carries every svid whose rule claims the
        sink.  For a single candidate it equals ``svid``; when several rules
        claim it (PHP echo → CVI_1000 + CVI_10002) ``svid`` is None and the
        candidate set is what the registry consults (see
        ``_registry_safe_for_sink``).
        """
        self._sink_svid = svid
        if candidates:
            self._sink_svid_candidates = frozenset(
                int(c) for c in candidates if str(c).lstrip('-').isdigit())
        else:
            self._sink_svid_candidates = frozenset()

    def _get_repair_registry(self):
        if self._repair_registry is None:
            from core.filter_functions import _registry
            # Fix 48m: the graph scan path doesn't go through the AST
            # matcher's init_php_repair, so the L1 builtin store may be empty
            # in this process — bootstrap it once (idempotent).  Without this,
            # _registry_safe_for_sink always returns None and every per-svid
            # veto silently degrades to svid-blind legacy behavior.
            try:
                _lang = (self.language or '').lower()
                if _lang and not _registry._builtin.get(_lang):
                    from rules.tamper._loader import load_base_config
                    from core.filter_functions import load_builtin
                    _rd, _ = load_base_config(_lang)
                    load_builtin(_lang, _rd)
            except Exception:
                pass
            self._repair_registry = _registry
        return self._repair_registry

    def _registry_knows(self, clean: str) -> bool:
        """True if the registry has any svid binding for *clean*."""
        reg = self._get_repair_registry()
        try:
            stores = (reg._rule, reg._summary, reg._builtin)
        except AttributeError:
            return False
        lang = self.language or ''
        for store in stores:
            if lang in store and clean in store[lang]:
                return True
        return False

    def _registry_safe_for_sink(self, clean: str) -> bool | None:
        """None = registry has no binding (caller falls back to global set);
        True/False = registry verdict for the current sink svid.

        Fix 169b2 (CVE-2024-44065 Cloudlog): multi-candidate sinks.  The
        scanner's Fix 48j resolution yields a single svid only when exactly
        one rule claims the sink name; PHP ``echo``/``print`` are claimed by
        both CVI_1000 and the legacy CVI_10002 (``print_r``: 1000+1012,
        ``eval``: 1009+10003), so for the most common XSS sink ``_sink_svid``
        was always None and the per-svid registry — the only place a
        framework registers its sanitizers with family scoping (Fix 69
        sanitize_text_field, Fix 169b xss_clean) — was never consulted.
        builtin_knowledge had masked this with a svid-blind safe=True for
        xss_clean; once that entry became ``safe: False`` (it never
        sanitised SQL) every ``echo xss_clean($_POST[..])`` in a
        CodeIgniter corpus reported as XSS (probe task8730/8731: 3/3).

        Semantics with a candidate set: a name the registry binds to ANY
        candidate svid is a repair for this sink (the sink's families are
        exactly the candidates; a sanitizer registered for one of them
        sanitises the sink output for that family, and the reporting rule
        is the first passing candidate).  A name the registry knows but
        binds to none of the candidates returns None — the svid-blind
        legacy fallback keeps deciding (global set / builtin_knowledge), so
        the candidate mode is strictly ADDITIVE over the legacy behaviour:
        it can only turn a trace into "repaired" when a framework
        registered the sanitizer for this sink's family, never the reverse
        (json_encode/addslashes/filter_var stay legacy-repaired at echo).
        """
        svid = getattr(self, '_sink_svid', None)
        cands = getattr(self, '_sink_svid_candidates', None) or frozenset()
        if svid is None and not cands:
            return None
        reg = self._get_repair_registry()
        lang = self.language or ''
        for store in (reg._rule, reg._summary, reg._builtin):
            if lang in store and clean in store[lang]:
                bound = store[lang][clean]
                if svid is not None:
                    if svid in bound:
                        return True
                elif cands & set(bound):
                    return True
        if svid is None:
            # multi-candidate mode: no positive registry knowledge → leave
            # the verdict to the legacy svid-blind fallback.
            return None
        return False

    def _load_builtin_knowledge(self, language: str = None) -> dict:
        """Load builtin_knowledge for the given language (or self.language).

        Exposed as a public-ish method so scanner.py can query the same
        knowledge base used by _is_repair_function.
        """
        lang = language or self.language
        if lang == self.language and self._builtin_knowledge_cache is not None:
            return self._builtin_knowledge_cache
        try:
            mod_path = f"core.core_engine.{lang}.builtin_knowledge"
            import importlib
            mod = importlib.import_module(mod_path)
            bk = getattr(mod, 'KNOWLEDGE', {})
        except (ImportError, AttributeError):
            bk = {}
        if lang == self.language:
            self._builtin_knowledge_cache = bk
        return bk

    def _is_known_callee(self, name: str) -> bool:
        """Check whether *name* has any entry in builtin_knowledge.

        Unlike _is_repair_function (which only returns True for safe=True),
        this returns True for passthrough entries as well — meaning the
        analyzer has explicit knowledge of how this function handles taint.
        """
        if not name:
            return False
        clean = name.lstrip("\\")
        if "\\" in clean:
            clean = clean.rsplit("\\", 1)[-1]
        dot = clean.rfind(".")
        tail = clean[dot + 1:] if dot >= 0 else clean
        bk = self._load_builtin_knowledge()
        if bk:
            if clean in bk or tail in bk:
                return True
        return False

    def _is_sink_function(self, name: str) -> bool:
        if not name:
            return False
        clean = name.lstrip("\\")
        if "\\" in clean:
            clean = clean.rsplit("\\", 1)[-1]
        return clean in _SINK_FUNCTIONS

    def _is_superglobal_method_call(self, call_vid: int) -> tuple[bool, str]:
        """Check if a call operator's callee is a method on a superglobal object.

        Walks member edges from the callee identifier to reconstruct the
        object chain (e.g., request.GET.get → check if 'request.GET' is superglobal).

        Returns (is_superglobal, superglobal_name).
        """
        # Find callee identifier via ast[role=callee]
        callee_vid = None
        for ae in self._edge_out(call_vid, "ast"):
            if _vattr(ae, "role") == "callee":
                callee_vid = ae.target
                break
        if callee_vid is None:
            return False, ""

        callee_name = _vattr(self.graph.vs[callee_vid], "name", "")
        callee_type = _vattr(self.graph.vs[callee_vid], "type", "")

        # If callee is a property (method call like .get()), walk member chain
        if callee_type == "property":
            # Collect member chain: callee → parent → grandparent...
            chain = [callee_name]
            current = callee_vid
            visited_members: set[int] = {callee_vid}
            while True:
                found_member = False
                for me in self._edge_in(current, "member"):
                    obj_vid = me.source
                    if obj_vid in visited_members:
                        continue
                    visited_members.add(obj_vid)
                    obj_name = _vattr(self.graph.vs[obj_vid], "name", "")
                    obj_type = _vattr(self.graph.vs[obj_vid], "type", "")
                    chain.append(obj_name)
                    current = obj_vid
                    found_member = True

                    # Build all possible prefix paths and check
                    # Chain: [get, GET, request] → check "request.GET.get", "request.GET", "request"
                    reversed_chain = list(reversed(chain))
                    for i in range(len(reversed_chain)):
                        prefix = ".".join(reversed_chain[:i+1])
                        if prefix in _SUPERGLOBALS:
                            return True, prefix

                    # Check if the object itself is a superglobal (non-property)
                    if obj_type != "property" and self._is_source_variable(obj_name):
                        return True, obj_name

                    # If object is not a property, stop traversing further
                    if obj_type != "property":
                        break
                if not found_member:
                    break

        return False, ""

    # --- DFG branch-safe edge marking -------------------------------------

    def _mark_branch_safe_dfg(self) -> None:
        """Pre-process: mark DFG edges as branch_safe when the target
        identifier is inside a branch whose condition constrains it.

        For each identifier node, check its branch_chain. If any branch
        in the chain has a check_branch_constraint match for this variable,
        mark all incoming DFG edges as branch_safe=True.

        Also mark identifiers that are re-assigned inside a branch that
        has ANY constraint (even if not directly on this variable), since
        the re-assignment creates a new value derived from constrained data.
        """
        for vid in self._nlbl.get(NodeLabel.IDENTIFIER.value, []):
            v = self.graph.vs[vid]
            uname = _vattr(v, "name", "")
            if not uname:
                continue
            branch_chain = self.get_branch_chain(vid)
            if not branch_chain:
                continue

            # Check if any branch in the chain constrains this variable
            constrained = False
            for bvid in branch_chain:
                if self.check_branch_constraint(bvid, uname):
                    constrained = True
                    break

            # Also mark if any branch in the chain constrains a related
            # variable that this identifier's DFG upstream depends on.
            # This is handled by BFS at runtime — no extra marking needed.

            if constrained:
                for src in self._et(vid, "dfg"):
                    self._branch_safe_set.add((src, vid))

    def _is_dfg_branch_safe(self, source_vid: int, target_vid: int) -> bool:
        """Check if the DFG edge from source_vid to target_vid is
        marked as branch_safe."""
        return (source_vid, target_vid) in self._branch_safe_set

    def _has_branch_safe_dfg_in(self, vid: int) -> bool:
        """Check if vid has any incoming DFG edge marked branch_safe."""
        return any((src, vid) in self._branch_safe_set
                   for src in self._et(vid, "dfg"))

    def _get_dfg_sources(self, vid: int) -> list[int]:
        """Upstream vertices via dfg edges (target=vid → source)."""
        return self._et(vid, "dfg")

    def _call_pt_keep_set(self, vid: int):
        """Fix 224b (pfSense config_get_path $_REQUEST['if'] key-leak family):
        dfg in-edges of a CALL node assert "this value flows into the call's
        return value".  When the callee carries a RESOLVED positional
        passthrough summary (taint_passthrough / func_summary_pt), that model
        is authoritative: only the pt-position args (and the receiver) can
        reach the return value.  Everything else — non-pt args (e.g. the KEY
        of a lookup call whose return is container data at that key) and the
        Fix 124c return-value binding edges from callee-body nodes — is a
        summarized channel and must not be re-walked raw (walking callee
        bodies without the caller's param context re-opens the same-name
        mis-binding that Fix 224 closed at the summary layer).

        Returns None when no filtering applies (no callee / no resolved pt /
        open-ended 'all') — keep-everything.  Otherwise returns the set of
        upstream vids allowed to flow into the call's return value.
        """
        memo = getattr(self, "_call_pt_keep_memo", None)
        if memo is None:
            memo = self._call_pt_keep_memo = {}
        if vid in memo:
            return memo[vid]
        keep: set[int] | None = None
        v = self.graph.vs[vid]
        if (_vattr(v, "label", "") == NodeLabel.OPERATOR.value
                and _vattr(v, "type", "") in _CALL_TYPES):
            pts: set[int] = set()
            resolved = False
            open_ended = False
            for ue in self._edge_out(vid, "use"):
                tgt = self.graph.vs[ue.target]
                if _vattr(tgt, "label", "") != NodeLabel.FUNCTION.value:
                    continue
                _tp = (_vattr(tgt, "taint_passthrough", [])
                       or _vattr(tgt, "func_summary_pt", []))
                if not _tp:
                    continue
                if not isinstance(_tp, (list, tuple, set)):
                    _tp = [_tp]
                resolved = True
                for _i in _tp:
                    if _i == "all":
                        open_ended = True
                    elif isinstance(_i, bool):
                        continue
                    elif isinstance(_i, int):
                        pts.add(_i)
                    elif isinstance(_i, str) and _i.lstrip("-").isdigit():
                        pts.add(int(_i))
            if resolved and not open_ended and pts:
                _pos_known = False
                _args: dict[int, int] = {}
                _recv: set[int] = set()
                for ae in self._edge_out(vid, "ast"):
                    role = _vattr(ae, "role", "") or ""
                    if role == "receiver":
                        _recv.add(ae.target)
                    elif role == "arg":
                        _ai = _vattr(ae, "arg_index", "")
                        if _ai in (None, ""):
                            _ai = _vattr(ae, "index", "")
                        try:
                            _ai = int(_ai)
                        except (TypeError, ValueError):
                            continue
                        _pos_known = True
                        _args[_ai] = ae.target
                # No positional info on any arg edge → the pt model cannot be
                # mapped onto args; do not filter (avoids dropping all args).
                if _pos_known:
                    # Fix 224d: the pt filter covers ARG-derived in-edges
                    # only — a non-pt arg is the key-leak channel (the
                    # lookup's KEY reaches the call node via arg→call dfg but
                    # the returned VALUE is container data at that key).
                    # Non-arg sources — Fix 124c return-expr binding edges —
                    # are real return-value derivations (inner-call results,
                    # stored-state read-backs) and must stay walkable: 224b
                    # dropped them too and silenced the osticket
                    # __()/_gettext()/translate() wrapper chain (569 anchor
                    # rows, incl. cross-file property store 'text' flows) and
                    # getter-style stored XSS alike.
                    keep = set(_recv)
                    for _pi in pts:
                        if _pi in _args:
                            keep.add(_args[_pi])
                    _cut224d: set[int] = set()
                    for _ai24, _av24 in _args.items():
                        if _ai24 in pts:
                            continue
                        _stk24 = [_av24]
                        while _stk24:
                            _n24 = _stk24.pop()
                            if _n24 in _cut224d:
                                continue
                            _cut224d.add(_n24)
                            if len(_cut224d) > 512:
                                break
                            for _ae24 in self._edge_out(_n24, "ast"):
                                _stk24.append(_ae24.target)
                    for _s24 in (self._et(vid, "dfg") or []):
                        if _s24 not in _cut224d:
                            keep.add(_s24)
        memo[vid] = keep
        return keep

    def _dfg_binding_drop_set(self, vid: int) -> set[int]:
        """Fix 224b part B: suppress Fix 124c return-value binding edges.

        The binding edge (callee-body return-expr → the call node OR its
        assign consumer) re-opens the callee body WITHOUT the caller's param
        context — a shared formal param then merges the args of every
        call site (cross-call-site merge, Fix 127/84b family).  When the
        callee carries a resolved pt summary, the return-value model is
        authoritative and the binding edge is redundant: drop the edge into
        a consumer that receives the value through a call to that callee
        (the call node itself or an assign/return node whose dfg sources
        include such a call).

        Only CROSS-FRAME sources in the callee's return subtree qualify —
        arg→param edges (source is a call ARG, not a return-expr) and
        same-frame flows are untouched.  Unresolved callees keep the
        binding walk (legacy behavior).
        """
        memo = getattr(self, "_dfg_bind_drop_memo", None)
        if memo is None:
            memo = self._dfg_bind_drop_memo = {}
        if vid in memo:
            return memo[vid]
        drop: set[int] = set()
        srcs = self._et(vid, "dfg") or []
        if srcs:
            callee_frames: set[int] = set()

            def _collect_calls(node: int) -> None:
                nv = self.graph.vs[node]
                if (_vattr(nv, "label", "") == NodeLabel.OPERATOR.value
                        and _vattr(nv, "type", "") in _CALL_TYPES):
                    for ue in self._edge_out(node, "use"):
                        t = ue.target
                        if _vattr(self.graph.vs[t], "label", "") == NodeLabel.FUNCTION.value:
                            callee_frames.add(t)

            _collect_calls(vid)
            for s in srcs:
                _collect_calls(s)
            if callee_frames:
                cur_f = self._get_enclosing_func_vid(vid)
                for s in srcs:
                    F = self._get_enclosing_func_vid(s)
                    if (F is not None and F in callee_frames and F != cur_f
                            and self._func_pt_indices(F)
                            and s in self._return_subtree_vids(F)):
                        # Fix 224d: only the pure-formal passthrough shape
                        # (`return $x` with $x the formal) is the cross-call-
                        # site merge vector (Fix 127/84b).  A return-expr call
                        # node or stored-state read-back is a REAL return-
                        # value derivation — dropping those silenced the
                        # osticket translation wrapper chain (569 rows).
                        _sv24 = self.graph.vs[s]
                        _slab24 = _vattr(_sv24, "label", "")
                        _stype24 = _vattr(_sv24, "type", "")
                        if (_slab24 == NodeLabel.PARAMETER.value
                                or (_slab24 == "identifier"
                                    and _stype24 == "parameter")):
                            drop.add(s)
        memo[vid] = drop
        return drop

    def _func_pt_indices(self, func_vid: int) -> set[int] | None:
        """Resolved positional pt indices of a FUNCTION node.

        None = unresolved (no summary) or open-ended ('all').  Empty set is
        folded into None (an empty pt list is treated as unresolved —
        conservative).  Fix 224b helper shared by _call_pt_keep_set and
        _dfg_binding_drop_set.
        """
        if func_vid is None or func_vid >= self.graph.vcount():
            return None
        _tp = (_vattr(self.graph.vs[func_vid], "taint_passthrough", [])
               or _vattr(self.graph.vs[func_vid], "func_summary_pt", []))
        if not _tp:
            return None
        if not isinstance(_tp, (list, tuple, set)):
            _tp = [_tp]
        pts: set[int] = set()
        for _i in _tp:
            if _i == "all":
                return None
            if isinstance(_i, bool):
                continue
            if isinstance(_i, int):
                pts.add(_i)
            elif isinstance(_i, str) and _i.lstrip("-").isdigit():
                pts.add(int(_i))
        return pts or None

    def _return_subtree_vids(self, func_vid: int) -> set[int]:
        """Vids inside the return-expression subtrees of *func_vid* (Fix 224b).
        Memoized per function; nested functions' returns are excluded."""
        memo = getattr(self, "_ret_subtree_memo", None)
        if memo is None:
            memo = self._ret_subtree_memo = {}
        if func_vid in memo:
            return memo[func_vid]
        rets: list[int] = []
        stk = [func_vid]
        seen: set[int] = set()
        while stk:
            x = stk.pop()
            if x in seen:
                continue
            seen.add(x)
            xl = _vattr(self.graph.vs[x], "label", "")
            if x != func_vid and xl == NodeLabel.FUNCTION.value:
                continue
            if xl == NodeLabel.RETURN.value:
                rets.append(x)
            for lb in ("own", "ast"):
                for e in self._edge_out(x, lb):
                    stk.append(e.target)
        vids: set[int] = set()
        for r in rets:
            stk = [r]
            while stk:
                x = stk.pop()
                if x in vids:
                    continue
                vids.add(x)
                for e in self._edge_out(x, "ast"):
                    stk.append(e.target)
        memo[func_vid] = vids
        return vids

    def _is_call_of(self, node: int, F: int, fname: str = "") -> int | None:
        """Return *node* if it is a call operator resolving to function F
        (exact use-edge target first, bare-name fallback for same-name
        stubs), else None."""
        nv = self.graph.vs[node]
        if (_vattr(nv, "label", "") != NodeLabel.OPERATOR.value
                or _vattr(nv, "type", "") not in _CALL_TYPES):
            return None
        for ue in self._edge_out(node, "use"):
            if ue.target == F:
                return node
        if not fname:
            fname = _vattr(self.graph.vs[F], "name", "")
        if fname:
            cn = self._resolve_callee_name(node)
            if cn and cn == fname:
                return node
        return None

    def _build_callsite_frame(self, G, inner_call: int, path, context_vid=None):
        """Fix 83-style ``{param_vid: (arg_vid, call_vid)}`` frame for the
        params of function *G* at the call of *G* whose return value the walk
        is evaluating (Fix 224e leak channel #4 — see Rule 0's 224e branch).
        Returns None when *G*, its call site, or the actual-arg mapping
        cannot be derived — legacy cross-caller behavior then applies
        (recall-safe fallback)."""
        if G is None or not isinstance(G, int) or G >= self.graph.vcount():
            return None
        if G == inner_call:
            return None
        if _vattr(self.graph.vs[G], "label", "") != NodeLabel.FUNCTION.value:
            return None
        C = self._derive_callsite(G, path, context_vid)
        if C is None or C == inner_call:
            return None
        param_vids = self._find_own_children(
            G, child_label=NodeLabel.PARAMETER.value)
        if not param_vids:
            return None
        # Fix 167j mirror: drop the implicit python receiver slot so the
        # positional map does not shift onto the first real arg.
        if (any(_vattr(e, "role", "") == "receiver"
                for e in self._edge_out(C, "ast"))
                and _vattr(self.graph.vs[param_vids[0]], "name", "")
                in ("self", "cls")):
            param_vids = param_vids[1:]
        if not param_vids:
            return None
        actual_args: dict[int, int] = {}
        arg_counter = 0
        for e in self._edge_out(C, "ast"):
            if _vattr(e, "role") == "arg":
                idx = _vattr(e, "arg_index", None)
                if idx in (None, ""):
                    idx = _vattr(e, "index", None)
                actual_args[int(idx) if idx not in (None, "") else arg_counter] = e.target
                arg_counter += 1
        if not actual_args:
            return None
        formal: dict[int, int] = {}
        for pvid in param_vids:
            pv = self.graph.vs[pvid]
            pidx = _vattr(pv, "index", len(formal))
            formal[int(pidx) if pidx else len(formal)] = pvid
        frm: dict = {pvid: (actual_args[fidx], C)
                     for fidx, pvid in formal.items() if fidx in actual_args}
        if not frm:
            return None
        frm["__sig__"] = ("224e-enc", C, G)
        return frm

    def _derive_callsite(self, F: int, path, context_vid=None) -> int | None:
        """Identify the call node of F whose return value the current walk
        evaluates (Fix 224e).  Candidates: a call of F on the walk path, the
        binding-edge source of a path node (Fix 124c: callee-body
        return-expr → call node / assign consumer), or the explicit
        *context_vid* carried across a sub-pb boundary (the path alone does
        not survive `parameters_back` recursion)."""
        fname = _vattr(self.graph.vs[F], "name", "")
        if not fname:
            return None
        C = None
        for pvid in reversed(path or ()):
            if not isinstance(pvid, int) or pvid >= self.graph.vcount():
                continue
            C = self._is_call_of(pvid, F, fname)
            if C is not None:
                break
            for s in self._et(pvid, "dfg"):
                C = self._is_call_of(s, F, fname)
                if C is not None:
                    break
            if C is not None:
                break
        if C is None and isinstance(context_vid, int) and context_vid < self.graph.vcount():
            C = self._is_call_of(context_vid, F, fname)
        return C

    def _path_callsite_binding(self, param_vid: int, path, context_vid=None):
        """Fix 224e (pfSense lookup-family fixture FP-1): call-site scoping
        for parameter nodes when no AFR binding frame is active.

        Rule 0's unframed fall-through expands the parameter node's
        cross-caller dfg in-edges — ``forward_slice`` edges arrive from EVERY
        call site's actual arg — so evaluating call A's return value inherits
        call B's tainted actual (cross-call-site merge, Fix 127/84b family;
        the fixture :21 verdict came from :41's ``$_POST['d']``).  Fix 83's
        ``_afr_bindings`` frame forbids that expansion but exists only inside
        ``analyze_function_return``.  This derives the same formal→actual
        binding from the walk *path* (or the *context_vid* call node).

        Returns ``(kept_source_vids, call_vid)`` when a call site is
        identified and at least one source survives scoping, else ``None``
        (legacy cross-caller behavior — recall-safe fallback).
        """
        F = self._get_enclosing_func_vid(param_vid)
        if F is None or F == param_vid:
            return None
        fv = self.graph.vs[F]
        if _vattr(fv, "label", "") != NodeLabel.FUNCTION.value:
            return None
        C = self._derive_callsite(F, path, context_vid)
        if C is None:
            return None

        kept: list[int] = []
        for s in self._et(param_vid, "dfg"):
            owner = None
            for pe in self._et(s, "ast"):
                pv = self.graph.vs[pe]
                if (_vattr(pv, "label", "") == NodeLabel.OPERATOR.value
                        and _vattr(pv, "type", "") in _CALL_TYPES):
                    owner = pe
                    break
            if owner is not None and owner != C and self._is_call_of(owner, F):
                continue  # another call site's actual — the merge
            kept.append(s)
        if not kept:
            return None
        return kept, C

    def _find_assign_rhs_call(self, lhs_vid: int) -> int | None:
        """Find the RHS call operator of an assignment whose LHS is *lhs_vid*.

        If ``lhs_vid`` is an identifier that is the LHS of an assignment,
        and the RHS is a function/method call, return the RHS operator vid.
        Otherwise return None.
        """
        # Walk AST parents to find an assign operator
        for parent_vid in self._ef(lhs_vid, "ast"):
            pass  # _ef gives edges FROM vid, but we need edges TO vid
        # Use incoming AST edges
        for parent_vid in self._et(lhs_vid, "ast"):
            pv = self.graph.vs[parent_vid]
            if (_vattr(pv, "label", "") == NodeLabel.OPERATOR.value
                    and _vattr(pv, "type", "") in ("assign", "aug_assign")):
                # Found the assign operator — look for RHS child
                for child_vid in self._ef(parent_vid, "ast"):
                    cv = self.graph.vs[child_vid]
                    if (_vattr(cv, "label", "") == NodeLabel.OPERATOR.value
                            and _vattr(cv, "type", "") in _CALL_TYPES):
                        return child_vid
        return None

    def _ef(self, vid: int, label: str) -> list[int]:
        """edges FROM vid with given label → target vids"""
        return self._esrc.get(label, {}).get(vid, [])

    def _et(self, vid: int, label: str) -> list[int]:
        """edges TO vid with given label → source vids"""
        return self._etgt.get(label, {}).get(vid, [])

    def _has_user_input_annotation(self, param_vid: int) -> bool:
        """Check if a parameter node has a user-input annotation (e.g. @RequestParam).

        Looks for own edges from param to annotation nodes whose name is in
        _USER_INPUT_PARAM_ANNOTATIONS.
        """
        for e in self._edge_out(param_vid, "own"):
            ann = self.graph.vs[e.target]
            ann_name = _vattr(ann, "name", "")
            if ann_name in _USER_INPUT_PARAM_ANNOTATIONS:
                return True
        return False

    def _get_context(self, vid: int) -> int | None:
        """Walk up own edges to find enclosing function/file vid."""
        cur, seen = vid, set()
        while cur is not None and cur not in seen:
            seen.add(cur)
            label = _vattr(self.graph.vs[cur], "label", "")
            if label in (NodeLabel.FUNCTION.value, NodeLabel.FILE.value):
                return cur
            inc = self._edge_in(cur, "own")
            cur = inc[0].source if inc else None
        return None

    def _get_ast_parent(self, vid: int) -> int | None:
        """从 vid 沿 ast 边反向找直接父节点（ast[source=parent, target=vid]）。"""
        inc = self._edge_in(vid, "ast")
        return inc[0].source if inc else None

    def get_enclosing_branch(self, vid: int) -> int | None:
        """从 vid 向上搜索，返回包含该节点最近的 branch 节点 vid。

        搜索逻辑：
        1. 先沿 ast 反向走到 own 边的 target（顶层语句）
        2. 再沿 own 反向找到最近的 branch
        3. 如果中间遇到 branch/function/file，直接判定

        own 边方向是 parent own→ child，反向查找即 _target=cur 的 own 边。
        ast 边方向是 parent ast→ child，反向查找即 _target=cur 的 ast 边。
        """
        cur, seen = vid, set()
        for _ in range(30):
            if cur is None or cur in seen:
                return None
            seen.add(cur)
            label = _vattr(self.graph.vs[cur], "label", "")
            if label == NodeLabel.BRANCH.value:
                return cur
            if label in (NodeLabel.FUNCTION.value, NodeLabel.FILE.value):
                return None
            # 先检查是否是 own target（顶层语句），沿 own 反向
            own_inc = self._edge_in(cur, "own")
            if own_inc:
                cur = own_inc[0].source
            else:
                # 不在 own target 上，沿 ast 反向找父节点
                cur = self._get_ast_parent(cur)
        return None

    _NEGATED_BRANCH_TYPES = frozenset({"else", "default"})

    def _get_enclosing_func_vid(self, vid: int) -> int | None:
        """Return the vid of the nearest ancestor FUNCTION node, or None.

        Fix 128 (CVE-2026-111217 perf): memoized per vid — the def-chain
        fallback (42-family) calls this once per same-name candidate per
        PB frame; Fix 123/124's denser graph multiplied those frames and
        the unmemoized 30-hop walk dominated the osticket anchor run.
        Pure function of the (immutable-during-analysis) graph."""
        _m = getattr(self, "_enclosing_func_memo", None)
        if _m is None:
            _m = self._enclosing_func_memo = {}
        if vid in _m:
            return _m[vid]
        r = self._get_enclosing_func_impl(vid)
        _m[vid] = r
        return r

    def _get_enclosing_func_impl(self, vid: int) -> int | None:
        cur = vid
        seen: set[int] = set()
        for _ in range(30):
            if cur is None or cur in seen:
                break
            seen.add(cur)
            label = _vattr(self.graph.vs[cur], "label", "")
            if label == NodeLabel.FUNCTION.value:
                return cur
            if label == NodeLabel.FILE.value:
                return None
            # Walk up via OWN edges (incoming, i.e., parent owns child)
            own_in = self._edge_in(cur, "own")
            if own_in:
                cur = own_in[0].source
            else:
                # Parameter nodes are connected via AST edges, not OWN.
                # Try the AST parent as fallback.
                ast_in = self._edge_in(cur, "ast")
                if ast_in:
                    cur = ast_in[0].source
                else:
                    break
        return None

    def get_branch_chain(self, vid: int) -> list[int]:
        """从 vid 向上搜索，返回 vid 到最近的 function/file 之间
        经过的所有 branch 节点（按从内到外排序）。

        注意：else/default 分支不会继承其父 if/switch 的条件约束，
        所以遇到 else/default 时停止向上收集（不包含父 if/switch）。

        例如：vid 在 else 内部，返回 [else_branch_vid]（不含 if_branch）。

        Fix 128 (CVE-2026-111217 perf): memoized per vid (tuple snapshot,
        fresh list per hit). Called per def-chain candidate per PB frame;
        pure walk over the immutable graph."""
        _m = getattr(self, "_branch_chain_memo", None)
        if _m is None:
            _m = self._branch_chain_memo = {}
        got = _m.get(vid)
        if got is not None:
            return list(got)
        result = self._get_branch_chain_impl(vid)
        _m[vid] = tuple(result)
        return result

    def _get_branch_chain_impl(self, vid: int) -> list[int]:
        result: list[int] = []
        cur, seen = vid, set()
        stop_at_parent = False
        for _ in range(30):
            if cur is None or cur in seen:
                break
            seen.add(cur)
            label = _vattr(self.graph.vs[cur], "label", "")
            if label in (NodeLabel.FUNCTION.value, NodeLabel.FILE.value):
                break
            if label == NodeLabel.BRANCH.value:
                btype = _vattr(self.graph.vs[cur], "type", "").lower()
                result.append(cur)
                # else/default 不继承父 if/switch 的条件
                if btype in self._NEGATED_BRANCH_TYPES:
                    break
            own_inc = self._edge_in(cur, "own")
            if own_inc:
                # Check if any branch has this node as its condition
                # (ast edge with role='condition'). If so, include that
                # branch in the chain — needed for JS/TS where condition
                # nodes may be owned by function rather than branch.
                found_branch = False
                for ae in self._edge_in(cur, "ast"):
                    if _vattr(ae, "role", "") == "condition":
                        src = self.graph.vs[ae.source]
                        if _vattr(src, "label", "") == NodeLabel.BRANCH.value:
                            btype = _vattr(src, "type", "").lower()
                            result.append(ae.source)
                            if btype in self._NEGATED_BRANCH_TYPES:
                                found_branch = True
                                break
                if found_branch:
                    break
                cur = own_inc[0].source
            else:
                cur = self._get_ast_parent(cur)
        return result

    def is_inside_branch(self, vid: int, branch_type: str | None = None) -> bool:
        """判断 vid 是否在 branch 节点内部。

        可选参数 ``branch_type`` 用于过滤特定类型的 branch，匹配逻辑为
        大小写不敏感地比较 branch 节点 ``attrs.type``（如 "if"/"switch"）
        或 ``attrs.raw_type``（如 "If"/"Switch"）。未指定则只要在任意 branch
        内即返回 True。
        """
        chain = self.get_branch_chain(vid)
        if not branch_type:
            return bool(chain)
        wanted = branch_type.lower()
        for bvid in chain:
            attrs = _vattr(self.graph.vs[bvid], "attrs", {}) or {}
            btype = attrs.get("type") if isinstance(attrs, dict) else None
            rtype = attrs.get("raw_type") if isinstance(attrs, dict) else None
            if (isinstance(btype, str) and btype.lower() == wanted) or \
               (isinstance(rtype, str) and rtype.lower() == wanted):
                return True
        return False

    # -- Branch constraint checking --------------------------------------------

    def _is_in_ternary_iffalse(self, vid: int, ternary_vid: int) -> bool:
        """检查 vid 是否在 ternary branch 的 iffalse 分支下。

        从 ternary 的 iffalse 子节点向下 BFS（沿所有边类型），
        如果能到达 vid 则认为 vid 在 iffalse 分支内。
        """
        # 找到 ternary 的 iffalse 子节点
        iffalse_vids = set()
        for e in self.graph.es.select(
            _source=ternary_vid, label="ast"
        ):
            if _vattr(e, "role", "") == "iffalse":
                iffalse_vids.add(e.target)

        if not iffalse_vids:
            return False

        # BFS 沿所有边（正向）向下
        visited = set(iffalse_vids)
        queue = list(iffalse_vids)
        while queue:
            cur = queue.pop(0)
            if cur == vid:
                return True
            # Fix 170 (perf): igraph-native out-neighbours (O(deg)) instead
            # of a Python-level scan of the whole edge table per BFS step.
            for tgt in self._successors_all(cur):
                if tgt not in visited:
                    visited.add(tgt)
                    queue.append(tgt)
        return False

    def _get_condition_root(self, branch_vid: int) -> int | None:
        """Get the condition expression root node vid from a branch."""
        for e in self._edge_out(branch_vid, "ast"):
            if _vattr(e, "role", "") == "condition":
                return e.target
        # PHP normalizer emits the if-condition as a plain ast child
        # (usually the binary_op / unary_op expression) without a
        # "condition" role. Fall back to the first ast child that is an
        # operator/expression node rather than a statement.
        _fallback = None
        for e in self._edge_out(branch_vid, "ast"):
            t_type = _vattr(self.graph.vs[e.target], "type", "")
            if t_type in ("binary_op", "unary_op", "expression", "boolean_op"):
                return e.target
            if _fallback is None:
                _fallback = e.target
        return _fallback

    def _subtree_contains_name(self, root_vid: int, var_name: str,
                               depth: int = 0, visited: set | None = None,
                               follow_dfg: bool = True) -> bool:
        """Recursively check if var_name appears anywhere in the AST subtree."""
        if depth > 8 or not var_name:
            return False
        if visited is None:
            visited = set()
        if root_vid in visited:
            return False
        visited.add(root_vid)

        node_name = _vattr(self.graph.vs[root_vid], "name", "")
        if node_name == var_name:
            return True

        # Walk AST children
        for e in self._edge_out(root_vid, "ast"):
            if self._subtree_contains_name(e.target, var_name, depth + 1, visited, follow_dfg):
                return True
        # Walk DFG edges (Java normalizer may link via DFG)
        # Guard-semantic matching (Fix 46): pass follow_dfg=False —
        # the DFG layer links sibling member reads of the same object
        # ($POST->rackid dfg-> $POST->deviceid), so a guard on rackid
        # would spuriously "contain" deviceid. A guard condition must
        # lexically reference the variable (AST scope only).
        if follow_dfg:
            for e in self._edge_out(root_vid, "dfg"):
                if self._subtree_contains_name(e.target, var_name, depth + 1, visited, follow_dfg):
                    return True
        # Walk member edges (method chaining: matcher(cb) links cb)
        for e in self._edge_out(root_vid, "member"):
            if self._subtree_contains_name(e.target, var_name, depth + 1, visited, follow_dfg):
                return True
        return False

    def _php_preg_pattern_fully_anchored(self, call_vid: int) -> bool:
        """Fix 162d (CVE-2026-62643): is the ``preg_match`` pattern at
        ``call_vid`` a full-string validator (``^...$`` both anchors)?

        Mirrors the anchoring discipline ``check_branch_constraint``
        already applies to regex BRANCH guards (``^`` and ``$`` anchors
        mean the pattern constrains the WHOLE string).  A prefix-anchored
        pattern validates only the prefix — ``if (!preg_match(
        '~^https?://~i', $realurl))`` proves the SCHEME while host and
        path stay attacker-controlled, which is exactly the Roundcube
        modcss SSRF surface (is_local_url bypass family).  Dynamic
        (non-const) patterns carry no anchoring evidence and are not
        credited.  Returns False on any parse doubt.
        """
        try:
            pat_vid = None
            for ae in self._edge_out(call_vid, "ast"):
                if str(_vattr(ae, "arg_index", "") or "") == "0":
                    pat_vid = ae.target
                    break
            if pat_vid is None:
                for ae in self._edge_out(call_vid, "ast"):
                    if _vattr(ae, "role", "") == "arg":
                        pat_vid = ae.target
                        break
            if pat_vid is None:
                return False
            pv = self.graph.vs[pat_vid]
            if _vattr(pv, "label", "") != NodeLabel.CONST.value:
                return False
            raw = str(_vattr(pv, "name", "") or "").strip("'\"")
            if len(raw) < 3:
                return False
            delim = raw[0]
            if delim.isalnum() or delim in ("\\", " "):
                return False
            closing = delim
            if delim in "([{<":
                closing = ")]}>"["([{<".index(delim)]
            end = raw.rfind(closing)
            if end <= 0:
                return False
            pattern = raw[1:end]
            return pattern.startswith("^") and pattern.endswith("$")
        except Exception:
            return False

    def _check_validation_call_matches(self, call_vid: int, call_name: str, var_name: str) -> bool:
        """Check if a validation call references *var_name*."""
        # Fix 162d (CVE-2026-62643): preg_match only validates the whole
        # value when its pattern is anchored at both ends.  Prefix-only
        # patterns (scheme/host prefix checks) must not be credited as
        # function-level guards — see _php_preg_pattern_fully_anchored.
        if call_name == "preg_match" and not self._php_preg_pattern_fully_anchored(call_vid):
            return False
        if call_name == "check_input_parameter":
            _ai = 0
            for ae in self._edge_out(call_vid, "ast"):
                if _vattr(ae, "role") == "arg":
                    _arg_val = _vattr(self.graph.vs[ae.target], "value", "") or _vattr(self.graph.vs[ae.target], "name", "")
                    if _ai == 0 and _arg_val:
                        _vn = var_name.rsplit(".", 1)[-1] if "." in var_name else var_name
                        if str(_arg_val).strip("'\"") == _vn:
                            return True
                    _ai += 1
        else:
            for ae in self._edge_out(call_vid, "ast"):
                if _vattr(ae, "role") == "arg":
                    if self._subtree_contains_name(ae.target, var_name,
                                                   follow_dfg=False):
                        return True
        return False

    def _check_file_scope_validation(self, v_file: str, v_lineno: int, var_name: str) -> bool:
        """Check standalone validation calls in the same file before v_lineno."""
        if not v_file:
            return False
        import bisect
        op_list = self._nfile_lineno.get((NodeLabel.OPERATOR.value, v_file), [])
        idx = bisect.bisect_left(op_list, (v_lineno, 0))
        for _, ov in op_list[:idx]:
            ov_type = _vattr(self.graph.vs[ov], "type", "")
            ov_name = _vattr(self.graph.vs[ov], "name", "")
            if ov_type not in _CALL_TYPES or ov_name not in _TYPE_VALIDATION_FUNCS:
                continue
            if self._check_validation_call_matches(ov, ov_name, var_name):
                return True
        return False

    def _validation_call_ops(self, file_path: str) -> list[tuple[int, int, str]]:
        """Fix 184 (perf)：按文件缓存 type-validation 调用节点索引。

        `_has_function_level_guard` step 4 原先对 guard 行之前的**所有**
        operator 节点逐个做两次 ``graph.vs[]`` 属性取（3000 行 PHP 文件动辄
        上万节点），而该函数被 ``_parameters_back_impl`` 的 10 处调用点反复
        触发 —— CI 扫描因此退化成二次复杂度（php-only 400 秒级 → 小时级）。
        这里只保留与原逻辑完全相同的判据（type ∈ _CALL_TYPES 且
        name ∈ _TYPE_VALIDATION_FUNCS），每文件构建一次。
        """
        ops = self._val_call_ops_by_file.get(file_path)
        if ops is None:
            ops = []
            for _ln, _vid in self._nfile_lineno.get((NodeLabel.OPERATOR.value, file_path), []):
                _v = self.graph.vs[_vid]
                if _vattr(_v, "type", "") not in _CALL_TYPES:
                    continue
                _nm = _vattr(_v, "name", "")
                if _nm in _TYPE_VALIDATION_FUNCS:
                    ops.append((_ln, _vid, _nm))
            self._val_call_ops_by_file[file_path] = ops
        return ops

    def _has_function_level_guard(self, vid: int, var_name: str) -> bool:
        """Check if *any* branch in the same function contains a guard
        function call (from ``_TYPE_VALIDATION_FUNCS``) that references
        ``var_name``.

        This catches the Django "post-guard" pattern::

            url = form.cleaned_data["url"]
            if not url_has_allowed_host_and_scheme(url, ...):
                url = safe_default
            redirect(url)   # outside the if-block, but guarded

        The guard at the if-condition sanitises ``url`` even though the
        sink is not inside the guard's branch.

        Uses ``self._nfile_lineno`` for O(nodes_in_same_file) lookup instead
        of iterating the full node list.
        """
        import bisect

        v_file = _vattr(self.graph.vs[vid], "file_path", "") or _vattr(self.graph.vs[vid], "path", "")
        v_lineno = int(_vattr(self.graph.vs[vid], "lineno", 0) or 0)

        # 1. Find the enclosing function using file-indexed lookup.
        func_vid = None
        if v_file:
            func_list = self._nfile_lineno.get((NodeLabel.FUNCTION.value, v_file), [])
            # All funcs in this file with lineno <= v_lineno; pick the closest
            # Use bisect to find the insertion point for v_lineno
            # func_list is sorted by (lineno, vid)
            idx = bisect.bisect_right(func_list, (v_lineno, float('inf')))
            for i in range(idx - 1, -1, -1):
                fv_lineno, fv = func_list[i]
                if fv_lineno <= v_lineno:
                    func_vid = fv
                    break  # closest (highest lineno ≤ v_lineno)
        branch_vids: list[int] = []
        if func_vid is None:
            # No enclosing function — for global-scope code, still check
            # branches in the same file with lineno <= vid's lineno.
            if v_file:
                branch_list = self._nfile_lineno.get((NodeLabel.BRANCH.value, v_file), [])
                idx = bisect.bisect_right(branch_list, (v_lineno, float('inf')))
                branch_vids = [bv for _, bv in branch_list[:idx]]
            if not branch_vids:
                # Also check for standalone validation calls (not in branches)
                # at file scope, before the source detection point.
                return self._check_file_scope_validation(v_file, v_lineno, var_name)
        else:
            # 2. Collect all branch nodes in the same file after func's lineno.
            fv_lineno = int(_vattr(self.graph.vs[func_vid], "lineno", 0) or 0)
            if v_file:
                branch_list = self._nfile_lineno.get((NodeLabel.BRANCH.value, v_file), [])
                idx_start = bisect.bisect_left(branch_list, (fv_lineno, 0))
                branch_vids = [bv for _, bv in branch_list[idx_start:]]

        # 3. For each branch, check if its condition contains a guard call
        #    whose arguments reference var_name.
        for bvid in branch_vids:
            cond_vid = self._get_condition_root(bvid)
            if cond_vid is None:
                continue
            # Walk the ENTIRE condition subtree.  Guards frequently sit
            # deep inside compound boolean conditions, e.g.
            #   if (!isset($_POST['v']) || empty($_POST['v'])
            #       || !pts_strings::is_version($_POST['v'])) { $proceed = false; }
            # The previous shallow search (condition root + one unary_op
            # level) missed such guards and reported the sink as a FP.
            search_vids: list[int] = []
            stack = [cond_vid]
            while stack:
                sv = stack.pop()
                search_vids.append(sv)
                for ce in self._edge_out(sv, "ast"):
                    stack.append(ce.target)

            for sv in search_vids:
                sv_type = _vattr(self.graph.vs[sv], "type", "")
                sv_name = _vattr(self.graph.vs[sv], "name", "")
                if (sv_type in _CALL_TYPES
                        and sv_name in _TYPE_VALIDATION_FUNCS):
                    # Special case: check_input_parameter takes the key name
                    # as a string literal (arg0), not as a variable.
                    # Match var_name against the string value.
                    if sv_name == "check_input_parameter":
                        _ai = 0
                        for ae in self._edge_out(sv, "ast"):
                            if _vattr(ae, "role") == "arg":
                                _arg_val = _vattr(self.graph.vs[ae.target], "value", "") or _vattr(self.graph.vs[ae.target], "name", "")
                                if _ai == 0 and _arg_val:
                                    _vn = var_name.rsplit(".", 1)[-1] if "." in var_name else var_name
                                    if str(_arg_val).strip("'\"") == _vn:
                                        return True
                                _ai += 1
                        continue
                    # Fix 162d (CVE-2026-62643): preg_match is only a
                    # full-content validator when its pattern is anchored
                    # at BOTH ends (^...$) — the same discipline
                    # check_branch_constraint applies to regex branch
                    # guards.  Prefix-anchored patterns validate only the
                    # prefix: `!preg_match('~^https?://~i', $realurl)`
                    # proves the scheme while host/path stay
                    # attacker-controlled (Roundcube modcss SSRF surface);
                    # the write-side counterpart
                    # `preg_match('/^https?:\/\//i', $attrib['href'])`
                    # gated the session-stored URL the same way.
                    if (sv_name == "preg_match"
                            and not self._php_preg_pattern_fully_anchored(sv)):
                        continue
                    # Check if the call references var_name.  Do NOT require
                    # role=="arg" edges: the PHP normalizer emits call
                    # arguments (and static method-name nodes) as plain ast
                    # children with empty roles, which made every guard-arg
                    # match silently fail for PHP.  Walking the whole call
                    # subtree is equivalent for validation calls because
                    # their callee names never equal a data variable name.
                    if self._subtree_contains_name(sv, var_name,
                                                    follow_dfg=False):
                        return True

        # 4. Fallback: check standalone validation calls (not in branches)
        #    at the same file/scope before the source detection point.
        #    This catches patterns like:
        #      check_input_parameter('dl', $_GET, false, '/^[a-f0-9]{32}$/');
        #      if (!empty($_GET['dl']) && ...) { echo file_get_contents(...); }
        _guard_vid = vid
        if func_vid is not None:
            _guard_vid = func_vid
        _gv_file = _vattr(self.graph.vs[_guard_vid], "file_path", "") or _vattr(self.graph.vs[_guard_vid], "path", "")
        # Use the ORIGINAL vid's lineno (not func_vid's) as the threshold,
        # because the guard must appear BEFORE the source detection point,
        # not before the function definition.
        _gv_lineno = _vattr(self.graph.vs[vid], "lineno", 0)
        # If file_path is empty (e.g. for property/member nodes), try
        # to inherit it from the member-chain parent or AST owner.
        if not _gv_file:
            for me in self._edge_in(_guard_vid, EdgeLabel.MEMBER.value):  # Fix 170 (perf)
                _pf = _vattr(self.graph.vs[me.source], "file_path", "") or _vattr(self.graph.vs[me.source], "path", "")
                if _pf:
                    _gv_file = _pf
                    if not _gv_lineno:
                        _gv_lineno = _vattr(self.graph.vs[me.source], "lineno", 0)
                    break
        if not _gv_file:
            for oe in self._edge_in(_guard_vid, EdgeLabel.OWN.value):  # Fix 170 (perf)
                _pf = _vattr(self.graph.vs[oe.source], "file_path", "") or _vattr(self.graph.vs[oe.source], "path", "")
                if _pf:
                    _gv_file = _pf
                    break
        if _gv_file:
            import bisect as _bisect2
            # Fix 184 (perf)：只遍历本文件里的 type-validation 调用点（原实现扫
            # 全文件 operator 且每次切片复制），判据与过滤保持原样。
            op_list = self._validation_call_ops(_gv_file)
            _gv_ln_int = int(_gv_lineno or 0)
            idx = _bisect2.bisect_left(op_list, (_gv_ln_int, 0))
            # Fix 187c (CVE-2026-111219 pfSense): when the use site sits
            # inside a function and the name is a function-local variable,
            # the standalone-guard scan is bounded to the ENCLOSING function.
            # PHP/Python locals are per-function: an ``is_numeric($x['k'])``
            # in an earlier function of the same file says nothing about a
            # same-named local of a later function.  Observed: vpn.inc:148
            # ``is_numeric($pppoecfg['n_pppoe_maxlogin'])`` (vpn_pppoe_configure)
            # was credited as a post-guard for the ``&$pppoecfg`` parameter of
            # vpn_pppoe_updatesecret (:261) — the ``$pppoecfg['username']``
            # leg of the mpd.secret write (:285) resolved code=-1 and the
            # explode() passthrough fell to "return inconclusive".  Superglobals
            # ($_GET/$_POST/...) are request-scoped, not function-scoped — they
            # keep the whole-file window (pre-existing behaviour, anchor-safe).
            # So do attribute / subscript chains (``self.url``, ``$this->x``,
            # ``$arr['k']``): object state is shared across methods, and the
            # old window is the only thing that credits a guard in a sibling
            # method.  Only a plain local gets the function-bounded window.
            _lo_int = 0
            _vn = str(var_name)
            if (func_vid is not None
                    and not _vn.startswith("$_")
                    and not any(_c in _vn for _c in (".", "->", "["))):
                _lo_int = int(_vattr(self.graph.vs[func_vid], "lineno", 0) or 0)
            i0 = _bisect2.bisect_left(op_list, (_lo_int, 0))
            for i in range(i0, idx):
                _, ov, ov_name = op_list[i]
                if self._check_validation_call_matches(ov, ov_name, var_name):
                    return True
        return False

    def check_branch_constraint(self, branch_vid: int, var_name: str) -> bool:
        """Check if the branch condition constrains var_name to a safe value.

        Returns True if:
        - $x == "fixed" (variable compared to constant with ==)
        - $x == "a" || $x == "b" (enum via OR of ==)
        - is_numeric($x) / ctype_digit($x) etc. (type validator)
        - switch case with fixed condition value
        - re.match anchored regex, Python str.isdigit etc.
        """
        btype = _vattr(self.graph.vs[branch_vid], "type", "")
        # Fix 78i (CVE-2026-41478): a foreach loop head is NOT a guard.  The
        # "condition" of a foreach branch is the iterable expression
        # (`for (const [k, v] of Object.entries(tainted))`, PHP `foreach ($t
        # as $k => $v)`); entering the loop body proves nothing about any
        # variable's value.  Running the iterable through the guard logic
        # (esp. the Fix 20a safe-predicate path, whose _subtree_contains_name
        # follows dfg edges from the tainted argument) made the foreach
        # "constrain" EVERY variable name reachable from the iterable —
        # observed live returning True for unrelated loop-body vars
        # ('table', 'Error', …) and hiding the syncInfos → for-of →
        # db.query SQLi chain.  Gate the branch type, not the var name.
        if btype == "foreach":
            return False
        # Fix 34f: fast fail -- if the branch condition text is known and
        # does not mention var_name, it cannot constrain it.  CVE-2026-108970:
        # "if ($database->addNewUser(...))" was treated as constraining
        # $subbranch (an argument inside the block), returning
        # uncontrollable and hiding the INSERT injection.  A condition
        # that is a plain call whose result is unrelated to var_name is
        # not a sanitizer for it.
        _bcond = _vattr(self.graph.vs[branch_vid], "condition", "")
        if _bcond and var_name not in _bcond:
            # else/default branches inherit the negated condition; the
            # negation of "A()" still does not mention var_name, so the
            # fast fail holds for them too.
            return False

        # Fix 106 (CVE-2026-126482): container/element confusion.  A
        # subscripted occurrence `$out[loopid] == 2110` constrains ONLY the
        # loopid element — it says nothing about the rest of the array.
        # Matching by bare name let this enum-of-constants condition veto
        # the WHOLE $out container and killed the 835-upload taint chain
        # ($out['our_claim_id'] written inside that branch by ParseERA).
        # Strip all `$var[...]` / `$var{...}` / `$var->prop` occurrences;
        # if the name survives nowhere else, the branch does not constrain
        # the container variable itself.  The survival check is
        # word-boundary aware: `$seg[int] == HE` must not be kept alive by
        # the unrelated longer name `$segid` in the same condition.
        if _bcond and var_name in _bcond:
            _stripped = re.sub(
                re.escape(var_name) + r"\s*(\[[^\]]*\]|\{[^}]*\}|->\s*\w+)",
                "", _bcond)
            if not re.search(re.escape(var_name) + r"(?!\w)", _stripped):
                return False

        # Wildcard branches: else and default normally don't constrain.
        # EXCEPTION: else of a != branch — the else means == (constraining).
        # e.g. if (strcmp(x, "rm") != 0) { ... } else { BLOCKED }
        # In this case, the else branch inherits the NEGATED condition,
        # and != negated is ==, which IS a safe constraint.
        if btype in self._NEGATED_BRANCH_TYPES:
            if btype == "else":
                # Find parent if branch via own or ast edge
                # (C normalizer uses ast with role=iffalse;
                #  PHP/JS may use own)
                parent_if_vid = None
                for lbl in ("own", "ast"):
                    for e in self.graph.es.select(
                        _target=branch_vid, label=lbl
                    ):
                        p = self.graph.vs[e.source]
                        if _vattr(p, "label") == NodeLabel.BRANCH.value \
                                and _vattr(p, "type") == "if":
                            parent_if_vid = e.source
                            break
                    if parent_if_vid is not None:
                        break
                if parent_if_vid is not None:
                    parent_cond = self._get_condition_root(parent_if_vid)
                    if parent_cond is not None:
                        pname = _vattr(self.graph.vs[parent_cond], "name", "")
                        ptype = _vattr(self.graph.vs[parent_cond], "type", "")
                        # != or !== negated → ==, which is a safe constraint.
                        # _check_condition_node returns False for != directly,
                        # so we extract left/right and check as if it were ==.
                        if pname in ("!=", "!=="):
                            left_vid, right_vid = None, None
                            for e in self.graph.es.select(
                                _source=parent_cond, label="ast"
                            ):
                                role = _vattr(e, "role", "")
                                if role == "left":
                                    left_vid = e.target
                                elif role == "right":
                                    right_vid = e.target
                            if left_vid is not None and right_vid is not None:
                                left_name = _vattr(
                                    self.graph.vs[left_vid], "name", "")
                                right_label = _vattr(
                                    self.graph.vs[right_vid], "label", "")
                                right_name = _vattr(
                                    self.graph.vs[right_vid], "name", "")
                                # var == const (negated !=)
                                if left_name == var_name and right_label in (
                                        NodeLabel.CONST.value,
                                        NodeLabel.IDENTIFIER.value):
                                    return True
                                if right_name == var_name:
                                    left_label = _vattr(
                                        self.graph.vs[left_vid], "label", "")
                                    if left_label in (
                                            NodeLabel.CONST.value,
                                            NodeLabel.IDENTIFIER.value):
                                        return True
                                # strcmp(var, const) == 0 (negated !=)
                                left_type = _vattr(
                                    self.graph.vs[left_vid], "type", "")
                                if (left_type == "call"
                                        and left_name in (
                                            "strcmp", "strncmp", "memcmp",
                                            "strcasecmp", "strncasecmp")):
                                    cmp_args = [
                                        e.target for e in self.graph.es.select(
                                            _source=left_vid, label="ast")
                                        if _vattr(e, "role") == "arg"]
                                    if len(cmp_args) >= 2:
                                        a0 = _vattr(
                                            self.graph.vs[cmp_args[0]], "name", "")
                                        a1l = _vattr(
                                            self.graph.vs[cmp_args[1]], "label", "")
                                        if (a0 == var_name and a1l in (
                                                NodeLabel.CONST.value,
                                                NodeLabel.IDENTIFIER.value)):
                                            return True
            return False
        if btype == "case":
            cond_vid = self._get_condition_root(branch_vid)
            if cond_vid is not None:
                cond_name = _vattr(self.graph.vs[cond_vid], "name", "")
                cond_label = _vattr(self.graph.vs[cond_vid], "label", "")
                # MatchStar / MatchAs without pattern → wildcard
                if cond_label == NodeLabel.CONST.value and cond_name.strip("'\"") == "_":
                    return False

        cond_vid = self._get_condition_root(branch_vid)
        if cond_vid is None:
            return False
        return self._check_condition_node(cond_vid, var_name, depth=0)

    def _check_condition_node(self, cond_vid: int, var_name: str, depth: int = 0) -> bool:
        """Recursively analyze a condition sub-tree node."""
        if depth > 5:
            return False

        label = _vattr(self.graph.vs[cond_vid], "label", "")
        name = _vattr(self.graph.vs[cond_vid], "name", "")
        ntype = _vattr(self.graph.vs[cond_vid], "type", "")

        # BinaryOp: ==, ===, !=, !==, ||, &&, <, >, etc.
        if label == NodeLabel.OPERATOR.value and ntype == OperatorType.BINARY_OP.value:
            # Determine actual operator — normalizers differ:
            # - PHP/JS/Java/Go/Python: name = operator ("==", "||", etc.)
            # - Ruby: name = whole expression ("target == 'ls'"), operator in "text" attr
            actual_op = name
            if name not in ("==", "===", "!=", "!==", "||", "&&", "<", ">", "<=", ">="):
                text_attr = _vattr(self.graph.vs[cond_vid], "text", "")
                for op in _SAFE_CONSTRAINT_OPS | {"||", "&&"}:
                    if op in text_attr or op in name:
                        actual_op = op
                        break

            if actual_op in _SAFE_CONSTRAINT_OPS:
                # == or === : one side must be var_name, other must be constant
                left_vid, right_vid = None, None
                operand_vids = []  # fallback: Ruby uses OPERAND role
                for e in self._edge_out(cond_vid, "ast"):
                    role = _vattr(e, "role", "")
                    if role == "left":
                        left_vid = e.target
                    elif role == "right":
                        right_vid = e.target
                    elif role == "operand":
                        operand_vids.append(e.target)
                # Fallback: if no left/right, use first two operand children
                if left_vid is None and len(operand_vids) >= 2:
                    left_vid, right_vid = operand_vids[0], operand_vids[1]
                if left_vid is None or right_vid is None:
                    return False
                # Check if either side references var_name
                left_name = _vattr(self.graph.vs[left_vid], "name", "")
                right_name = _vattr(self.graph.vs[right_vid], "name", "")
                right_label = _vattr(self.graph.vs[right_vid], "label", "")
                left_label = _vattr(self.graph.vs[left_vid], "label", "")

                if left_name == var_name and right_label in (NodeLabel.CONST.value, NodeLabel.IDENTIFIER.value):
                    # Fix 143t (CVE-2026-129448): a comparison against a
                    # null-family literal is a reference/identity check,
                    # not a value constraint.  `if (baos == null)` says
                    # nothing about the CONTENT of the object baos refers
                    # to — and it certainly must not poison the walk of
                    # the condition's own operand (xmlrpc
                    # ByteArrayParser.characters: the null-guard's baos
                    # identifier IS in the 143e write-back web; Rule 6
                    # returned -1 'branch constraint' and killed the
                    # whole writeBuffer→baos.write leg).  Sound for every
                    # language: in none of them does `x == null` fix x's
                    # payload to a safe constant.
                    _rn = str(right_name).strip("'\"").lower()
                    if _rn in ("null", "none", "nil", "undefined"):
                        return False
                    return True  # var == constant
                if right_name == var_name and left_label in (NodeLabel.CONST.value, NodeLabel.IDENTIFIER.value):
                    _ln = str(left_name).strip("'\"").lower()
                    if _ln in ("null", "none", "nil", "undefined"):
                        return False
                    return True  # constant == var

                # strcmp(var, const) == 0 → var is constrained to const
                # Pattern: left is a call to strcmp/memcmp/etc.,
                # right is a constant 0 (or NULL/false).
                # The first arg of strcmp must be var_name, second must be constant.
                left_label_type = _vattr(self.graph.vs[left_vid], "type", "")
                if left_label in (NodeLabel.OPERATOR.value,) and left_label_type == "call":
                    callee = left_name  # already resolved from name attr
                    if callee in ("strcmp", "strncmp", "memcmp", "strcasecmp",
                                 "strncasecmp"):
                        # Extract strcmp args
                        cmp_args = []
                        for ce in self._edge_out(left_vid, "ast"):
                            if _vattr(ce, "role") == "arg":
                                cmp_args.append(ce.target)
                        if len(cmp_args) >= 2:
                            arg0_name = _vattr(self.graph.vs[cmp_args[0]], "name", "")
                            arg1_label = _vattr(self.graph.vs[cmp_args[1]], "label", "")
                            arg1_name = _vattr(self.graph.vs[cmp_args[1]], "name", "")
                            if (arg0_name == var_name
                                    and arg1_label in (NodeLabel.CONST.value, NodeLabel.IDENTIFIER.value)):
                                return True
                return False

            elif actual_op == "||":
                # OR: both sides must constrain → enum pattern
                for e in self._edge_out(cond_vid, "ast"):
                    if not self._check_condition_node(e.target, var_name, depth + 1):
                        return False
                return True

            elif actual_op == "&&":
                # AND: either side constrains → safe
                for e in self._edge_out(cond_vid, "ast"):
                    if self._check_condition_node(e.target, var_name, depth + 1):
                        return True
                return False

            # !=, !==, <, >, <=, >= don't constrain to safe values
            return False

        # FunctionCall / MethodCall: type validator (is_numeric, isdigit, etc.)
        if label == NodeLabel.OPERATOR.value and ntype in _CALL_TYPES:
            if name in _TYPE_VALIDATION_FUNCS:
                # Check if any arg references var_name
                for e in self._edge_out(cond_vid, "ast"):
                    if _vattr(e, "role", "") == "arg":
                        arg_name = _vattr(self.graph.vs[e.target], "name", "")
                        if arg_name == var_name:
                            return True
                # Check method receiver via member chain
                # e.g. page.isdigit() → callee 'isdigit' → member → 'page'
                for ae in self._edge_out(cond_vid, "ast"):
                    if _vattr(ae, "role", "") == "callee":
                        callee_vid = ae.target
                        for me in self._edge_in(callee_vid, "member"):
                            recv_name = _vattr(self.graph.vs[me.source], "name", "")
                            if recv_name == var_name:
                                return True
                # Check method receiver via DFG edge (Python: user_input.isdigit())
                # Python normalizer routes the receiver through a DFG edge into
                # the method_call node instead of a member edge.
                for de in self._edge_in(cond_vid, "dfg"):
                    recv_name = _vattr(self.graph.vs[de.source], "name", "")
                    if recv_name == var_name:
                        return True

            # JS/TS RegExp method calls: /regex/.test(var) or /regex/.match(var)
            # The JS normalizer stores the full expression as name (e.g. "/regex/.test").
            # The receiver (regex literal) is linked via member edge to the method_call node.
            callee_name = name.split(".")[-1] if "." in name else name
            if callee_name in ("test", "match", "search", "exec"):
                recv_vid = None
                arg_vid = None
                # Receiver is linked via member edge INTO the method_call node
                for me in self._edge_in(cond_vid, "member"):
                    recv_vid = me.source
                    break
                # Arg is the ast child with role='arg'
                for e in self._edge_out(cond_vid, "ast"):
                    if _vattr(e, "role", "") == "arg":
                        arg_vid = e.target
                        break
                # Fallback: try member or use edge source for receiver
                if recv_vid is None:
                    for me in self._edge_out(cond_vid, "member"):
                        recv_vid = me.target
                        break
                if recv_vid is not None and arg_vid is not None:
                    recv_name = _vattr(self.graph.vs[recv_vid], "name", "")
                    recv_label = _vattr(self.graph.vs[recv_vid], "label", "")
                    arg_name = _vattr(self.graph.vs[arg_vid], "name", "")
                    if (recv_label == NodeLabel.CONST.value
                            and recv_name.startswith("/") and recv_name.endswith("/")
                            and arg_name == var_name):
                        # Check if regex is anchored (starts with ^ and ends with $)
                        inner = recv_name[1:-1]  # strip outer slashes
                        # Handle flags suffix: /[0-9]+/g → pattern = [0-9]+
                        pattern = inner
                        for ch in inner[::-1]:
                            if ch in "gimsuy":
                                pattern = pattern[:-1]
                            else:
                                break
                        if pattern.startswith("^") and pattern.endswith("$"):
                            return True

            # Java Pattern.matcher().matches() / Pattern.matches()
            # e.g. validIdentifier.matcher(cb).matches()
            # The method name in graph is 'matcher.matches' or 'matches'.
            # Java method chaining means cb is nested inside matcher() subtree,
            # not a direct child of the matches() condition root.
            callee_name = name.split(".")[-1] if "." in name else name
            if callee_name == "matches":
                # Recursively search the entire condition subtree for var_name
                if self._subtree_contains_name(cond_vid, var_name, depth=0):
                    return True

            # preg_match: anchored regex without dot wildcard → safe
            if name == "preg_match":
                args = []
                for e in self._edge_out(cond_vid, "ast"):
                    if _vattr(e, "role", "") == "arg":
                        args.append(e.target)
                # args[0] = pattern, args[1] = subject
                if len(args) >= 2:
                    subject_name = _vattr(self.graph.vs[args[1]], "name", "")
                    if subject_name == var_name:
                        # 检查正则模式是否锚定
                        pat_label = _vattr(self.graph.vs[args[0]], "label", "")
                        pat_name = _vattr(self.graph.vs[args[0]], "name", "")
                        if pat_label == NodeLabel.CONST.value and pat_name:
                            # 去掉 repr 的引号，提取 PHP 正则内容
                            raw = pat_name.strip("'\"")
                            # PHP regex: /pattern/flags → 提取 pattern
                            if len(raw) >= 2 and raw[0] == '/' and raw[-1] == '/':
                                pattern = raw[1:-1]
                            else:
                                pattern = raw
                            # ^ 和 $ 锚定 → 严格匹配整个字符串 → 安全
                            if pattern.startswith("^") and pattern.endswith("$"):
                                return True

            # Fix 20a: user-defined bool predicate functions with a 'safe'
            # function summary (all returns are comparisons / safe builtin
            # wraps, none returns a raw parameter — see _aggregate_flows).
            # e.g. getsimple path_is_safe():
            #   if (path_is_safe($target, GSUPLOADPATH)) { delete_folder($target); }
            # Entering the guarded branch proves the callee's internal
            # checks (realpath prefix compare etc.) passed for var_name.
            # Skipped when the call is negated (!pred($x)) — inside that
            # branch the predicate evaluated FALSE.
            # Existence/emptiness checks (isset/empty/...) must NOT count:
            # their builtin_knowledge entries carry safe=True (return value
            # is safe) but they prove nothing about the *argument's* content
            # — tpure regression: `isset($zbp->Config(...)->PostLOGO)` around
            # a stored-XSS echo wrongly became a "branch constraint".
            _pred_callee = self._resolve_callee_name(cond_vid)
            if (_pred_callee not in _EXISTENCE_CHECK_FUNCS
                    and self._is_safe_function_call(cond_vid)
                    and not self._condition_call_is_negated(cond_vid)):
                for e in self._edge_out(cond_vid, "ast"):
                    if _vattr(e, "role", "") == "arg":
                        if self._subtree_contains_name(e.target, var_name, depth=0):
                            return True

            # re.match / re.fullmatch: anchored regex → safe
            if name in ("match", "fullmatch", "search"):
                args = []
                for e in self._edge_out(cond_vid, "ast"):
                    if _vattr(e, "role", "") == "arg":
                        args.append(e.target)
                # args[0] = pattern, args[1] = subject (for re.match/re.fullmatch)
                if len(args) >= 2:
                    subject_name = _vattr(self.graph.vs[args[1]], "name", "")
                    if subject_name == var_name:
                        pat_label = _vattr(self.graph.vs[args[0]], "label", "")
                        pat_name = _vattr(self.graph.vs[args[0]], "name", "")
                        if pat_label == NodeLabel.CONST.value and pat_name:
                            raw = pat_name.strip("'\"")
                            # Python regex: raw string r'...' — already the pattern
                            # ^ and $ anchoring → strict match → safe
                            if raw.startswith("^") and raw.endswith("$"):
                                return True
                            # re.fullmatch always matches the entire string
                            if name == "fullmatch":
                                return True

            return False

        # Identifier in case condition: switch case with fixed value
        # e.g. switch($x) { case "ls": ... } — condition is "ls"
        # The branch is case type, and condition is the matched value
        branch_parent = self._get_ast_parent(cond_vid)
        if branch_parent is not None:
            parent_label = _vattr(self.graph.vs[branch_parent], "label", "")
            parent_type = _vattr(self.graph.vs[branch_parent], "type", "")
            if parent_label == NodeLabel.BRANCH.value and parent_type == "case":
                # case condition is a fixed value — all variables inside
                # this case branch are constrained to that value
                # BUT we need to check if the switch variable is var_name
                # The switch branch owns the case branch, and switch's condition
                # references the variable
                switch_vid = None
                for e in self._edge_in(branch_parent, "own"):
                    switch_vid = e.source
                    break
                if switch_vid is not None:
                    switch_label = _vattr(self.graph.vs[switch_vid], "label", "")
                    switch_type = _vattr(self.graph.vs[switch_vid], "type", "")
                    if switch_label == NodeLabel.BRANCH.value and switch_type in ("switch", "match"):
                        switch_cond = self._get_condition_root(switch_vid)
                        if switch_cond is not None:
                            switch_var = _vattr(self.graph.vs[switch_cond], "name", "")
                            if switch_var == var_name:
                                return True
                            # Subscript: switch(x[i]) constrains x
                            # Extract base variable from subscript operator
                            # C/Java: x[0] → binary_op, left=identifier x, right=index
                            sc_label = _vattr(self.graph.vs[switch_cond], "label", "")
                            sc_type = _vattr(self.graph.vs[switch_cond], "type", "")
                            if (sc_label == NodeLabel.OPERATOR.value
                                    and sc_type == OperatorType.BINARY_OP.value):
                                for se in self.graph.es.select(
                                    _source=switch_cond, label="ast"
                                ):
                                    if _vattr(se, "role") == "left":
                                        base_name = _vattr(
                                            self.graph.vs[se.target], "name", "")
                                        # Strip subscript suffix: "cmd[...]" → "cmd"
                                        if "[" in base_name:
                                            base_name = base_name[:base_name.index("[")]
                                        if base_name == var_name:
                                            return True
                                        break

        return False

    def _find_own_children(self, parent_vid: int,
                           child_label: str | None = None,
                           index: int | None = None) -> list[int]:
        """Vertex IDs of children linked via own or ast edges."""
        children: list[int] = []
        # Fix 170 (perf): own/ast out-edges in edge order via the index
        for e in sorted((e for _lb in ("own", "ast") for e in self._edge_out(parent_vid, _lb)),
                        key=lambda _e: _e.index):
            elabel = _vattr(e, "label")
            if elabel not in ("own", "ast"):
                continue
            child = self.graph.vs[e.target]
            if child_label and _vattr(child, "label") != child_label:
                continue
            if index is not None and _vattr(e, "index") != index:
                continue
            children.append(e.target)
        return children

    def _resolve_callee_name(self, op_vid: int) -> str | None:
        """Resolve callee name from call operator.

        Strategy:
        1. Look for ast[role=callee] edges → collect callee names.
           For chained method calls (e.g. ``a.b.c()``), the *last*
           callee edge whose target is an ``identifier``/``property``
           is the actual method name (e.g. ``c``).  Intermediate
           operator callee targets (e.g. ``a.b`` as a static_call)
           are skipped so the real method name surfaces.
        2. Fall back to cg/use edge → target function node name.
        3. Fall back to operator node's own ``name`` attribute.
        """
        # Check alias edges: if any ast[callee] child identifier has an
        # outgoing alias edge, use the resolved_name directly.
        for e in self._edge_out(op_vid, "ast"):
            if _vattr(e, "role") == "callee":
                tvid = e.target
                for ae in self._edge_out(tvid, "alias"):
                    resolved_name = _vattr(ae, "resolved_name", "")
                    # Sanity check: resolved_name must look like a valid
                    # function name (no spaces, no SQL keywords, etc.)
                    if resolved_name and " " not in resolved_name:
                        # PHP static_call: prefer the operator's qualified
                        # fullname ('Format.input') when the alias resolved to
                        # the bare method name — class context disambiguates
                        # framework sanitizers such as Format::input from
                        # unrelated same-named methods.  (Fix 21h)
                        if "." not in resolved_name:
                            op_fullname = _vattr(
                                self.graph.vs[op_vid], "fullname", "")
                            if (op_fullname and "." in op_fullname
                                    and op_fullname.endswith(
                                        "." + resolved_name)):
                                return op_fullname
                        return resolved_name
        callee_names: list[tuple[str, int]] = []  # (name, target_vid)
        for e in self._edge_out(op_vid, "ast"):
            if _vattr(e, "role") == "callee":
                t = self.graph.vs[e.target]
                name = _vattr(t, "name") or _vattr(t, "value")
                if name:
                    callee_names.append((name, t.index))
        # Check alias on function node via use edge — if alias builder
        # already resolved the callee (e.g. func_ptr → system), use it
        # directly instead of tracing DFG through member edges.
        # BUT: when a function node has multiple alias edges with *different*
        # resolved_name values (ambiguous — e.g. ``get`` aliased to both
        # ``requests.get`` and ``form.get``), skip alias resolution and fall
        # through to AST callee chain analysis, which is more precise.
        for e in self._edge_out(op_vid, "use"):
            alias_names: set[str] = set()
            for ae in self._edge_out(e.target, "alias"):
                resolved_name = _vattr(ae, "resolved_name", "")
                if resolved_name and " " not in resolved_name:
                    alias_names.add(resolved_name)
            if len(alias_names) == 1:
                _alias_hit = alias_names.pop()
                # Same PHP static_call qualified-name recovery as the
                # ast-callee alias path above.  (Fix 21h)
                if "." not in _alias_hit:
                    op_fullname = _vattr(
                        self.graph.vs[op_vid], "fullname", "")
                    if (op_fullname and "." in op_fullname
                            and op_fullname.endswith("." + _alias_hit)):
                        return op_fullname
                return _alias_hit
            # 0 or >1 aliases: fall through to AST analysis
        # Prefer the last identifier callee (actual method name in chains)
        for idx in range(len(callee_names) - 1, -1, -1):
            name, tvid = callee_names[idx]
            if _vattr(self.graph.vs[tvid], "label") == "identifier":
                vtype = _vattr(self.graph.vs[tvid], "type", "")
                # Property-type identifiers (member access like obj.method)
                # are method names, not variables.
                if vtype == "property":
                    # For qualified calls (a.b.method), try to build the
                    # full qualified name by prepending qualifier names.
                    # This enables _is_repair_function / _is_source_variable
                    # to match on complete references (e.g.
                    # Escape.htmlElementContent) rather than bare short names.
                    if idx > 0:
                        qualifier_name = callee_names[idx - 1][0]
                        return qualifier_name + "." + name
                    # Fallback: check member edges for object qualification
                    for me in self._edge_in(tvid, "member"):
                        obj = self.graph.vs[me.source]
                        obj_name = _vattr(obj, "name", "")
                        if obj_name:
                            return obj_name + "." + name
                    # PHP static_call with class context lost from the callee
                    # chain (phply gives class_ as plain str) — recover it from
                    # the operator fullname so Format::input resolves qualified
                    # instead of the ambiguous bare method name.  (Fix 21h)
                    if "." not in name:
                        op_fullname = _vattr(self.graph.vs[op_vid], "fullname", "")
                        if (op_fullname and "." in op_fullname
                                and op_fullname.endswith("." + name)):
                            return op_fullname
                    return name
                resolved = self._resolve_variable_callee(tvid, name)
                if resolved:
                    return resolved
                return name
                # Check member edges for qualified name (e.g. os.system)
                for me in self._edge_in(tvid, "member"):
                    obj = self.graph.vs[me.source]
                    obj_name = _vattr(obj, "name", "")
                    if obj_name:
                        return obj_name + "." + name
        # No identifier callee found — return the last callee name overall
        if callee_names:
            short = callee_names[-1][0]
            # PHP static_call: prefer the operator's qualified fullname
            # ('Format.input') over the bare method name — class context is
            # required to disambiguate framework sanitizers such as
            # Format::input from unrelated same-named methods.  (Fix 21h)
            if short and "." not in short:
                op_fullname = _vattr(self.graph.vs[op_vid], "fullname", "")
                if (op_fullname and "." in op_fullname
                        and op_fullname.endswith("." + short)):
                    return op_fullname
            return short
        # Fallback: use edge target — check alias first, then variable callee
        for e in self._edge_out(op_vid, "use"):
            # Check alias edges on the function target
            for ae in self._edge_out(e.target, "alias"):
                resolved_name = _vattr(ae, "resolved_name", "")
                if resolved_name and " " not in resolved_name:
                    return resolved_name
            name = _vattr(self.graph.vs[e.target], "name")
            resolved = self._resolve_variable_callee(e.target, name)
            if resolved:
                return resolved
            return name
        # Last resort: operator's own name
        name = _vattr(self.graph.vs[op_vid], "name")
        if name:
            # Only trace DFG for variable-like callees (e.g. $func in PHP)
            # Skip language constructs (isset, echo, array_key_exists, etc.)
            # whose DFG upstream contains arg nodes, not callee definitions.
            if name.startswith('$') or not name[0].isalpha():
                resolved = self._resolve_variable_callee(op_vid, name)
                if resolved:
                    return resolved
        # Fallback: 检查节点自身的 callee 属性（PHP normalizer 同时写 name 和 callee）
        callee_attr = _vattr(self.graph.vs[op_vid], "callee", "")
        if callee_attr and isinstance(callee_attr, str):
            return callee_attr
        return name

    def _resolve_variable_callee(self, start_vid: int, var_name: str, max_depth: int = 5) -> str | None:
        """Resolve variable callee name through DFG backward tracking.

        For indirect function calls like ``$func($cmd)`` or JS ``f(userInput)``
        where ``f = eval``, traces DFG edges backward to find the assigned
        literal value.

        Supports multi-level indirection::

            $func2 = $func;  $func = 'system';  $func2($cmd)
            const f = eval; f(x)

        Args:
            start_vid: The callee identifier vertex index.
            var_name: Variable/function name.
            max_depth: Max hops to follow (default 5).

        Returns:
            Resolved literal callee name, or None.
        """
        if not var_name:
            return None

        visited: set[int] = set()
        current_vid = start_vid

        for _ in range(max_depth):
            if current_vid in visited:
                break
            visited.add(current_vid)

            # Follow DFG edges backward from this identifier
            resolved = False
            for src_vid in self._get_dfg_sources(current_vid):
                sv = self.graph.vs[src_vid]
                slabel = _vattr(sv, "label", "")
                sname = _vattr(sv, "name", "")

                if slabel == NodeLabel.CONST.value and sname:
                    # Strip quotes from string literals
                    return sname.strip("'\"")

                if slabel == NodeLabel.FUNCTION.value and sname:
                    # Direct function reference: f = eval (function node)
                    return sname

                if slabel == NodeLabel.IDENTIFIER.value and sname:
                    # Check if this identifier has further DFG upstream
                    if list(self._get_dfg_sources(src_vid)):
                        # Multi-level: follow the chain
                        current_vid = src_vid
                        resolved = True
                        break
                    else:
                        # Leaf identifier (no DFG upstream) —
                        # treat as function name reference (e.g. const f = eval)
                        return sname

            if not resolved:
                break

        return None

    def _ensure_nfile(self) -> dict[tuple[str, str, str], list[int]]:
        """Fix 128 (CVE-2026-111217 perf): (label, name, file) bucket index,
        lazily built once (shared with _find_identifier_by_name)."""
        if self._nfile is None:
            self._nfile = {}
            for v in self.graph.vs:
                vl = _vattr(v, 'label', '') or ''
                vn = _vattr(v, 'name', '') or ''
                fp = _vattr(v, 'file_path', '') or _vattr(v, 'path', '') or ''
                if vl and vn:
                    self._nfile.setdefault((vl, vn, fp), []).append(v.index)
        return self._nfile

    def _ident_bucket_by_file(self, name: str, fp: str) -> list[int]:
        """Fix 128 (CVE-2026-111217 perf): identifier nodes with *name* whose
        resolved file equals *fp*. Replaces the def-chain loops' full
        _nname name-bucket scan + per-candidate file attribute compare —
        common PHP variable names hit hundreds of foreign-file entries per
        PB frame under Fix 123/124's denser graphs."""
        return self._ensure_nfile().get((NodeLabel.IDENTIFIER.value, name, fp), [])

    def _find_identifier_by_name(self, name: str,
                                  context_vid: int | None = None) -> int | None:
        """Find identifier vertex by name, preferring same-file matches.

        When *context_vid* is None (no scope restriction), candidates without
        a real *file_path* (library stubs, decompiled helpers) are excluded to
        avoid cross-project false positives.

        Replaced O(V) full scan with O(1) dict lookup using prebuilt indexes
        (_nfile, _nname).
        """
        self._ensure_nfile()
        scope = None
        if context_vid is not None:
            scope = _vattr(self.graph.vs[context_vid], "file_path", None)
        if scope:
            key = (NodeLabel.IDENTIFIER.value, name, scope)
            vids = self._ensure_nfile().get(key, [])
            if vids:
                # Prefer candidates in the same function scope as context_vid
                if context_vid is not None:
                    ctx_func = self._get_enclosing_func_vid(context_vid)
                    if ctx_func is not None:
                        scoped = [v for v in vids
                                  if self._get_enclosing_func_vid(v) == ctx_func]
                        if scoped:
                            return scoped[0]
                return vids[0]
        return None

    def _find_enclosing_branches(self, vid: int) -> list[int]:
        """Find all branch ancestor nodes via own edges."""
        result: list[int] = []
        cur, seen = vid, set()
        while cur is not None and cur not in seen:
            seen.add(cur)
            if _vattr(self.graph.vs[cur], "label") == NodeLabel.BRANCH.value:
                result.append(cur)
            inc = self._edge_in(cur, "own")
            cur = inc[0].source if inc else None
        return result

    @staticmethod
    def _has_strict_regex(condition: str) -> bool:
        """Check if condition contains a strict anchored regex (no wildcard .)."""
        m = re.search(r"""['"](/[^'"]*?)['"]""", condition)
        if not m:
            return False
        pat = m.group(1)
        if len(pat) < 4 or not pat.startswith("^") or not pat.endswith("$"):
            return False
        return "." not in pat[1:-1].replace("\\.", "")

    def reset(self) -> None:
        """Clear decision cache and call stack."""
        self._decision_cache.clear()
        self._call_stack.clear()
        logger.debug("GraphAnalyzer state reset")
