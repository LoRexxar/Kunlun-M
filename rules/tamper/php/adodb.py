# -*- coding: utf-8 -*-
"""ADODB (NewADOConnection) — PHP database abstraction LIBRARY (not an app
framework).  Fix 183 (CVE-2025-55343 Quipux): ADOConnection's SQL-executing
API — ``->Execute($sql)`` / ``->SelectLimit($sql, ...)`` / ``->GetAll($sql)``
/ ``->GetAssoc($sql)`` / ``->GetOne($sql)`` / ``->GetCol($sql)`` /
``->GetRow($sql)`` / ``->PageExecute($sql, ...)`` and the ``Cache*`` twins
(``$secs2cache, $sql``) — was invisible to the engine: the Fix 71 generic-DB
probe only knows ``query``/``exec`` (PDO/mysqli layer) and the unknown-
framework tamper set contributes no EXTRA_SINKS, so every page-level
``$db->conn->Execute("... $id")`` sank without a verdict.

Design: the names are declared as DB_PROBE_METHODS, NOT as EXTRA_SINKS.
EXTRA_SINKS enter find_sinks Path C unconditionally, which would re-open the
Fix 71e structural-FP family on the library's own wrappers
(ConnectionHandler::query($sql) -> $this->conn->Execute($sql),
adodb-lib.inc.php _adodb_getcount/_adodb_getupdatesql: SQL arg is an entry
parameter, safety is decided at each caller).  DB_PROBE_METHODS joins the
scanner's ``_db_probe_methods`` set, so the names get the full Fix 71e/84
in-function gate + Fix 71c/149d superglobal-origin gate + 71h exclusive
1005/1006 binding, exactly like ``->query()``.  The probe stays rule-driven:
it only activates when a SQLi rule (1005/1006) is in play.

Collision notes (adodb/adodb.inc.php):
* ADORecordSet also defines GetArray($nRows)/GetAll($nRows)/
  GetAssoc($bool,$bool) — arg0 there is an int/bool, never a SQL string.
  ADOConnection::GetArray($sql) (an alias of GetAll) is therefore NOT
  declared: recordset ``$rs->GetArray($n)`` is the far more common call
  shape (pager/library code) and a tainted $n must not become a SQLi row.
  GetAll/GetAssoc keep their connection meaning; a recordset call with a
  request-derived row count is a documented residual FP surface, gated to
  ADODB projects only.
* ``Execute`` collides with PDOStatement::execute($params) only in projects
  that vendor ADODB AND use PDO prepared statements side by side; the marker
  gate keeps the probe out of every non-ADODB project.

Marker: ``adodb/adodb.inc.php`` (upstream layout) or ``adodb.inc.php`` at
the scan root.
"""
import os

FRAMEWORK_NAME = 'ADODB'
DEPENDENCIES = {}

# ADOConnection methods whose FIRST argument is the raw SQL text
# (adodb/adodb.inc.php: Execute:786, SelectLimit:1076, GetAll:1201,
# GetAssoc:1207, GetOne:1236, GetCol:1264, GetRow:1373, PageExecute:2295).
DB_PROBE_METHODS = [
    'execute', 'selectlimit', 'getall', 'getassoc', 'getone', 'getcol',
    'getrow', 'pageexecute',
]

# Cache* variants take ($secs2cache, $sql, $inputarr) — SQL is arg1
# (CacheGetOne:1252, CacheGetAll:1342, CacheGetRow:1392,
# CacheSelectLimit:1478, CacheExecute:1574, CachePageExecute:2317); the
# scanner's arg loop analyzes every arg, so the int cache TTL never binds.
DB_PROBE_METHODS += [
    'cachegetone', 'cachegetall', 'cachegetrow',
    'cacheselectlimit', 'cacheexecute', 'cachepageexecute',
]

FILTER_FUNCTIONS = {}
CONTROLLED_SOURCES = []
EXTRA_SINKS = []


def detect(project_dir, language='php'):
    """检测项目是否 vendored ADOdb 库 (adodb/adodb.inc.php 或根目录 adodb.inc.php)"""
    return (os.path.isfile(os.path.join(project_dir, 'adodb', 'adodb.inc.php'))
            or os.path.isfile(os.path.join(project_dir, 'adodb.inc.php')))
