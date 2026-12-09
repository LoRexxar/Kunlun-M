# -*- coding: utf-8 -*-
import os

FRAMEWORK_NAME = 'CodeIgniter'
DEPENDENCIES = {'composer': ['codeigniter4/framework']}


def detect(project_dir, language='php'):
    """检测是否为 CodeIgniter 项目"""
    return (os.path.isdir(os.path.join(project_dir, 'application', 'controllers'))
            or os.path.isdir(os.path.join(project_dir, 'app', 'Controllers')))


FILTER_FUNCTIONS = {
    '$this->security->xss_clean': {'safe_for': [1000, 1010]},
    # Fix 169b (CVE-2024-44065): Cloudlog-style bare helper form.  builtin_knowledge
    # no longer marks bare xss_clean svid-blind safe (it never sanitised SQL), so the
    # XSS-family verdict must come from this registry binding.
    'xss_clean': {'safe_for': [1000, 1010]},
    '$this->db->escape': {'safe_for': [1004]},
    '$this->db->escape_str': {'safe_for': [1004]},
}

# Fix 169f (CVE-2024-44065): bound-parameter positions of the sinks this
# tamper declares, keyed by the NORMALISED sink name.  CI3/CI4
# DB_query_builder::query(string $sql, array $binds = []) assembles the
# statement with compile_binds(): every value in $binds is quoted/escaped by
# the driver before the SQL text exists, so arg1 is never an injection
# surface.  Tracing it made every parameterised read a false SQLi (Cloudlog
# 2.6.15 repro: Logbookadvanced_model.php:14 `$this->db->query($id_sql,
# $searchCriteria['user_id'])`, User_options_model.php:15/:27 `query($sql,
# array(...))`).  Declared here — not in scanner._SQL_QUERY_TEXT_SINK_INDEX —
# because that table also feeds _SQL_WRAPPER_FUNC_NAMES (delegation demotion /
# query_only receiver skip), and adding db.query there flipped the SuiteCRM
# SugarRelationship 1006 family to 1004.  Only the CodeIgniter tamper is
# loaded for a CodeIgniter project, so SuiteCRM `->query($sql, $dieOnError)`
# (bool arg1) and wpdb->query (single arg) are untouched.
BIND_ARGS = {
    'db.query': {1},
}

EXTRA_SINKS = [
    ("$this->db->query(", [1004]),
    ("->query(", [1004]),
    # View / Response — XSS
    ("view(", [1000]),
    ("->render(", [1000]),
    # Redirect
    ("redirect(", [1013]),
]

CONTROLLED_SOURCES = [
    '$this->input->get',
    '$this->input->post',
    '$this->input->cookie',
    '$this->request->getVar',
    '$this->request->getPost',
    '$this->request->getGet',
    '$this->request->getJSON',
    '$this->input->ip_address',
]
