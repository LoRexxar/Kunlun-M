#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
    core
    ~~~~~

    Implements core main

    :author:    Feei <feei@feei.cn>
    :homepage:  https://github.com/wufeifei/cobra
    :license:   MIT, see LICENSE for more details.
    :copyright: Copyright (c) 2017 Feei. All rights reserved
"""
import os
import sys
import time
import argparse
import logging
import traceback
import uuid

from django.utils import timezone
from django.core.management import call_command
from utils.log import log, logger, log_add, log_rm
from utils.utils import get_mainstr_from_filename, random_generator
from utils.status import get_scan_id, set_scan_id, set_scan_id_provider
from utils.web import upload_log
from utils.file import load_kunlunmignore

from . import cli
from .cli import get_sid, show_info
from .engine import Running

from .__version__ import __title__, __introduction__, __url__, __version__
from .__version__ import __author__, __author_email__, __license__
from .__version__ import __copyright__, __epilog__, __scan_epilog__

from core.rule import RuleCheck, TamperCheck
from core.scaffold import write_rule_file, write_tamper_file
from core.console import KunlunInterpreter
from web.index.models import (ScanTask, check_and_new_project_id, publish_task_results,
                              set_execution_attempt, clear_execution_attempt,
                              set_active_execution_task, reset_active_execution_task)
from utils.export import deliver_task_export, discard_task_export

# 注册 scan_id 提供者回调，解耦 utils/status.py 对 web 层的直接依赖
set_scan_id_provider(lambda: (lambda o: o.id if o else -1)(ScanTask.objects.order_by("-id").first()))

from Kunlun_M.settings import LOGS_PATH, IS_OPEN_REMOTE_SERVER, REMOTE_URL

from . import plugins

try:
    reload(sys)
    sys.setdefaultencoding('utf-8')
except NameError as e:
    pass


def main():
    claimed_start = None
    scan_mode = False
    active = None
    execution_owned = False
    execution_token = ''
    execution_task_id = None
    execution_task_context = None
    try:
        # arg parse
        t1 = time.time()

        # 核心命令列表，在 -h 中分组展示
        CORE_COMMANDS = {'init', 'scan', 'console', 'web', 'analyze', 'export-project', 'import-project', 'export-neo4j', 'reset'}

        class GroupedSubparsersFormatter(argparse.RawDescriptionHelpFormatter):
            """自定义 formatter：将 subparsers 拆分为 Core Commands 和 Other Commands 两组"""

            def _format_subgroup(self, title, actions):
                """格式化子命令分组"""
                if not actions:
                    return ''
                max_len = max(len(a.dest) for a in actions)
                lines = [title, '-' * len(title)]
                for a in actions:
                    help_text = self._expand_help(a)
                    help_lines = help_text.split(chr(10))
                    lines.append('  {:<{}} {}'.format(a.dest, max_len, help_lines[0]))
                    for extra in help_lines[1:]:
                        lines.append('  {:<{}} {}'.format('', max_len, extra.strip()))
                return chr(10).join(lines)

            def _format_action(self, action):
                if isinstance(action, argparse._SubParsersAction):
                    core = [s for s in action._get_subactions() if s.dest in CORE_COMMANDS]
                    other = [s for s in action._get_subactions() if s.dest not in CORE_COMMANDS]
                    parts = []
                    if core:
                        parts.append(self._format_subgroup("Core Commands", core))
                    if other:
                        parts.append(self._format_subgroup("Other Commands", other))
                    return chr(10).join(parts)
                return super()._format_action(action)

        parser = argparse.ArgumentParser(prog=__title__, description=__introduction__.format(detail="Commands"), epilog=__epilog__, formatter_class=GroupedSubparsersFormatter, usage=argparse.SUPPRESS)

        subparsers = parser.add_subparsers()

        # init
        parser_group_init = subparsers.add_parser('init', help='Kunlun-M init before use.')
        parser_group_init.set_defaults(init="init")

        # export rules and tampers from database to files
        parser_group_export = subparsers.add_parser('export', help='export rules and tampers from database to files', description=__introduction__.format(detail='export rules and tampers'), epilog='Usage:\n  python {} export'.format('kunlun.py'), formatter_class=argparse.RawDescriptionHelpFormatter, usage=argparse.SUPPRESS, add_help=True)
        parser_group_export.set_defaults(export="export")

        parser_group_generate = subparsers.add_parser(
            'generate',
            help='generate rule & tamper',
            description=__introduction__.format(detail='generate rule & tamper'),
            formatter_class=argparse.RawDescriptionHelpFormatter,
            usage=argparse.SUPPRESS,
            add_help=True,
        )
        parser_group_generate_sub = parser_group_generate.add_subparsers(dest='generate_type')

        parser_generate_rule = parser_group_generate_sub.add_parser('rule', help='generate rule file')
        parser_generate_rule.add_argument('-lan', '--language', dest='language', action='store', default=None, help='language (php/javascript/solidity/chrome_ext)')
        parser_generate_rule.add_argument('--name', dest='rule_name', action='store', default=None, help='rule name (vulnerability)')
        parser_generate_rule.add_argument('--author', dest='author', action='store', default=__author__, help='author')
        parser_generate_rule.add_argument('--description', dest='rule_description', action='store', default=None, help='description')
        parser_generate_rule.add_argument('--level', dest='level', action='store', default=1, type=int, help='level')
        parser_generate_rule.add_argument('--disable', dest='disable', action='store_true', default=False, help='disable rule')
        parser_generate_rule.add_argument('--match-mode', dest='match_mode', action='store', default='function-param-regex', help='match mode')
        parser_generate_rule.add_argument('--match', dest='match', action='store', default=None, help='match regex or python literal')
        parser_generate_rule.add_argument('--unmatch', dest='unmatch', action='store', default=None, help='unmatch regex or python literal')
        parser_generate_rule.add_argument('--svid', dest='svid', action='store', default=None, type=int, help='rule id')
        parser_generate_rule.add_argument('--sync', dest='sync', action='store_true', default=False, help='sync to database after generated')
        parser_generate_rule.add_argument('--force', dest='force', action='store_true', default=False, help='overwrite if file exists')

        parser_generate_tamper = parser_group_generate_sub.add_parser('tamper', help='generate tamper file')
        parser_generate_tamper.add_argument('--name', dest='tamper_name', action='store', default=None, help='tamper name')
        parser_generate_tamper.add_argument('--filter-func', dest='filter_func', action='store', default=None, help='json dict or k=v,k=v')
        parser_generate_tamper.add_argument('--controlled', dest='controlled', action='store', default=None, help='controlled sources list split by ,')
        parser_generate_tamper.add_argument('--sync', dest='sync', action='store_true', default=False, help='sync to database after generated')
        parser_generate_tamper.add_argument('--force', dest='force', action='store_true', default=False, help='overwrite if file exists')

        parser_group_scan = subparsers.add_parser('scan', help='scan target path', description=__introduction__.format(detail='scan target path'), epilog=__scan_epilog__, formatter_class=argparse.RawDescriptionHelpFormatter, add_help=True)
        parser_group_scan.add_argument('-t', '--target', dest='target', action='store', default='', metavar='<target>', help='file, folder')
        parser_group_scan.add_argument('-f', '--format', dest='format', action='store', default='csv', metavar='<format>', choices=['html', 'md', 'json', 'csv', 'xml'], help='vulnerability output format (formats: %(choices)s)')
        parser_group_scan.add_argument('-o', '--output', dest='output', action='store', default='', metavar='<output>', help='vulnerability output STREAM, FILE')
        parser_group_scan.add_argument('-r', '--rule', dest='special_rules', action='store', default=None, metavar='<rule_id>', help='specifies rules e.g: 1000, 1001')
        parser_group_scan.add_argument('-tp', '--tamper', dest='tamper_name', action='store', default=None, metavar='<tamper_name>', help='tamper repair function e.g: wordpress')
        parser_group_scan.add_argument('-l', '--log', dest='log', action='store', default=None, metavar='<log>', help='log name')
        parser_group_scan.add_argument('-lan', '--language', dest='language', action='store', default=None, help='set target language')
        parser_group_scan.add_argument('-b', '--blackpath', dest='black_path', action='store', default=None, help='black path list')
        parser_group_scan.add_argument('-ht', '--html-template', dest='html_template', action='store', default=None, metavar='<template>', help='custom Jinja2 HTML template for report')

        # for api
        parser_group_scan.add_argument('-a', '--api', dest='api', action='store_true', default=False,
                                       help='without any output for shell')
        parser_group_scan.add_argument('-y', '--yes', dest='yes', action='store_true', default=False,
                                       help='without any output for shell')
        parser_group_scan.add_argument('-np', '--newpro', dest='newpro', action='store_true', default=False,
                                       help='Default use new project for scan task.')
        parser_group_scan.add_argument('--origin', dest='origin', action='store', default=None, metavar='<origin>', help='project origin')
        parser_group_scan.add_argument('-des', '--description', dest='description', action='store', default=None, metavar='<description>', help='project description')
        parser_group_scan.add_argument('--task-id', dest='task_id', action='store', default=None, metavar='<task_id>', help='reuse an existing ScanTask id (for web scan)')

        # for log
        parser_group_scan.add_argument('-d', '--debug', dest='debug', action='store_true', default=False, help='open debug mode')

        # for scan profile
        parser_group_scan.add_argument('-uc', '--unconfirm', dest='unconfirm', action='store_true', default=False, help='show unconfirmed vuls')
        parser_group_scan.add_argument('-upc', '--unprecom', dest='unprecom', action='store_true', default=False, help='without Precompiled')
        parser_group_scan.add_argument('--no-cache', dest='no_cache', action='store_true', default=False, help='force rebuild graph without loading cache')
        parser_group_scan.add_argument('--php-entry-file', help='明确指定仅独立执行、无外部预置引用且不会被包含的 PHP 入口文件路径')

        # for vendor vuln scan
        parser_group_scan.add_argument('--without-vendor', dest='without_vendor', action='store_true', default=False, help='without scan vendor vuln (default open)')

        # show for rule & tamper
        parser_group_show = subparsers.add_parser('show', help='show rule & tamper', description=__introduction__.format(detail='show rule & tamper'), formatter_class=argparse.RawDescriptionHelpFormatter, usage=argparse.SUPPRESS, add_help=True)

        parser_group_show.add_argument('list', choices=['rule', "tamper"], action='store', default=None,
                                       help='show all rules & tampers')

        parser_group_show.add_argument('-k', '--key', dest='listkey', action='store', default="all",
                                       help='key for show rule & tamper. eg: 1001/wordpress')

        # for search vendor
        parser_group_search = subparsers.add_parser('search', help='search project by vendor/path/...', description=__introduction__.format(detail='search project by vendor/path/...'), formatter_class=argparse.RawDescriptionHelpFormatter, usage=argparse.SUPPRESS, add_help=True)

        parser_group_search.add_argument('stype', choices=['vendor'], default='vendor', help='search type')

        parser_group_search.add_argument('keyword_name', default='flask', nargs='?', help='keyword name for search')

        parser_group_search.add_argument('keyword_value', default='1.0.0', nargs='?', help='keyword value for search')

        parser_group_search.add_argument('--with-vuls', dest='with_vuls', action='store_true', default=False, help='with vuls scan (default False)')

        # console
        parser_group_console = subparsers.add_parser('console', help='enter console mode',
                                                     description=__introduction__.format(detail='enter console mode'),
                                                     formatter_class=argparse.RawDescriptionHelpFormatter,
                                                     usage=argparse.SUPPRESS, add_help=True)
        parser_group_console.set_defaults(console=True)

        # analyze — secondary graph analysis
        parser_group_analyze = subparsers.add_parser('analyze', help='secondary analysis on AST graph',
                                                    description=__introduction__.format(detail='secondary analysis on AST graph'),
                                                    formatter_class=argparse.RawDescriptionHelpFormatter,
                                                    usage=argparse.SUPPRESS, add_help=True)
        parser_group_analyze.add_argument('-g', '--graph-dir', dest='graph_dir', required=False, default=None,
                                           help='graph directory (default: auto from workspace)')
        parser_group_analyze.add_argument('-s', '--scan-id', dest='scan_id', type=int, default=None,
                                           help='scan ID to analyze (default: latest)')
        parser_group_analyze.add_argument('-d', '--db', dest='db_path', default=None,
                                           help='SQLite DB path')
        parser_group_analyze.add_argument('-l', '--language', dest='language', default='php',
                                           help='source language')
        parser_group_analyze.add_argument('query_type', nargs='?', default='overview',
                                           help='query type: overview/file/function/trace/search')
        parser_group_analyze.add_argument('query_arg', nargs='?', default=None,
                                           help='argument for query (file path / function name / file:line)')
        parser_group_analyze.set_defaults(analyze="analyze")

        # export-project
        parser_group_export_project = subparsers.add_parser('export-project',
                                                            help='export a project (DB + graph files) to a portable archive',
                                                            description=__introduction__.format(detail='export a project to a portable archive'),
                                                            formatter_class=argparse.RawDescriptionHelpFormatter,
                                                            usage=argparse.SUPPRESS, add_help=True)
        parser_group_export_project.add_argument('-p', '--project', dest='project', required=True,
                                                  metavar='<project_id_or_name>',
                                                  help='project to export (id or name)')
        parser_group_export_project.add_argument('-o', '--output', dest='output', default=None,
                                                  metavar='<output_dir>',
                                                  help='output directory (default: project root)')
        parser_group_export_project.set_defaults(export_project="export_project")

        # import-project
        parser_group_import_project = subparsers.add_parser('import-project',
                                                            help='import a project archive into this KunLun-M instance',
                                                            description=__introduction__.format(detail='import a project archive'),
                                                            formatter_class=argparse.RawDescriptionHelpFormatter,
                                                            usage=argparse.SUPPRESS, add_help=True)
        parser_group_import_project.add_argument('-f', '--file', dest='archive', required=True,
                                                  metavar='<archive_path>',
                                                  help='path to kunlun-export-*.tar.gz')
        parser_group_import_project.add_argument('--force', dest='force', action='store_true', default=False,
                                                  help='overwrite existing project with same hash')
        parser_group_import_project.set_defaults(import_project="import_project")

        # export-neo4j
        parser_group_export_neo4j = subparsers.add_parser('export-neo4j',
                                    help='export project AST graphs to Neo4j',
                                    description=__introduction__.format(detail='export project AST graphs to Neo4j'),
                                    formatter_class=argparse.RawDescriptionHelpFormatter,
                                    usage=argparse.SUPPRESS, add_help=True)
        parser_group_export_neo4j.add_argument('-p', '--project', dest='project', default=None,
                                              metavar='<project_id_or_name>',
                                              help='export all scans of a project')
        parser_group_export_neo4j.add_argument('-s', '--scan', dest='scan', default=None,
                                              metavar='<scan_id>', type=int,
                                              help='export a single scan')
        parser_group_export_neo4j.add_argument('--neo4j-uri', dest='neo4j_uri', default=None,
                                              metavar='<uri>',
                                              help='Neo4j URI (default: settings.NEO4J_URI)')
        parser_group_export_neo4j.add_argument('--neo4j-user', dest='neo4j_user', default=None,
                                              metavar='<user>',
                                              help='Neo4j username (default: settings.NEO4J_USER)')
        parser_group_export_neo4j.add_argument('--neo4j-password', dest='neo4j_password', default=None,
                                              metavar='<password>',
                                              help='Neo4j password (default: settings.NEO4J_PASSWORD)')
        parser_group_export_neo4j.add_argument('--clean', dest='clean', action='store_true', default=False,
                                              help='clear existing KunlunM nodes before export')
        parser_group_export_neo4j.add_argument('--batch-size', dest='batch_size', default=500, type=int,
                                              metavar='<n>',
                                              help='batch size for Neo4j writes (default: 500)')
        parser_group_export_neo4j.set_defaults(export_neo4j="export_neo4j")

        # reset
        parser_group_reset = subparsers.add_parser('reset', help='Reset database — clear scan data and workspace, re-init')
        parser_group_reset.add_argument('--keep-workspace', action='store_true', default=False, help='Keep workspace (graph cache) files')
        parser_group_reset.set_defaults(reset="reset")

        # 加载插件参数列表以及帮助

        parser_group_plugin = subparsers.add_parser('plugin', help=plugins.PLUGIN_DESCS,
                                                    description=__introduction__.format(detail=plugins.PLUGIN_DESCS),
                                                    formatter_class=argparse.RawDescriptionHelpFormatter,
                                                    usage=argparse.SUPPRESS, add_help=True)
        parser_group_plugin.add_argument('plugin_name', choices=plugins.PLUGIN_LIST, default=False,
                                         help='enter plugin name')

        # web

        parser_group_web = subparsers.add_parser('web', help='KunLun-m Web mode',
                                                 description=__introduction__.format(detail='KunLun-m Web mode'),
                                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                                 usage=argparse.SUPPRESS, add_help=True)

        parser_group_web.add_argument('-p', '--port', dest='port', action='store', default='9999',
                                      help='port for web')

        # args = parser.parse_args()
        args = parser.parse_known_args()[0]

        # log
        log(logging.INFO)

        # 插件需要提前声明
        if hasattr(args, "plugin_name") and args.plugin_name:
            logger.info('[INIT] Load Plugin {}.'.format(args.plugin_name))
            plugins.PLUGIN_DICT[args.plugin_name](parser, parser_group_plugin)
            exit()

        # 其余需要验证
        args = parser.parse_args()

        if hasattr(args, "debug") and args.debug:
            logger.setLevel(logging.DEBUG)

        if hasattr(args, "init"):
            logger.info('Init Database for KunLun-M.')
            call_command('makemigrations')
            call_command('migrate')
            logger.info('Init Database Finished.')
            exit()

        if hasattr(args, "port"):
            logger.info('Start KunLun-M Web in Port: {}'.format(args.port))
            # 自动执行数据库迁移，确保新增 model 字段在启动时生效
            try:
                call_command('migrate', verbosity=0)
                logger.info('[INIT] Database migration applied.')
            except Exception as e:
                logger.warning('[INIT] Database migration failed: {}'.format(e))
            # 自动同步规则和 tamper 到数据库
            logger.debug('[INIT] Syncing rules and tampers...')
            try:
                RuleCheck().load()
                TamperCheck().load()
                logger.info('[INIT] Rule/Tamper sync finished.')
            except Exception as e:
                logger.warning('[INIT] Rule/Tamper sync skipped: {}'.format(e))
            call_command('runserver', args.port)

        if hasattr(args, "export") and args.export == "export":
            logger.info("[INIT] Export rules and tampers start.")
            RuleCheck().export()
            TamperCheck().export()
            logger.info("[INIT] Export rules and tampers finished.")
            exit()

        if hasattr(args, "generate_type") and args.generate_type:
            if args.generate_type == "rule":
                if not args.language or not args.rule_name:
                    parser_group_generate.print_help()
                    exit()
                rid, rule_path = write_rule_file(
                    language=args.language,
                    rule_name=args.rule_name,
                    author=args.author,
                    description=args.rule_description,
                    svid=args.svid,
                    level=args.level,
                    status=not args.disable,
                    match_mode=args.match_mode,
                    match=args.match,
                    unmatch=args.unmatch,
                    force=args.force,
                )
                logger.info("[INIT] Generated rule CVI_{}: {}".format(rid, rule_path))
                if args.sync:
                    logger.info("[INIT] RuleCheck start.")
                    RuleCheck().load()
                    logger.info("[INIT] RuleCheck finished.")
                exit()

            if args.generate_type == "tamper":
                if not args.tamper_name:
                    parser_group_generate.print_help()
                    exit()
                tamper_path = write_tamper_file(
                    tam_name=args.tamper_name,
                    filter_func=args.filter_func,
                    controlled=args.controlled,
                    force=args.force,
                )
                logger.info("[INIT] Generated tamper {}: {}".format(args.tamper_name, tamper_path))
                if args.sync:
                    logger.info("[INIT] TamperCheck start.")
                    TamperCheck().load()
                    logger.info("[INIT] TamperCheck finished.")
                exit()

        if hasattr(args, "list"):
            if args.list:
                logger.info("Show {}:\n{}".format(args.list, show_info(args.list, args.listkey.strip(""))))
                exit()
            else:
                parser_group_show.print_help()
                exit()

        if hasattr(args, "stype"):
            # search and show vuls
            if args.stype:
                logger.info("[SEARCH] Search Project by {} in {} {}".format(args.stype, args.keyword_name, args.keyword_value))
                cli.search_project(args.stype, args.keyword_name, args.keyword_value, args.with_vuls)
                exit()
            else:
                parser_group_show.print_help()
                exit()

        if hasattr(args, "analyze") and args.analyze == "analyze":
            import json as _json
            from core.graph.session import AstGraphSession
            from core.graph.workspace import get_workspace_db

            workspace_db = get_workspace_db()
            scan_id = getattr(args, 'scan_id', None)
            graph_dir = args.graph_dir

            # 自动查找 scan
            if not graph_dir:
                from core.graph.sqlite_index import ScanRecord
                sr = ScanRecord(workspace_db)
                if scan_id is not None:
                    info = sr.get_by_id(scan_id)
                else:
                    info = sr.get_latest()
                if not info:
                    logger.error("No scan found in workspace. Run a scan first.")
                    exit(1)
                scan_id = info['id']
                graph_dir = os.path.dirname(info['graph_path'])
                logger.info("[ANALYZE] Using scan_id=%s, graph_dir=%s", scan_id, graph_dir)

            try:
                session = AstGraphSession(graph_dir, db_path=workspace_db, language=args.language)
                session.load()

                if args.query_type == "overview":
                    result = session.query.overview()
                elif args.query_type == "file":
                    if not args.query_arg:
                        logger.error("Usage: kunlun.py analyze file <path>")
                        exit(1)
                    result = session.query.get_file(args.query_arg)
                elif args.query_type == "function":
                    if not args.query_arg:
                        logger.error("Usage: kunlun.py analyze function <name>")
                        exit(1)
                    result = session.query.get_function(args.query_arg)
                elif args.query_type == "trace":
                    if not args.query_arg:
                        logger.error("Usage: kunlun.py analyze trace <file:line>")
                        exit(1)
                    parts = args.query_arg.rsplit(":", 1)
                    if len(parts) != 2:
                        logger.error("trace argument format: <file_path>:<line_number>")
                        exit(1)
                    result = session.query.trace(parts[0], int(parts[1]))
                elif args.query_type == "search":
                    if not args.query_arg:
                        result = session.query.search()
                    else:
                        tokens = args.query_arg.split(":", 2)
                        label = tokens[0] if len(tokens) > 0 else None
                        name = tokens[1] if len(tokens) > 1 else None
                        result = session.query.search(label=label, name=name)
                else:
                    logger.error("Unknown query type: %s", args.query_type)
                    exit(1)

                print(_json.dumps(result, indent=2, ensure_ascii=False, default=str))
            except FileNotFoundError as e:
                logger.error(e)
                exit(1)
            except Exception as e:
                logger.error("[ANALYZE] Error: %s", e)
                exit(1)

        if hasattr(args, "export_project") and args.export_project == "export_project":
            import json as _json
            from core.import_export import export_project
            try:
                path = export_project(args.project, output_dir=args.output)
                logger.info("[EXPORT] Project exported to: {}".format(path))
            except ValueError as e:
                logger.error("[EXPORT] {}".format(e))
                exit(1)
            exit()

        if hasattr(args, "import_project") and args.import_project == "import_project":
            import json as _json
            from core.import_export import import_project
            try:
                report = import_project(args.archive, force=args.force)
                logger.info("[IMPORT] Import completed:\n{}".format(
                    "\n".join("  {}: {}".format(k, v) for k, v in report.items())))
            except ValueError as e:
                logger.error("[IMPORT] {}".format(e))
                exit(1)
            exit()

        if hasattr(args, "export_neo4j") and args.export_neo4j == "export_neo4j":
            from core.neo4j_export import (
                export_project_to_neo4j,
                export_scan_to_neo4j,
                list_projects_with_graphs,
            )
            try:
                if args.scan is not None:
                    report = export_scan_to_neo4j(
                        scan_id=args.scan,
                        uri=args.neo4j_uri,
                        user=args.neo4j_user,
                        password=args.neo4j_password,
                        clean=args.clean,
                        batch_size=args.batch_size,
                    )
                elif args.project:
                    report = export_project_to_neo4j(
                        project_ref=args.project,
                        uri=args.neo4j_uri,
                        user=args.neo4j_user,
                        password=args.neo4j_password,
                        clean=args.clean,
                        batch_size=args.batch_size,
                    )
                else:
                    projects = list_projects_with_graphs()
                    if projects:
                        logger.info("Usage: export-neo4j -p <project_id_or_name> OR -s <scan_id>")
                        logger.info("Available projects with graphs:")
                        for pid, pname, scount in projects:
                            logger.info("  {}  {} ({} scans)".format(pid, pname, scount))
                    else:
                        logger.info("No projects with graph files found.")
                    exit()
                logger.info("[NEO4J] Export complete:\n{}".format(
                    "\n".join("  {}: {}".format(k, v) for k, v in report.items())))
            except (ValueError, ImportError) as e:
                logger.error("[NEO4J] {}".format(e))
                exit(1)
            exit()

        if hasattr(args, "reset") and args.reset == "reset":
            from core.reset import reset_database
            reset_database(keep_workspace=args.keep_workspace)
            exit()

        if hasattr(args, "console"):
            # 静默同步规则和 tamper
            logger.debug("[INIT] Syncing rules and tampers...")
            try:
                RuleCheck().load()
                TamperCheck().load()
            except Exception as e:
                logger.warning("[INIT] Rule/Tamper sync skipped: {}".format(e))
            logger.debug("[INIT] Sync finished.")

            logger.info("[INIT] Enter KunLun-M console mode.")
            shell = KunlunInterpreter()
            shell.start()
            exit()

        if not hasattr(args, "target") or args.target == '':
            parser.print_help()
            exit()

        scan_mode = True
        # 静默同步规则和 tamper（scan 模式也需要）
        logger.debug("[INIT] Syncing rules and tampers...")
        try:
            RuleCheck().load()
            TamperCheck().load()
        except Exception as e:
            logger.warning("[INIT] Rule/Tamper sync skipped: {}".format(e))

        # for api close log
        if hasattr(args, "api") and args.api:
            log_rm()

        logger.debug('[INIT] start Scan Task...')
        logger.debug('[INIT] set logging level: {}'.format(logger.level))

        # check for project data
        if hasattr(args, "origin") and args.origin:
            origin = args.origin
        else:
            origin = "File in {}".format(args.target)

        if hasattr(args, "task_id") and args.task_id:
            s = ScanTask.objects.filter(id=int(args.task_id)).first()
            if not s:
                logger.warning("[INIT] ScanTask {} not found.".format(args.task_id))
                return 1
            from web.index.scan_dispatcher import owns_claim
            owns = owns_claim(s)
            if owns:
                if s.pid is not None and s.pid != os.getpid():
                    return 1
                claimed_start = s.started_at
            if s.is_finished in (-1, 0, 4):
                logger.warning("[INIT] Task already failed or cancelled.")
                return 1

            if int(s.is_finished) == 1:
                logger.info("[INIT] Finished Task.")
                exit()

            if not owns and int(s.is_finished) != 3:
                logger.warning("[INIT] Task is already running without ownership.")
                return 1

            s.target_path = args.target
            s.parameter_config = sys.argv
            s.last_scan_time = timezone.now()
            if not s.task_name:
                s.task_name = get_mainstr_from_filename(args.target)
        else:
            if args.newpro:
                logger.info('[INIT] Use new project for scan task.')
                task_name = random_generator(16)
            else:
                task_name = get_mainstr_from_filename(args.target)
            s = cli.check_scantask(task_name=task_name, target_path=args.target, parameter_config=sys.argv, project_origin=origin, project_des=args.description, auto_yes=args.yes)

            if int(s.is_finished) == 1:
                logger.info("[INIT] Finished Task.")
                exit()

        task = ScanTask.objects.filter(pk=s.pk)
        execution_token = uuid.uuid4().hex
        execution_task_id = int(s.pk)
        started = timezone.now()
        if claimed_start is not None:
            from django.db.models import Q
            claimed = task.filter(
                pk=s.pk, is_finished=2, started_at=claimed_start,
                options_json=s.options_json, dispatch_attempt=s.dispatch_attempt,
                execution_attempt='').filter(
                Q(pid=None) | Q(pid=os.getpid())).update(
                target_path=s.target_path, parameter_config=s.parameter_config,
                last_scan_time=s.last_scan_time, task_name=s.task_name,
                execution_attempt=execution_token,
                settled_execution_attempt='')
            if not claimed:
                logger.warning("[INIT] Execution claim changed before start.")
                return 1
            started = claimed_start
            active = task.filter(
                is_finished=2, started_at=started,
                execution_attempt=execution_token, options_json=s.options_json)
        else:
            claimed = task.filter(
                pk=s.pk, is_finished=3, started_at__isnull=True).update(
                target_path=s.target_path, parameter_config=s.parameter_config,
                last_scan_time=s.last_scan_time, task_name=s.task_name,
                is_finished=2, started_at=started, finished_at=None,
                exit_code=None, error_message=None, pid=None,
                execution_attempt=execution_token,
                settled_execution_attempt='')
            if not claimed:
                logger.warning("[INIT] Task changed before start.")
                return 1
            active = task.filter(
                is_finished=2, started_at=started,
                execution_attempt=execution_token)
            if hasattr(args, "task_id") and args.task_id:
                check_and_new_project_id(s.id, s.task_name, origin,
                                         project_des=args.description)
        s.refresh_from_db()
        execution_owned = True
        set_execution_attempt(execution_task_id, execution_token)
        execution_task_context = set_active_execution_task(execution_task_id)

        # 标识任务id
        sid = str(s.id)
        task_id = int(s.id)
        set_scan_id(task_id)

        #  for api
        if hasattr(args, "api") and args.api:
            print("TaskID: {}".format(task_id))
            # 计算结果路径
            result_url = "{}dashboard/tasks/detail/{}?token={}".format(REMOTE_URL, s.id, s.visit_token)
            print("Result Url: {}".format(result_url))
        else:
            logger.info("TaskID: {}".format(task_id))

        if hasattr(args, "log") and args.log:
            logger.info("[INIT] New Log file {}.log .".format(args.log))
            log_name = args.log
        else:
            logger.info("[INIT] New Log file ScanTask_{}.log .".format(sid))
            log_name = "ScanTask_{}".format(sid)

        log_add(logging.DEBUG, log_name)

        if hasattr(args, "without_vendor"):
            # 共享变量
            import Kunlun_M.settings as settings
            settings.WITH_VENDOR = False if args.without_vendor else settings.WITH_VENDOR
            logger.info("[INIT] Vendor Vuls Scan Status: {}".format(settings.WITH_VENDOR))

        Running(sid).status({'status': 'running', 'report': ''})
        cli.start(args.target, args.format, args.output, args.special_rules, sid, args.language, args.tamper_name, args.black_path, args.unconfirm, args.unprecom, template_path=args.html_template, no_cache=args.no_cache, auto_yes=args.yes, php_entry_file=args.php_entry_file, skip_display=True)

        from django.db import transaction
        with transaction.atomic():
            if not active.update(is_finished=1, pid=None, finished_at=timezone.now(),
                                 exit_code=0, execution_attempt='',
                                 settled_execution_attempt=execution_token):
                logger.warning("[INIT] Task state changed during execution.")
                return 1
            # 与成功状态同一事务发布暂存结果；发布失败则任务失败且旧结果不被覆盖。
            publish_task_results(int(s.pk), execution_attempt=execution_token)

        active = None
        delivery_ok = deliver_task_export(int(s.pk), execution_token)
        if not delivery_ok:
            ScanTask.objects.filter(pk=s.pk).update(
                error_message='任务结果已保存，但导出文件交付失败，可重试导出')
        try:
            cli.display_result(int(s.pk))
        except Exception:
            logger.warning("[INIT] display result failed.", exc_info=True)

        # AI 自动分诊入队（web 界面深度接入；任何异常不得影响扫描结果）
        # Fix 132 (CVE-2026-111217 战役): CLI 扫描结束后的自动 triage 在
        # ThreadPoolExecutor 非 daemon 线程里逐行调 LLM；端点慢/不可达时
        # 每行挂 60s，进程在解释器退出 join 处无限卡死（实案 task6718:
        # EXPORT 完成后 20min 仍在 SSL read）。批处理/门禁链环境用
        # KM_DISABLE_AI_TRIAGE=1 显式关闭；web 界面手动触发不受影响。
        try:
            if getattr(s, "project_id", None) and \
                    os.environ.get("KM_DISABLE_AI_TRIAGE", "") != "1":
                import django
                from web.ai_pipeline import enqueue_project_triage
                enqueue_project_triage(int(s.project_id))
        except Exception as _ai_e:
            logger.warning("[AI] enqueue_project_triage failed: %s" % _ai_e)

        t2 = time.time()

        # 如果开启了上传日志到远程，则上传
        if IS_OPEN_REMOTE_SERVER:
            log_path = os.path.join(LOGS_PATH, "{}.log".format(log_name))

            upload_log(log_path)

        logger.info('[INIT] Done! Consume Time:{ct}s'.format(ct=t2 - t1))
        if not delivery_ok:
            return 1

    except SystemExit as e:
        # 帮助和其他子命令保留原退出语义。任务内提前 exit() 未完成正常返回。
        if active is None:
            raise
        code = e.code if isinstance(e.code, int) and e.code else 1
        message = f"任务提前退出（SystemExit: {e.code}）"
        active.update(is_finished=0, pid=None, finished_at=timezone.now(), exit_code=code,
                      error_message=message[:2000], execution_attempt='')
        if execution_task_id is not None and execution_token:
            try:
                discard_task_export(execution_task_id, execution_token)
            except Exception:
                pass
        logger.warning("[INIT] %s", message)
        raise SystemExit(code) from e

    except (KeyboardInterrupt, Exception) as e:
        interrupted = isinstance(e, KeyboardInterrupt)
        if active is not None:
            active.update(is_finished=0, pid=None, finished_at=timezone.now(),
                          exit_code=130 if interrupted else 1,
                          error_message=(str(e) or type(e).__name__)[:2000],
                          execution_attempt='')
            if execution_task_id is not None and execution_token:
                try:
                    discard_task_export(execution_task_id, execution_token)
                except Exception:
                    pass
        if interrupted:
            logger.warning("[KunLun-M] Stop KunLun-M.")
            sys.exit(130 if scan_mode else 0)
        logger.warning(traceback.format_exc())
        if scan_mode:
            return 1
    finally:
        if execution_owned:
            try:
                from web.index.scan_dispatcher import release_slot
                if 's' in locals() and getattr(s, 'pk', None):
                    release_slot(
                        s.pk, claim=str(s.started_at.timestamp())
                        if getattr(s, 'started_at', None) else None)
            except Exception:
                pass
        if execution_task_id is not None and execution_token:
            try:
                clear_execution_attempt(execution_task_id, execution_token)
                if execution_task_context is not None:
                    reset_active_execution_task(execution_task_context)
                    execution_task_context = None
                ScanTask.objects.filter(
                    pk=execution_task_id, execution_attempt=execution_token
                ).update(execution_attempt='')
            except Exception:
                pass
        if claimed_start is not None:
            try:
                from web.index.scan_dispatcher import try_dispatch
                if ScanTask.objects.filter(pk=s.pk, started_at=claimed_start, is_finished__in=(0, 1)).exclude(
                        error_message="Cancelled by user.").exists():
                    try_dispatch()
            except Exception as exc:
                logger.warning("[INIT] 后续任务调度失败 %s", exc)


if __name__ == '__main__':
    main()
