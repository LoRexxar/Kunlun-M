# -*- coding: utf-8 -*-
import json
import os

FRAMEWORK_NAME = 'CakePHP'
DEPENDENCIES = {'composer': ['cakephp/cakephp']}


def detect(project_dir, language='php'):
    """检测是否为 CakePHP 项目（Fix 119a, CVE-2026-44381）

    1) composer.json（根或 app/，cake2 app skeleton 的 composer 位于
       app/composer.json）require cakephp/cakephp
    2) 目录结构指纹（框架常以 submodule 形式内置而非 composer 依赖）：
       - lib/Cake                       经典 cake2 app skeleton
       - app/Lib/cakephp                MISP 式 vendored submodule
       - app/Controller + app/Model     裸 cake2 app 树
    """
    for composer in (os.path.join(project_dir, 'composer.json'),
                     os.path.join(project_dir, 'app', 'composer.json')):
        if os.path.isfile(composer):
            try:
                with open(composer, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                deps = {}
                deps.update(data.get('require', {}))
                deps.update(data.get('require-dev', {}))
                if any(d == 'cakephp/cakephp' or d.startswith('cakephp/')
                       for d in deps):
                    return True
            except (json.JSONDecodeError, OSError):
                pass
    return (os.path.isdir(os.path.join(project_dir, 'lib', 'Cake'))
            or os.path.isdir(os.path.join(project_dir, 'app', 'Lib', 'cakephp'))
            or (os.path.isdir(os.path.join(project_dir, 'app', 'Controller'))
                and os.path.isdir(os.path.join(project_dir, 'app', 'Model'))))


FILTER_FUNCTIONS = {}
# CakePHP 依赖 _base.php 标准库过滤函数

# 污点源不走 CONTROLLED_SOURCES（无全局 source 函数）：源是 Controller
# 属性/ CakeRequest 对象（$this->request / $this->passedArgs /
# $request->query()），由图引擎 source_discovery FRAMEWORK_CONFIGS
# ['cakephp']（Fix 119a/119b）注册。

EXTRA_SINKS = [
    # Fix 119c (CVE-2026-44381): Model::find($type, $query) — $query 的
    # order/sort 键被 DboSource::order 字符串拼接进 ORDER BY（无标识符
    # 引用），MISP 2.5.36 EventsController index REST 直接把
    # $this->passedArgs 复制进 $rules['order']。修复版 2.5.37 以
    # findOrder() 白名单收口（fix 53fc6be7da）。conditions 值位置由
    # DboSource value() 引号转义，属值位置语义，与 order 标识符位不同。
    ("->find(", [1006]),
    # Model::query($sql) — 原生 SQL 直通道（与 $wpdb->query 同语义）。
    ("->query(", [1006]),
]
