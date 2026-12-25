"""按语言汇总本次调用的回执，保留每次出现。"""


from tools.receipt_evidence import scope_errors, fingerprint


def _coverage_status(result):
    """区分覆盖信息完整、明确不完整、缺失未知与完整/受限冲突。"""
    if 'coverage' not in result:
        return {}, 'unknown', False, ['缺少覆盖信息'], False
    raw = result.get('coverage')
    if not isinstance(raw, dict):
        return {}, 'invalid', False, ['覆盖字段损坏'], True
    cov = dict(raw)
    reasons = []
    if cov.get('status', 'success') != 'success' or cov.get('execution_complete') is False:
        reasons.append('execution_failed')
    if cov.get('error'):
        reasons.append('error')
    if cov.get('timeout') or cov.get('timed_out'):
        reasons.append('timeout')
    if cov.get('pb_budget_tripped'):
        reasons.append('pb_budget_tripped')
    if cov.get('analysis_warnings'):
        reasons.append('analysis_warnings')
    if cov.get('analysis_state') in ('failed', 'limited', 'timeout'):
        reasons.append('analysis_%s' % cov.get('analysis_state'))
    graph_not_required = (cov.get('graph_required') is False
                          and cov.get('analysis_state') == 'not_required')
    if ((not graph_not_required or cov.get('complete') is False)
            and (cov.get('graph_issue') or cov.get('incomplete_files')
                 or cov.get('php_incomplete_files') or cov.get('edges_complete') is False)):
        reasons.append('graph_incomplete')
    scope = cov.get('scope')
    if scope is not None:
        reasons.extend(scope_errors(scope, result.get('scope_files')))
    limited = isinstance(scope, dict) and scope.get('state') in ('partial', 'skipped')
    if isinstance(scope, dict) and (scope.get('failed') or scope.get('state') == 'failed'):
        reasons.append('scope_failed')
    if cov.get('complete') is False:
        if not reasons and limited and cov.get('execution_complete') is True:
            return cov, 'partial', False, ['策略跳过'], False
        return cov, 'incomplete', False, reasons or ['覆盖不完整'], True
    if cov.get('complete') is not True:
        return cov, 'unknown', False, ['覆盖信息不完整'], False
    if limited and not graph_not_required:
        reasons.append('scope_incomplete')
    if reasons:
        return cov, 'conflict', False, reasons, False
    return cov, 'complete', True, [], False


def aggregate_receipts(shards, file_count, extension_count, target_directory):
    framework = None
    rows, parts, errors, decisions = [], [], [], []
    for language, payload, error in sorted(shards, key=lambda item: item[0]):
        data = payload if isinstance(payload, dict) else {}
        result = data.get('result')
        result = result if isinstance(result, dict) else {}
        framework = result.get('framework', framework)
        findings = result.get('vulnerabilities')
        if not isinstance(findings, list) or not all(isinstance(row, dict) and row for row in findings):
            findings = []
            error = error or '缺少有效回执'
        # 原回执可能没有逐项判定，保留空位以免后续分片的判定错配。
        details = result.get('decisions')
        if details is None:
            details = [None] * len(findings)
        elif not isinstance(details, list) or len(details) != len(findings):
            error = error or '判定数量与结果不符'
            details = [None] * len(findings)
        decisions.extend(details)
        coverage, coverage_state, coverage_complete, reasons, coverage_error = (
            _coverage_status(result))
        if coverage_error:
            error = error or '覆盖字段损坏'
        elif coverage_state == 'incomplete':
            error = error or '覆盖不完整'
        coverage['complete'] = coverage_complete
        if any(p['language'] == language for p in parts):
            error = '重复分片'
        push_rules = result.get('push_rules', 0)
        if type(push_rules) is not int or push_rules < 0:
            push_rules = 0
            error = error or '规则计数损坏'
        if data.get('code') != 1001:
            detail = data.get('msg')
            if detail and detail != 'Exception':
                error = detail
            error = error or detail or '扫描失败'
        if error:
            errors.append(f'{language} 分片未完成（{error}）')
        rows.extend(findings)
        parts.append(dict(language=language, code=data.get('code'), complete=not error, error=error,
                          count=len(findings), push_rules=push_rules,
                          raw_digests=[fingerprint('raw', row) for row in findings],
                          coverage=coverage, coverage_state=coverage_state,
                          scope_files=result.get('scope_files'), coverage_reasons=reasons))
    if not parts:
        errors.append('没有语言分片')
    coverage = dict(parts[0]['coverage']) if len(parts) == 1 else {}
    states = [p.get('coverage_state') for p in parts]
    if errors:
        aggregate_state = 'incomplete'
    elif states and all(state == 'complete' for state in states):
        aggregate_state = 'complete'
    elif 'conflict' in states:
        aggregate_state = 'conflict'
    elif 'unknown' in states:
        aggregate_state = 'unknown'
    elif 'partial' in states:
        aggregate_state = 'partial'
    else:
        aggregate_state = 'incomplete'
    coverage.update(
        shards=parts,
        complete=(not errors and bool(states)
                  and all(state == 'complete' for state in states)),
        execution_complete=not errors,
        coverage_state=aggregate_state,
    )
    result = dict(vulnerabilities=rows, decisions=decisions,
                  language=','.join(p['language'] for p in parts),
                  framework=framework, extension=extension_count, file=file_count,
                  target_directory=target_directory, coverage=coverage,
                  push_rules=sum(p['push_rules'] for p in parts),
                  trigger_rules=len({str(row['id']) for row in rows if row.get('id')}))
    return dict(code=1002 if errors else 1001,
                msg='；'.join(errors) or 'scan finished', result=result)
