"""按语言汇总本次调用的回执，保留每次出现。"""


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
        coverage = result.get('coverage', {})
        if not isinstance(coverage, dict):
            coverage = {}
            error = error or '覆盖字段损坏'
        push_rules = result.get('push_rules', 0)
        if type(push_rules) is not int or push_rules < 0:
            push_rules = 0
            error = error or '规则计数损坏'
        if data.get('code') != 1001:
            detail = data.get('msg')
            if detail and detail != 'Exception':
                error = detail
            error = error or detail or '扫描失败'
        if coverage.get('complete') is False:
            error = error or '覆盖不完整'
        if error:
            errors.append(f'{language} 分片未完成（{error}）')
        rows.extend(findings)
        parts.append(dict(language=language, complete=not error, error=error,
                          count=len(findings), push_rules=push_rules,
                          coverage=coverage))
    if not parts:
        errors.append('没有语言分片')
    coverage = dict(parts[0]['coverage']) if len(parts) == 1 else {}
    coverage.update(shards=parts, complete=not errors)
    result = dict(vulnerabilities=rows, decisions=decisions,
                  language=','.join(p['language'] for p in parts),
                  framework=framework, extension=extension_count, file=file_count,
                  target_directory=target_directory, coverage=coverage,
                  push_rules=sum(p['push_rules'] for p in parts),
                  trigger_rules=len({str(row['id']) for row in rows if row.get('id')}))
    return dict(code=1002 if errors else 1001,
                msg='；'.join(errors) or 'scan finished', result=result)
