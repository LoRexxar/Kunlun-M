"""按语言汇总本次调用的回执，保留每次出现。"""


def aggregate_receipts(shards, file_count, extension_count, target_directory):
    framework = None
    rows, parts, errors = [], [], []
    for language, payload, error in sorted(shards, key=lambda item: item[0]):
        data = payload if isinstance(payload, dict) else {}
        result = data.get('result')
        result = result if isinstance(result, dict) else {}
        framework = result.get('framework', framework)
        findings = result.get('vulnerabilities')
        if not isinstance(findings, list) or not all(isinstance(row, dict) for row in findings):
            findings = []
            error = error or '缺少有效回执'
        if data.get('code') != 1001:
            error = error or data.get('msg') or '扫描失败'
        if error:
            errors.append(f'{language} 分片未完成（{error}）')
        rows.extend(findings)
        parts.append(dict(language=language, complete=not error, error=error,
                          count=len(findings), push_rules=result.get('push_rules', 0),
                          coverage=result.get('coverage', {})))
    if not parts:
        errors.append('没有语言分片')
    coverage = dict(parts[0]['coverage']) if len(parts) == 1 else {}
    coverage.update(shards=parts, complete=not errors)
    result = dict(vulnerabilities=rows, language=','.join(p['language'] for p in parts),
                  framework=framework, extension=extension_count, file=file_count,
                  target_directory=target_directory, coverage=coverage,
                  push_rules=sum(p['push_rules'] for p in parts),
                  trigger_rules=len({str(row['id']) for row in rows if row.get('id')}))
    return dict(code=1002 if errors else 1001,
                msg='；'.join(errors) or 'scan finished', result=result)
