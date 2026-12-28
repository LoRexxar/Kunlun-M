"""按语言汇总本次调用的回执，保留每次出现。"""


from tools.receipt_evidence import (assess_shard, declarations, fingerprint, language_key,
                                    processing_scope, shard_errors)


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
        declared = declarations(shard=data, result=result)
        raw = result.get('coverage', {})
        coverage = dict(raw) if isinstance(raw, dict) else {}
        coverage_state, failed, conflicts = assess_shard(raw, result.get('scope_files'), declared, language=language)
        reasons = failed + conflicts
        if failed:
            error = error or ', '.join(failed)
        mismatches = shard_errors(language, result, findings)
        if mismatches:
            error = error or ', '.join(mismatches)
            reasons.extend(mismatches)
        if any(language_key(p['language']) == language_key(language) for p in parts):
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
        parts.append(dict(language=language, declared_language=result.get('language', language),
                          code=data.get('code'), complete=not error, error=error,
                          count=len(findings), push_rules=push_rules,
                          raw_digests=[fingerprint('raw', row) for row in findings],
                          coverage=coverage, coverage_state=coverage_state, declarations=declared,
                          scope_files=result.get('scope_files'), coverage_reasons=reasons))
    if not parts:
        errors.append('没有语言分片')
    coverage = dict(parts[0]['coverage']) if len(parts) == 1 else {}
    if len(parts) > 1 and not errors:
        totals = processing_scope(parts)
        if totals is not None:
            coverage.update(scope=totals, applicable_files=totals['selected'],
                            incomplete_files=totals['failed'])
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
