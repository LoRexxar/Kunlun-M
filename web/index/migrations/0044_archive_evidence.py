import hashlib
import json

from django.db import migrations, models


def retain_issues(apps, schema_editor):
    """0043 将尚未恢复的历史配对仅记在导入报告中。保留可辨认的逐项事实。"""
    db = schema_editor.connection.alias
    batches = apps.get_model('index', 'ImportBatch').objects.using(db)
    issues = apps.get_model('index', 'ArchivedReceiptIssue').objects.using(db)
    for batch in batches.order_by('pk').iterator():
        try:
            report = json.loads(batch.report_json)
        except (TypeError, ValueError):
            continue
        if not isinstance(report, dict):
            continue
        missing = [v for v in report.get('missing_evidence') or [] if isinstance(v, dict)]
        runs = {s.get('old_task_id'): s.get('source_run_key') for s in report.get('task_decisions') or []
                if isinstance(s, dict)}
        hashes = {v.get('result_id'): v['old_vul_hash'] for v in missing if v.get('old_vul_hash')}
        for item in missing:
            if item.get('section') != 'receipts':
                continue
            tid, rid = item.get('task_id'), item.get('result_id')
            source = [batch.old_project_hash, report.get('old_project_id'), item]
            if tid in runs and rid in hashes:
                source = dict(section='receipts', project_hash=batch.old_project_hash,
                              project_id=report.get('old_project_id'), task_id=tid,
                              source_run_key=runs[tid] or '', result_id=rid, vul_hash=hashes[rid])
                item = dict(source, reason=item['reason'])
            key = hashlib.sha256(json.dumps(source, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
            issues.get_or_create(project_id=batch.target_project_id, issue_key=key,
                                 defaults={'detail': json.dumps(dict(item, issue_key=key), ensure_ascii=False)})



class Migration(migrations.Migration):
    dependencies = [('index', '0043_archived_result_receipt')]
    operations = [
        migrations.CreateModel(
            name='ArchivedResultIdentity',
            fields=[
                ('id', models.AutoField(primary_key=True, serialize=False)),
                ('project_id', models.IntegerField()),
                ('result_id', models.IntegerField()),
                ('evidence', models.TextField()),
            ],
            options={'unique_together': {('project_id', 'result_id')}},
        ),
        migrations.CreateModel(
            name='ArchivedReceiptIssue',
            fields=[
                ('id', models.AutoField(primary_key=True, serialize=False)),
                ('project_id', models.IntegerField()),
                ('issue_key', models.CharField(max_length=64)),
                ('detail', models.TextField()),
                ('resolved', models.BooleanField(default=False)),
            ],
            options={'unique_together': {('project_id', 'issue_key')}},
        ),
        migrations.RunPython(retain_issues, migrations.RunPython.noop),
    ]
