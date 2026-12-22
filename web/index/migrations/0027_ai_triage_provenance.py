from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0026_scanslot'),
    ]

    operations = [
        migrations.AddField(
            model_name='scanresulttask',
            name='ai_evidence_version',
            field=models.CharField(blank=True, default='', max_length=64),
        ),
        migrations.AddField(
            model_name='scanresulttask',
            name='ai_inherited',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='scanresulttask',
            name='ai_needs_review',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='scanresulttask',
            name='ai_source_task_id',
            field=models.IntegerField(blank=True, null=True),
        ),
        migrations.CreateModel(
            name='ResultAiTriage',
            fields=[
                ('id', models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('task_id', models.IntegerField(db_index=True)),
                ('ai_verdict', models.CharField(blank=True, default='', max_length=20)),
                ('ai_confidence', models.CharField(blank=True, default='', max_length=10)),
                ('ai_reasoning', models.TextField(blank=True, default='')),
                ('ai_fix', models.TextField(blank=True, default='')),
                ('ai_severity_adjust', models.CharField(blank=True, default='', max_length=10)),
                ('ai_analyzed_at', models.DateTimeField(blank=True, null=True)),
                ('source_task_id', models.IntegerField(blank=True, null=True)),
                ('evidence_version', models.CharField(blank=True, default='', max_length=64)),
                ('inherited', models.BooleanField(default=False)),
                ('needs_review', models.BooleanField(default=False)),
                ('result', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='index.scanresulttask')),
            ],
            options={
                'unique_together': {('result', 'task_id')},
                'indexes': [models.Index(fields=['task_id', 'result'], name='result_ai_task_idx')],
            },
        ),
    ]
