"""仅增加受管执行清单，不移动旧数据。"""
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('index', '0044_archive_evidence')]
    operations = [
        migrations.CreateModel(
            name='TaskInputManifest',
            fields=[
                ('id', models.AutoField(primary_key=True, serialize=False)),
                ('task_id', models.IntegerField()),
                ('execution_attempt', models.CharField(max_length=64)),
                ('manifest_id', models.CharField(max_length=64, unique=True)),
                ('plan_digest', models.CharField(max_length=64)),
                ('document', models.TextField()),
                ('receipt', models.TextField(null=True)),
            ],
            options={'unique_together': {('task_id', 'execution_attempt')}},
        ),
    ]
