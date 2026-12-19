import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0022_scanresulttask_linked_cve'),
    ]

    operations = [
        migrations.CreateModel(
            name='ResultAnalysis',
            fields=[
                ('id', models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('task_id', models.IntegerField()),
                ('analysis', models.TextField(blank=True)),
                ('is_unconfirm', models.BooleanField(default=False)),
                ('result', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='index.scanresulttask')),
            ],
            options={
                'indexes': [models.Index(fields=['task_id', 'result'], name='result_analysis_task_idx')],
            },
        ),
    ]
