import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0022_scanresulttask_linked_cve'),
    ]

    operations = [
        migrations.AlterField(
            model_name='scanresulttask',
            name='result_type',
            field=models.TextField(),
        ),
        migrations.AlterField(
            model_name='scanresulttask',
            name='source_code',
            field=models.TextField(),
        ),
        migrations.CreateModel(
            name='ResultAnalysis',
            fields=[
                ('id', models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('task_id', models.IntegerField()),
                ('analysis', models.TextField(blank=True)),
                ('result', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='index.scanresulttask')),
            ],
            options={
                'indexes': [models.Index(fields=['result', 'task_id'], name='result_analysis_task_idx')],
            },
        ),
    ]
