from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('index', '0042_shard_manifest')]
    operations = [
        migrations.CreateModel(
            name='ArchivedResultReceipt',
            fields=[
                ('id', models.AutoField(primary_key=True, serialize=False)),
                ('project_id', models.IntegerField()),
                ('task_id', models.IntegerField()),
                ('result_id', models.IntegerField()),
            ],
            options={'unique_together': {('project_id', 'task_id', 'result_id')}},
        ),
    ]
