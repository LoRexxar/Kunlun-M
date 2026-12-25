import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0048_archived_publication'),
    ]

    operations = [
        migrations.CreateModel(
            name='ArchivedGraphGap',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('project_id', models.IntegerField()),
                ('origin', models.TextField()),
                ('identity', models.CharField(max_length=64)),
                ('repaired_by', models.CharField(default='', max_length=64)),
                ('task', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='index.scantask')),
            ],
            options={
                'unique_together': {('task', 'identity')},
            },
        ),
    ]
