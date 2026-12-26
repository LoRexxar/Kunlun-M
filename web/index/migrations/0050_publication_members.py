from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0049_archived_graph_gap'),
    ]

    operations = [
        migrations.CreateModel(
            name='PublicationMembers',
            fields=[
                ('publication_id', models.CharField(max_length=32, primary_key=True, serialize=False)),
                ('task_id', models.IntegerField()),
                ('project_id', models.IntegerField()),
                ('evidence_digest', models.CharField(max_length=64)),
                ('schema', models.IntegerField(default=1)),
                ('members', models.JSONField()),
                ('checksum', models.CharField(max_length=64)),
            ],
        ),
        migrations.AlterModelOptions(
            name='discussiondoc',
            options={'ordering': ('-created_at',)},
        ),
        migrations.AlterModelOptions(
            name='verdictevent',
            options={'ordering': ('-created_at',)},
        ),
    ]
