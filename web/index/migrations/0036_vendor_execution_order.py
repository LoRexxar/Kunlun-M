from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0035_archive_import_integrity'),
    ]

    operations = [
        migrations.AddField(
            model_name='scantask',
            name='vendor_declaration_attempt',
            field=models.CharField(blank=True, default='', max_length=64),
        ),
        migrations.AddField(
            model_name='projectvendors',
            name='published_task_id',
            field=models.IntegerField(db_index=True, default=0),
        ),
    ]
