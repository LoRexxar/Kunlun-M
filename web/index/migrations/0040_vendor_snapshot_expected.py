from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0039_export_target_and_vendor_snapshots'),
    ]

    operations = [
        migrations.AddField(
            model_name='scantask',
            name='vendor_snapshot_expected',
            field=models.IntegerField(blank=True, default=None, null=True),
        ),
    ]
