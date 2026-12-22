from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0033_settled_execution_attempt'),
    ]

    operations = [
        migrations.AddField(
            model_name='scantask',
            name='export_status',
            field=models.CharField(blank=True, default='', max_length=20),
        ),
        migrations.AddField(
            model_name='scantask',
            name='export_path',
            field=models.TextField(blank=True, default=''),
        ),
        migrations.AddField(
            model_name='scantask',
            name='export_pending_path',
            field=models.TextField(blank=True, default=''),
        ),
        migrations.AddField(
            model_name='scantask',
            name='export_digest',
            field=models.CharField(blank=True, default='', max_length=64),
        ),
        migrations.AddField(
            model_name='scantask',
            name='export_error',
            field=models.TextField(blank=True, default=''),
        ),
        migrations.AddField(
            model_name='scantask',
            name='export_attempt',
            field=models.CharField(blank=True, default='', max_length=64),
        ),
        migrations.AddField(
            model_name='scantask',
            name='export_delivered_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='scantask',
            name='vendor_declarations',
            field=models.TextField(blank=True, default='[]'),
        ),
    ]
