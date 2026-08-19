from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("monitor", "0003_alter_block_status")]

    operations = [
        migrations.AlterField(
            model_name="logcursor",
            name="path",
            field=models.CharField(max_length=700, unique=True),
        ),
    ]
