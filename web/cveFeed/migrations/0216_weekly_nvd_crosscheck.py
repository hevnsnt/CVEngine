from django.db import migrations


def schedule(apps, schema_editor):
    Interval = apps.get_model('django_celery_beat', 'IntervalSchedule')
    PeriodicTask = apps.get_model('django_celery_beat', 'PeriodicTask')
    interval, _ = Interval.objects.get_or_create(every=7, period='days')
    PeriodicTask.objects.get_or_create(name='cvengine-weekly-nvd-crosscheck', defaults={
        'task': 'crosscheck_nvd_ranges', 'interval': interval, 'enabled': True, 'queue': 'cve_feed_queue'})


def unschedule(apps, schema_editor):
    apps.get_model('django_celery_beat', 'PeriodicTask').objects.filter(name='cvengine-weekly-nvd-crosscheck').delete()


class Migration(migrations.Migration):
    dependencies = [('cveFeed', '0215_review_policy'), ('django_celery_beat', '0001_initial')]
    operations = [migrations.RunPython(schedule, unschedule)]
