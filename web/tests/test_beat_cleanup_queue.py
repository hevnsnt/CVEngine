"""Celery's daily result cleanup goes to a queue a worker lane consumes, never to the default 'celery' queue that no lane reads."""
from django.conf import settings
from django.test import TestCase

from tests.test_entrypoint import worker_commands


def consumed_queues():
    queues = set()
    for cmd in worker_commands():
        if '-Q ' in cmd:
            queues.update(cmd.split('-Q ')[1].split()[0].split(','))
    return queues


class BackendCleanupQueueTests(TestCase):
    def test_the_settings_entry_names_a_consumed_queue(self):
        entry = settings.CELERY_BEAT_SCHEDULE['celery.backend_cleanup']
        self.assertEqual(entry['task'], 'celery.backend_cleanup')
        self.assertIn(entry['options']['queue'], consumed_queues())
        self.assertNotIn('celery', consumed_queues(), 'the default queue is not a lane; nothing may be sent there')

    def test_beat_start_leaves_the_row_on_that_queue(self):
        """What the scheduler's start does (setup_schedule: install_default_entries writes the row with no queue, then
        update_from_dict(beat_schedule) writes the same name again). An install whose row an older start wrote with no queue gets the queue too."""
        from django_celery_beat.models import PeriodicTask
        from django_celery_beat.schedulers import ModelEntry
        from cvengine.celery import app
        ModelEntry.from_entry('celery.backend_cleanup', app=app, task='celery.backend_cleanup',
                              schedule=__import__('celery').schedules.crontab('0', '4', '*'), options={'expire_seconds': 12 * 3600})
        self.assertIn(PeriodicTask.objects.get(name='celery.backend_cleanup').queue, (None, ''))
        # update_from_dict writes each beat_schedule entry through ModelEntry.from_entry (the scheduler itself closes the test's connection)
        ModelEntry.from_entry('celery.backend_cleanup', app=app, **app.conf.beat_schedule['celery.backend_cleanup'])
        row = PeriodicTask.objects.get(name='celery.backend_cleanup')
        self.assertEqual(row.queue, 'cve_feed_queue')
        self.assertTrue(row.enabled)
