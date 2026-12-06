import hashlib
import json

from django.db import migrations

BATCH = 1000


def _fingerprint(state):
    """``cveFeed.changes.fingerprint`` of a state with no screenshot in it (copied here: a migration keeps the rule it was written with)."""
    return hashlib.sha1(json.dumps(state, sort_keys=True).encode()).hexdigest()


def _review_key(kind, evidence, fingerprint, mark):
    """``cveFeed.reviewer.review_key`` as it stands when this migration is written."""
    basis = f'{kind}|{evidence}|{fingerprint or ""}'
    if mark:
        basis += f'|n{mark}'
    return hashlib.sha1(basis.encode()).hexdigest()


def carry_reviews_over(apps, schema_editor):
    """The finding review is keyed on the host state without the screenshot from now on (``changes.review_fingerprint``). A review made in the
    host's current state gets the key it has under the new rule, so the update does not review every open finding of a host with a screenshot
    again. Only hosts whose state holds a screenshot have a different key; a review made in an earlier state of the host keeps its key, as before.
    The keys are judged in Python and written by primary key in batches."""
    HostState = apps.get_model('cveFeed', 'HostState')
    FindingReview = apps.get_model('cveFeed', 'FindingReview')
    moved = {}
    for project_id, host, old, state in (HostState.objects.filter(state__has_key='screenshot')
                                         .values_list('project_id', 'host', 'fingerprint', 'state').iterator(chunk_size=BATCH)):
        if not isinstance(state, dict) or not old:
            continue
        new = _fingerprint({k: v for k, v in state.items() if k != 'screenshot'})
        if new != old:
            moved[(project_id, host)] = (old, new)
    if not moved:
        return
    projects = sorted({project_id for project_id, _ in moved})
    rows = (FindingReview.objects.filter(triage__project_id__in=projects)
            .values_list('pk', 'review_key', 'triage__project_id', 'triage__host', 'triage__kind', 'triage__evidence_key', 'triage__signature',
                         'triage__notes_mark').order_by('pk'))
    changed = []
    for pk, key, project_id, host, kind, evidence_key, signature, mark in rows.iterator(chunk_size=BATCH):
        pair = moved.get((project_id, host))
        if pair is None:
            continue
        evidence = evidence_key or signature
        if key == _review_key(kind, evidence, pair[0], mark):
            changed.append(FindingReview(pk=pk, review_key=_review_key(kind, evidence, pair[1], mark)))
    for start in range(0, len(changed), BATCH):
        FindingReview.objects.bulk_update(changed[start:start + BATCH], ['review_key'])


class Migration(migrations.Migration):
    """Carries the finding reviews of each host's current state over to the review key without the screenshot hash. No schema change. Going
    back leaves the keys as they are: the previous release then reviews those findings once more."""

    dependencies = [
        ('cveFeed', '0207_aiusage_reasoning_kind_tier'),
    ]

    operations = [
        migrations.RunPython(carry_reviews_over, migrations.RunPython.noop),
    ]
