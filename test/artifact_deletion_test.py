"""Pure-unit tests for ``ArtifactDeletion``: the two builders, the parse, the refusals.

No HTTP (the pure-unit tier, specs/04-testing.md invariant 7). The builders are pure
data, so where each id rides reads straight off the ``PolyswarmRequest``; parsing runs
``parse_response`` over a fabricated envelope, including the 202 the create call
answers with. The behaviour against the real server is pinned by
``test_instance_deletion_lifecycle`` (client_scan_test.py) and its async twin.
"""
import datetime as dt

import pytest

from polyswarm_api import exceptions, resources
from polyswarm_api.aio import PolySwarmAsyncAPI
from polyswarm_api.api import PolyswarmAPI
from polyswarm_api.core import parse_response

INSTANCE_ID = '12345678901234567'
DELETION_ID = '76543210987654321'
SHA = 'a' * 64


class _FakeApi:
    uri = 'https://api.example.test/v3'
    community = 'gamma'


class _FakeResponse:
    """Minimal stand-in for httpx.Response that ``parse_response`` reads."""

    def __init__(self, status_code=200, body=None, headers=None):
        self.status_code = status_code
        self._body = body
        self.headers = headers or {}

    def json(self):
        return self._body


def _deletion(**overrides):
    """A deletion as the server renders it (ids are strings)."""
    row = {
        'id': DELETION_ID, 'instance_id': INSTANCE_ID, 'sha256': SHA,
        'artifact_type': 'FILE', 'community': 'delta', 'state': 'QUEUED',
        'created': '2026-12-08T19:00:00', 'updated': '2026-12-08T19:00:01',
        'completed': None, 'error': None,
        'result': {
            'instances_deleted': 0, 'objects_purged': 0, 'objects_already_absent': 0,
            'objects_retained': [], 'archives_requeued': 0, 'bundles_withdrawn': 0,
        },
    }
    row.update(overrides)
    return row


def _parsed(request, status_code, row):
    parse_response(_FakeResponse(status_code, {'status': 'OK', 'result': row}), request)
    return request._result


# ── Request shape ────────────────────────────────────────────────────


class TestArtifactDeletionRequests:
    def test_create_deletes_the_instance_with_only_its_id_in_the_query(self):
        api = _FakeApi()
        req = resources.ArtifactDeletion.create(api, instance_id=INSTANCE_ID)
        assert req.method == 'DELETE'
        assert req.url == f'{api.uri}/instance'
        assert req.params == {'id': INSTANCE_ID}
        assert req.input_json is None
        assert req.result_parser is resources.ArtifactDeletion

    def test_create_sends_an_int_id_as_its_decimal_string(self):
        req = resources.ArtifactDeletion.create(_FakeApi(), instance_id=int(INSTANCE_ID))
        assert req.params == {'id': INSTANCE_ID}

    def test_get_reads_the_deletion_with_only_its_id_in_the_query(self):
        api = _FakeApi()
        req = resources.ArtifactDeletion.get(api, id=DELETION_ID)
        assert req.method == 'GET'
        assert req.url == f'{api.uri}/instance/deletion'
        assert req.params == {'id': DELETION_ID}
        assert req.input_json is None
        assert req.result_parser is resources.ArtifactDeletion


class TestClientMethods:
    """Both clients hand ``_single`` the builders' descriptors. The sync client is the
    generated mirror the CLI calls, so a regeneration that loses a method fails here."""

    _EXPECTED = [
        ('DELETE', f'{_FakeApi.uri}/instance', {'id': INSTANCE_ID}),
        ('GET', f'{_FakeApi.uri}/instance/deletion', {'id': DELETION_ID}),
    ]

    def test_sync_client(self):
        sent = []
        with PolyswarmAPI(key='k' * 32, uri=_FakeApi.uri, community='gamma') as api:
            api._single = lambda request, *a, **kw: sent.append(request)
            api.instance_deletion_create(INSTANCE_ID)
            api.instance_deletion_get(DELETION_ID)
        assert [(r.method, r.url, r.params) for r in sent] == self._EXPECTED

    async def test_async_client(self):
        sent = []

        async def fake_single(request, *a, **kw):
            sent.append(request)

        async with PolySwarmAsyncAPI(key='k' * 32, uri=_FakeApi.uri, community='gamma') as api:
            api._single = fake_single
            await api.instance_deletion_create(INSTANCE_ID)
            await api.instance_deletion_get(DELETION_ID)
        assert [(r.method, r.url, r.params) for r in sent] == self._EXPECTED


# ── Parse ────────────────────────────────────────────────────────────


class TestArtifactDeletionParsing:
    def test_the_202_create_answer_parses_into_a_deletion(self):
        req = resources.ArtifactDeletion.create(_FakeApi(), instance_id=INSTANCE_ID)
        deletion = _parsed(req, 202, _deletion())
        assert req.status_code == 202
        assert isinstance(deletion, resources.ArtifactDeletion)
        assert deletion.id == DELETION_ID
        assert deletion.instance_id == INSTANCE_ID
        assert int(deletion) == int(DELETION_ID)
        assert deletion.sha256 == SHA
        assert deletion.artifact_type == 'FILE'
        assert deletion.community == 'delta'
        assert deletion.state == 'QUEUED'
        assert deletion.created == dt.datetime(2026, 12, 8, 19, 0, 0)
        assert deletion.updated == dt.datetime(2026, 12, 8, 19, 0, 1)
        assert deletion.completed is None
        assert deletion.error is None
        assert isinstance(deletion.result, resources.ArtifactDeletionResult)
        assert deletion.result.instances_deleted == 0
        assert deletion.result.objects_retained == []

    def test_a_completed_deletion_carries_its_result(self):
        retained = [{'reason': 'SHARED_WITH_LIVE_ARTIFACT', 'count': 1}]
        row = _deletion(state='COMPLETED', completed='2026-12-08T19:05:00', result={
            'instances_deleted': 2, 'objects_purged': 3, 'objects_already_absent': 1,
            'objects_retained': retained, 'archives_requeued': 1, 'bundles_withdrawn': 4,
        })
        deletion = _parsed(resources.ArtifactDeletion.get(_FakeApi(), id=DELETION_ID), 200, row)
        assert deletion.state == 'COMPLETED'
        assert deletion.completed == dt.datetime(2026, 12, 8, 19, 5, 0)
        result = deletion.result
        assert (result.instances_deleted, result.objects_purged, result.objects_already_absent,
                result.archives_requeued, result.bundles_withdrawn) == (2, 3, 1, 1, 4)
        assert result.objects_retained == retained

    def test_a_failed_deletion_names_its_cause(self):
        row = _deletion(state='FAILED', error='STORAGE_UNAVAILABLE')
        deletion = _parsed(resources.ArtifactDeletion.get(_FakeApi(), id=DELETION_ID), 200, row)
        assert deletion.state == 'FAILED'
        assert deletion.error == 'STORAGE_UNAVAILABLE'
        assert deletion.completed is None

    def test_null_result_and_retained_list(self):
        assert resources.ArtifactDeletion(_deletion(result=None)).result is None
        result = resources.ArtifactDeletion(_deletion(result={'objects_retained': None})).result
        assert result.objects_retained == []
        assert result.objects_purged is None


# ── Refusals ─────────────────────────────────────────────────────────


class TestArtifactDeletionRefusals:
    """Each refusal as a caller sees it: the exception class, and the server's
    machine-readable code at ``exc.request.errors['code']`` (specs/05-downstream-contract.md)."""

    @pytest.mark.parametrize('status_code, code, raised', [
        (401, None, exceptions.RequestException),
        (401, 'FEATURE_REQUIRED', exceptions.RequestException),
        (401, 'COMMUNITY_NOT_ACCESSIBLE', exceptions.RequestException),
        (403, 'PUBLIC_COMMUNITY', exceptions.RequestException),
        (404, None, exceptions.NotFoundException),
        (422, 'NOT_PROCESSED', exceptions.FailedInstanceException),
        (429, None, exceptions.UsageLimitsExceededException),
    ])
    def test_refusal(self, status_code, code, raised):
        errors = {'code': code} if code else None
        req = resources.ArtifactDeletion.create(_FakeApi(), instance_id=INSTANCE_ID)
        body = {'status': 'error', 'result': 'refused', 'errors': errors}
        with pytest.raises(raised) as ei:
            parse_response(_FakeResponse(status_code, body), req)
        assert type(ei.value) is raised
        assert ei.value.request.status_code == status_code
        assert ei.value.request.errors == errors
