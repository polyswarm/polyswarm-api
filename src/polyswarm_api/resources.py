import logging
import os
import io
import functools
from enum import Enum
from hashlib import sha256 as _sha256, sha1 as _sha1, md5 as _md5
from urllib.parse import urlparse

# Windows might raise an OSError instead of an ImportError like this
# OSError: [WinError 193] %1 is not a valid Win32 application
try:
    import yara
except (ImportError, OSError):
    yara = None

from polyswarm_api import exceptions, core, settings

logger = logging.getLogger(__name__)

#####################################################################
# Resources returned by the API
#####################################################################


class Engine(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/microengines'

    def __init__(self, content, api=None):
        super().__init__(content=content, api=api)
        self.id = str(content['id'])
        self.name = content['name']

        account_number = content.get('accountNumber')
        self.account_number = str(account_number) if account_number else None

        self.engine_type = content.get('engineType', 'microengine')
        self.is_microengine = self.engine_type == 'microengine'
        self.is_arbiter = self.engine_type == 'arbiter'

        self.status = content.get('status', 'disabled')
        self.verified = self.status == 'verified'

        # These fields can be `null`; don't replace w/ default value in `get()`
        self.artifact_types = set(content.get('artifactTypes') or [])
        self.tags = set(content.get('tags') or [])
        self.communities = set(content.get('communities') or [])
        self.mimetypes = set(content.get('mimeTypes') or [])

        self.created_at = core.parse_isoformat(content.get('createdAt'))
        self.modified_at = core.parse_isoformat(content.get('modifiedAt'))
        self.archived_at = core.parse_isoformat(content.get('archivedAt'))

    @classmethod
    def _list_headers(cls, api):
        return {'Authorization': None}

    def __hash__(self):
        return hash(self.id)

    def __eq__(self, other):
        return self.id == other.id if isinstance(other, Engine) else False

    def __repr__(self):
        return '{}(name={}, status={}, engine_type={})'.format(
            self.__class__.__name__,
            self.name,
            self.status,
            self.engine_type,
        )


class ToolMetadata(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/artifact/metadata'


class MetadataMapping(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/search/metadata/mappings'


class MetadataRawSearch(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/search/metadata/raw'

    @classmethod
    def search(cls, api, body, community=None):
        """``body`` is the caller's whole query and travels untouched. The
        community is scope, not query, and the server reads it from the query
        string - folding it into the body would pick scope with a key the
        server's grammar then rejects."""
        return core.PolyswarmRequest(
            api=api,
            method='POST',
            url=f'{api.uri}{cls.RESOURCE_ENDPOINT}',
            params={'community': community or api.community},
            json=body,
            result_parser=cls,
        )


class MetadataFieldProperties(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/search/metadata/properties'
    RESOURCE_ID_KEYS = ['field_path']

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.field_path = content['field_path']
        self.description = content.get('description')
        self.example = content.get('example')
        self.category = content.get('category')
        self.aliases = content.get('aliases')
        self.created = core.parse_isoformat(content.get('created'))
        self.updated = core.parse_isoformat(content.get('updated'))


class Metadata(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/search/metadata/query'
    KNOWN_KEYS = {'artifact', 'exiftool', 'hash', 'lief', 'pefile', 'scan', 'strings'}

    def __init__(self, content, api=None):
        super().__init__(content=content, api=api)
        self.created = core.parse_isoformat(self.artifact.get('created'))

        self.id = self._get('artifact.id')
        self.sha1 = self._get('artifact.sha1')
        self.sha256 = self._get('artifact.sha256')
        self.md5 = self._get('artifact.md5')

        self.ssdeep = self._get('hash.ssdeep')
        self.tlsh = self._get('hash.tlsh')

        self.first_seen = core.parse_isoformat(self._get('scan.first_scan.created'))
        self.last_scanned = core.parse_isoformat(self._get('scan.latest_scan.created'))
        self.mimetype = self._get('scan.mimetype.mime')
        self.extended_mimetype = self._get('scan.mimetype.extended')
        self.malicious = self._get('scan.detections.malicious')
        self.benign = self._get('scan.detections.benign')
        self.total_detections = self._get('scan.detections.total')
        self.filenames = self._get('scan.filename')

        self.domains = self._get('strings.domains')
        self.ipv4 = self._get('strings.ipv4')
        self.ipv6 = self._get('strings.ipv6')
        self.urls = self._get('strings.urls')

    def __contains__(self, item):
        return item in self.json

    def __getattr__(self, name):
        try:
            return self.json[name]
        except KeyError:
            if name in Metadata.KNOWN_KEYS:
                return {}
            raise AttributeError()

    @classmethod
    def _get_params(cls, **kwargs):
        params = []
        include = kwargs.pop('include', ()) or ()
        exclude = kwargs.pop('exclude', ()) or ()
        ips = kwargs.pop('ips', ()) or ()
        urls = kwargs.pop('urls', ()) or ()
        domains = kwargs.pop('domains', ()) or ()
        params.extend(('include', v) for v in include)
        params.extend(('exclude', v) for v in exclude)
        params.extend(('ips', v) for v in ips)
        params.extend(('urls', v) for v in urls)
        params.extend(('domains', v) for v in domains)
        super_params, json_params = super()._get_params(**kwargs)
        params.extend(super_params.items())
        return params, json_params


class IOC(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/ioc'

    @classmethod
    def iocs_by_hash(cls, api, hash_value, hash_type, hide_known_good=False, beta=False):
        path = 'ioc-beta' if beta else 'ioc'
        return core.PolyswarmRequest(
            api=api,
            method='GET',
            url=f'{api.uri}/{path}/{hash_type}/{hash_value}',
            params={
                'hide_known_good': hide_known_good,
                'community': api.community,
            },
            result_parser=cls,
        )

    @classmethod
    def ioc_search(cls, api, ip=None, domain=None, ttp=None, imphash=None, with_artifacts=False):
        params = dict(community=api.community)
        if ip is not None:
            params['ip'] = ip
        if domain is not None:
            params['domain'] = domain
        if ttp is not None:
            params['ttp'] = ttp
        if imphash is not None:
            params['imphash'] = imphash
        if with_artifacts:
            # An int, not a bool: the session renders bools as 'True', which the
            # server's boolean parser refuses (it accepts only 0/1/false/true).
            params['with_artifacts'] = 1
        return core.PolyswarmRequest(
            api=api,
            method='GET',
            url=f'{api.uri}/ioc/search',
            params=params,
            # Opt-in rows are metadata-search documents; the default is bare sha256s.
            result_parser=Metadata if with_artifacts else cls,
        )

    @classmethod
    def check_known_hosts(cls, api, ips, domains):
        return core.PolyswarmRequest(
            api=api,
            method='GET',
            url=f'{api.uri}/ioc/known',
            params={'ip': ips, 'domain': domains},
            result_parser=cls,
        )

    @classmethod
    def create_known_good(cls, api, type, host, source):
        return core.PolyswarmRequest(
            api=api,
            method='POST',
            url=f'{api.uri}/ioc/known',
            json={'type': type, 'host': host, 'source': source, 'good': True},
            result_parser=cls,
        )

    @classmethod
    def create_known_bad(cls, api, type, host, source):
        return core.PolyswarmRequest(
            api=api,
            method='POST',
            url=f'{api.uri}/ioc/known',
            json={'type': type, 'host': host, 'source': source, 'good': False},
            result_parser=cls,
        )

    @classmethod
    def update_known_good(cls, api, id, type, host, source, good):
        return core.PolyswarmRequest(
            api=api,
            method='PUT',
            url=f'{api.uri}/ioc/known',
            json={
                'id': id,
                'type': type,
                'host': host,
                'source': source,
                'good': good,
            },
            result_parser=cls,
        )

    @classmethod
    def delete_known_good(cls, api, id):
        return core.PolyswarmRequest(
            api=api,
            method='DELETE',
            url=f'{api.uri}/ioc/known',
            params={'id': id},
            result_parser=cls,
        )


class ArtifactInstance(core.BaseJsonResource, core.Hashable):
    RESOURCE_ENDPOINT = '/instance'

    def __init__(self, content, api=None):
        super().__init__(content=content, api=api,
                         hash_value=content['sha256'], hash_type='sha256')
        # Artifact fields
        self.sha256 = content['sha256']
        self.artifact_id = content.get('artifact_id')
        self.md5 = content['md5']
        self.sha1 = content['sha1']
        self.mimetype = content['mimetype']
        self.size = content['size']
        self.extended_type = content['extended_type']
        self.first_seen = core.parse_isoformat(content['first_seen'])
        self.upload_url = content['upload_url']
        # Deprecated
        self.last_seen = core.parse_isoformat(content.get('last_seen'))
        self.last_scanned = core.parse_isoformat(content.get('last_scanned'))
        metadata_json = content.get('metadata') or []
        metadata = {metadata['tool']: metadata['tool_metadata'] for metadata in metadata_json}
        self.metadata = Metadata(metadata, api)
        # Flagging-feed metadata for a known-good binary: a list of
        # {tool, tool_metadata, created, updated} entries (one per feed that
        # flagged this sha256 as known-good), or None for a normal artifact.
        # Optional + additive — absent on responses from older servers, so use
        # .get() (older recorded responses parse to None, no behaviour change).
        self.known_good = content.get('known_good')
        self.known_good_sources = sorted(
            {feed['tool'] for feed in self.known_good if feed.get('tool')}
        ) if self.known_good else []
        # Friendly REPORTED-state NAME (e.g. 'KNOWN_GOOD' / 'SETTLED' / 'STORED' /
        # 'NOT_STORED'). The server derives it from its two-predicate known-good model
        # (artifact-index specs/05): 'KNOWN_GOOD' while the file is currently known-good,
        # 'NOT_STORED' for a submission it declined as known-good whose hash is no longer
        # currently known-good (nothing was ever stored; a fresh submit works), otherwise
        # the instance's own persisted state. Additive alongside the numeric
        # bounty_state, and optional — older servers omit it, so .get() yields None
        # (no behaviour change).
        self.state = content.get('state')

        # ArtifactInstance fields
        self.id = content.get('id')
        self.assertions = [Assertion(a, api=api, scanfile=self) for a in content.get('assertions', [])]
        self.country = content.get('country')
        self.community = content.get('community')
        self.created = core.parse_isoformat(content.get('created'))
        self.failed = content.get('failed')
        self.failed_reason = content.get('failed_reason')
        self.filename = content.get('filename')
        self.result = content.get('result')
        self.type = content.get('type')
        self.votes = [Vote(v, api=api, scanfile=self) for v in content.get('votes', [])]
        self.window_closed = content.get('window_closed')
        self.polyscore = float(content['polyscore']) if content.get('polyscore') is not None else None
        if content.get('permalink'):
            self.permalink = content.get('permalink')
        else:
            self.permalink = settings.DEFAULT_PERMALINK_BASE + '/' + str(self.hash) + '/' + str(self.id)

        self._malicious_assertions = None
        self._benign_assertions = None
        self._valid_assertions = None

    @classmethod
    def exists_hash(cls, api, hash_value, hash_type, require_scan=False):
        return core.PolyswarmRequest(
            api=api,
            method='HEAD',
            url=f'{api.uri}/search/hash/{hash_type}',
            params={
                'hash': hash_value,
                'community': api.community,
                # Lowercased intentionally (the recorded wire form for this param).
                # NOT routed through _normalise_bool_params, which emits capitalized
                # 'True'/'False' — changing it would alter the query value and force a
                # cassette re-record, so don't copy this into new builders without that.
                'require_scan': str(require_scan).lower(),
            },
        )

    @classmethod
    def search_hash(cls, api, hash_value, hash_type):
        return core.PolyswarmRequest(
            api=api,
            method='GET',
            url=f'{api.uri}/search/hash/{hash_type}',
            params={'hash': hash_value, 'community': api.community},
            result_parser=cls,
        )

    @classmethod
    def search_url(cls, api, url):
        return core.PolyswarmRequest(
            api=api,
            method='GET',
            url=f'{api.uri}/search/url',
            params={'url': url, 'community': api.community},
            result_parser=cls,
        )

    @classmethod
    def list_scans(cls, api, hash_value):
        return core.PolyswarmRequest(
            api=api,
            method='GET',
            url=f'{api.uri}/search/instances',
            params={'hash': hash_value, 'community': api.community},
            result_parser=cls,
        )

    @classmethod
    def submit(cls, api, artifact, artifact_name, artifact_type, scan_config=None):
        # very oddly, when included in files parameter this errors out
        data = {'artifact-type': artifact_type}
        if scan_config:
            data['scan-config'] = scan_config
        return core.PolyswarmRequest(
            api=api,
            method='POST',
            url=f'{api.uri}/consumer/submission/{api.community}',
            files={'file': (artifact_name, artifact)},
            data=data,
            result_parser=cls,
        )

    @classmethod
    def rescan(cls, api, hash_value, hash_type, scan_config=None):
        data = {'community': api.community}
        if scan_config:
            data['scan-config'] = scan_config
        return core.PolyswarmRequest(
            api=api,
            method='POST',
            url=f'{api.uri}/consumer/submission/{api.community}/rescan/{hash_type}/{hash_value}',
            data=data,
            result_parser=cls,
        )

    @classmethod
    def rescan_id(cls, api, submission_id, scan_config=None):
        data = None
        if scan_config:
            data = {'scan-config': scan_config}
        return core.PolyswarmRequest(
            api=api,
            method='POST',
            url=f'{api.uri}/consumer/submission/{api.community}/rescan/{int(submission_id)}',
            data=data,
            result_parser=cls,
        )

    @classmethod
    def lookup_uuid(cls, api, submission_id):
        return core.PolyswarmRequest(
            api=api,
            method='GET',
            url=f'{api.uri}/consumer/submission/{api.community}/{int(submission_id)}',
            result_parser=cls,
        )

    @classmethod
    def metadata_rerun(cls, api, hashes, analyses=None, skip_es=None):
        body = {'hashes': hashes}
        if analyses:
            body['analyses'] = analyses
        if skip_es:
            body['skip_es'] = skip_es
        return core.PolyswarmRequest(
            api=api,
            method='POST',
            url=f'{api.uri}/consumer/metadata',
            json=body,
            result_parser=cls,
        )

    def __str__(self):
        return "ArtifactInstance-<%s>" % self.hash

    @property
    def malicious_assertions(self):
        if not self._malicious_assertions:
            self._malicious_assertions = [a for a in self.assertions if a.mask and a.verdict]
        return self._malicious_assertions

    @property
    def benign_assertions(self):
        if not self._benign_assertions:
            self._benign_assertions = [a for a in self.assertions if a.mask and not a.verdict]
        return self._benign_assertions

    @property
    def valid_assertions(self):
        if not self._valid_assertions:
            self._valid_assertions = [a for a in self.assertions if a.mask]
        return self._valid_assertions


class ArtifactArchive(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/consumer/download/stream'

    def __init__(self, content, api=None):
        super().__init__(content=content, api=api)
        self.id = content['id']
        self.community = content['community']
        self.created = core.parse_isoformat(content['created'])
        self.uri = content['uri']


class AssertionsJob(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/consumer/assertions-job'

    def __init__(self, content, api=None):
        super().__init__(content=content, api=api)
        self.id = content['id']
        self.engine_id = content['engine_id']
        self.created = core.parse_isoformat(content['created'])
        self.date_start = core.parse_isoformat(content['date_start'])
        self.date_end = core.parse_isoformat(content['date_end'])
        self.storage_path = content['storage_path']
        self.true_positive = content['true_positive']
        self.true_negative = content['true_negative']
        self.false_positive = content['false_positive']
        self.false_negative = content['false_negative']
        self.suspicious = content['suspicious']
        self.unknown = content['unknown']
        self.total = content['total']


class VotesJob(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/consumer/votes-job'

    def __init__(self, content, api=None):
        super().__init__(content=content, api=api)
        self.id = content['id']
        self.engine_id = content['engine_id']
        self.created = core.parse_isoformat(content['created'])
        self.date_start = core.parse_isoformat(content['date_start'])
        self.date_end = core.parse_isoformat(content['date_end'])
        self.storage_path = content['storage_path']
        self.true_positive = content['true_positive']
        self.true_negative = content['true_negative']
        self.false_positive = content['false_positive']
        self.false_negative = content['false_negative']
        self.suspicious = content['suspicious']
        self.unknown = content['unknown']
        self.total = content['total']


def _read_chunks(file_handle):
    while True:
        data = file_handle.read(settings.FILE_CHUNK_SIZE)
        if not data:
            break
        yield data


def all_hashes(file_handle, algorithms=(_sha256, _sha1, _md5)):
    hashers = [alg() for alg in algorithms]
    for data in _read_chunks(file_handle):
        [h.update(data) for h in hashers]
    return [Hash(h.hexdigest()) for h in hashers]


class LocalArtifact(core.BaseResource, core.Hashable):
    """ Artifact for which we have local content """
    def __init__(self, response, api=None, handle=None, folder=None,
                 artifact_name=None, artifact_type=None, analyze=False, **kwargs):
        """
        A representation of an artifact we have locally

        :param artifact_name: Name of the artifact
        :param artifact_type: Type of artifact
        :param api: PolyswarmAPI instance
        :param analyze: Boolean, if True will run analyses on artifact on startup (Note: this may still run later if False)
        """
        # initialize super classes and default values
        super().__init__(response, api=api, hash_type='sha256')
        self.sha256 = None
        self.sha1 = None
        self.md5 = None
        self.analyzed = False
        self.artifact_type = artifact_type or ArtifactType.FILE

        # Resolve the destination handle + name. The download body is NOT
        # consumed here — for downloads the session streams it straight into the
        # handle (see ``open_destination`` / ``from_written`` and
        # ``aio/session.py``), which is what keeps large downloads off the heap.
        # Direct constructors (``from_handle`` / ``from_path`` / ``from_content``)
        # pass a falsy ``response`` and an already-open handle.
        self.handle, self.artifact_name, _created = self.open_destination(
            folder, handle, artifact_name, response or None, **kwargs)
        if analyze:
            # analyze the artifact in case it is needed
            self.analyze_artifact()

    @staticmethod
    def _resolve_artifact_name(artifact_name, handle, response):
        """Pick the filename: explicit name > response content-disposition >
        handle name > URL basename > '' (a nameless in-memory handle defaults to
        '' so ``.artifact_name`` reads don't fall through ``__getattr__`` to the
        raw handle and raise AttributeError)."""
        if artifact_name:
            return artifact_name
        if response is not None:
            filename = response.headers.get('content-disposition', '').partition('filename=')[2]
            if filename:
                return filename
            if os.path.basename(getattr(handle, 'name', '')):
                return os.path.basename(getattr(handle, 'name', ''))
            return os.path.basename(urlparse(str(response.url)).path)
        if os.path.basename(getattr(handle, 'name', '')):
            return os.path.basename(getattr(handle, 'name', ''))
        return ''

    @classmethod
    def open_destination(cls, folder, handle, artifact_name, response=None, **open_kwargs):
        """Resolve the artifact filename and the destination handle for a
        download **without consuming any response body**.

        Returns ``(handle, artifact_name, created)`` where ``created`` is True
        iff a new file was opened under ``folder`` (so the caller must remove it
        if the subsequent streamed write fails). Part of the non-JSON download
        contract the session drives: ``open_destination`` provides the sink, the
        session streams the body into it, then ``from_written`` wraps it. See
        ``specs/01-architecture.md``.
        """
        if folder and handle:
            raise exceptions.InvalidValueException('Only one of path or handle should be defined.')
        if not (folder or handle):
            raise exceptions.InvalidValueException('At least one of path or handle must be defined.')
        name = cls._resolve_artifact_name(artifact_name, handle, response)
        if folder:
            if not os.path.exists(folder):
                os.makedirs(folder, exist_ok=True)
            return open(os.path.join(folder, name), mode='wb+', **open_kwargs), name, True
        return handle or io.BytesIO(), name, False

    @classmethod
    def from_written(cls, api, handle, artifact_name, artifact_type=None, analyze=False):
        """Wrap a handle the session has already streamed the download body
        into, as a ``LocalArtifact`` (no re-consume). Counterpart to
        ``open_destination``."""
        return cls(b'', api=api, handle=handle, artifact_name=artifact_name,
                   artifact_type=artifact_type, analyze=analyze)

    @classmethod
    def download(cls, api, hash_value, hash_type, handle=None, folder=None, artifact_name=None):
        return core.PolyswarmRequest(
            api=api,
            method='GET',
            url=f'{api.uri}/consumer/download/{hash_type}/{hash_value}',
            params={'community': api.community},
            result_parser=cls,
            parser_kwargs={
                'handle': handle,
                'folder': folder,
                'artifact_name': artifact_name,
            },
        )

    @classmethod
    def download_id(cls, api, instance_id, handle=None, folder=None, artifact_name=None):
        return core.PolyswarmRequest(
            api=api,
            method='GET',
            url=f'{api.uri}/instance/download',
            params={'instance_id': instance_id, 'community': api.community},
            result_parser=cls,
            parser_kwargs={
                'handle': handle,
                'folder': folder,
                'artifact_name': artifact_name,
            },
        )

    @classmethod
    def download_sandbox_artifact(cls, api, sandbox_task_id, instance_id, handle=None, folder=None, artifact_name=None):
        return core.PolyswarmRequest(
            api=api,
            method='GET',
            url=f'{api.uri}/sandbox/sandboxtask/instance',
            params={
                'id': sandbox_task_id,
                'instance_id': instance_id,
                'community': api.community,
            },
            result_parser=cls,
            parser_kwargs={
                'handle': handle,
                'folder': folder,
                'artifact_name': artifact_name,
            },
        )

    @classmethod
    def download_archive(cls, api, u, handle=None, folder=None, artifact_name=None):
        """ This method is special, in that it is simply for downloading from S3 """
        return core.PolyswarmRequest(
            api=api,
            method='GET',
            url=u,
            headers={'Authorization': None},
            result_parser=cls,
            parser_kwargs={
                'handle': handle,
                'folder': folder,
                'artifact_name': artifact_name,
            },
        )

    # Inspired by
    # https://github.com/python/cpython/blob/29500737d45cbca9604d9ce845fb2acc3f531401/Lib/tempfile.py#L461
    def __getattr__(self, name):
        # Attribute lookups are delegated to the underlying file
        # and cached for non-numeric results
        # (i.e. methods are cached, closed and friends are not)
        a = getattr(self.handle, name)

        if hasattr(a, '__call__'):
            func = a

            @functools.wraps(func)
            def func_wrapper(*args, **kwargs):
                return func(*args, **kwargs)

            a = func_wrapper
        if not isinstance(a, int):
            setattr(self, name, a)
        return a

    # https://github.com/python/cpython/blob/29500737d45cbca9604d9ce845fb2acc3f531401/Lib/tempfile.py#L499
    # iter() doesn't use __getattr__ to find the __iter__ method
    def __iter__(self):
        for line in self.handle:
            yield line

    @classmethod
    def from_handle(cls, api, handle, artifact_type=None, analyze=False, artifact_name=None, **kwargs):
        # create the LocalHandle with the given handle and don't write anything to it
        return cls(b'', handle=handle, artifact_name=artifact_name,
                   artifact_type=artifact_type, analyze=analyze, api=api)

    @classmethod
    def from_path(cls, api, path, artifact_type=None, analyze=False, artifact_name=None, **kwargs):
        if not isinstance(path, str):
            raise exceptions.InvalidValueException('Path should be a string')
        artifact_name = artifact_name or os.path.basename(path)
        handle = open(path, mode='rb', **kwargs)
        # create the LocalHandle with the given handle and don't write anything to it
        return cls(b'', handle=handle, artifact_name=artifact_name,
                   artifact_type=artifact_type, analyze=analyze, api=api)

    @classmethod
    def from_content(cls, api, content, artifact_name=None, artifact_type=None, analyze=False):
        if isinstance(content, str):
            content = content.encode("utf8")
        handle = io.BytesIO(content)
        # create the LocalHandle with the given handle and don't write anything to it
        return cls(b'', handle=handle, artifact_name=artifact_name,
                   artifact_type=artifact_type, analyze=analyze, api=api)

    @property
    def hash(self):
        self.analyze_artifact()
        return super().hash

    def analyze_artifact(self, force=False):
        if not self.analyzed or force:
            self.handle.seek(0)
            self._calc_hashes(self.handle)
            self.handle.seek(0)
            self._run_analyzers(self.handle)
            self.analyzed = True
            # define the hash value only when analyzed
            self._hash = self.sha256

    def _calc_hashes(self, fh):
        self.sha256, self.sha1, self.md5 = all_hashes(fh)

    def _run_analyzers(self, fh):
        # TODO implement custom analyzer support, so users can implement plugins here.
        return {}

    def __str__(self):
        return "Artifact <%s>" % self.hash


class YaraRuleset(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/hunt/rule'

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.id = content.get('id')
        self.livescan_id = content.get('livescan_id')
        self.livescan_created = content.get('livescan_created')
        self.name = content.get('name')
        self.description = content.get('description')
        self.created = core.parse_isoformat(content.get('created'))
        self.modified = core.parse_isoformat(content.get('modified'))
        self.deleted = content.get('deleted')
        self.yara = content.get('yara')
        # Hunt-page tracking fields. All additive — an older server simply
        # leaves them None.
        self.favorite = content.get('favorite')
        self.favorited_at = core.parse_isoformat(content.get('favorited_at'))
        # Number of rules in the ruleset body. None means "no answer" (the
        # server could not or has not counted), which is different from 0.
        self.rule_count = content.get('rule_count')
        self.historical_hunt_count = content.get('historical_hunt_count')
        # Live results collected in the product window — a STORED counter the
        # server refreshes on a schedule, always present on list rows with a
        # running live hunt. None means "not yet refreshed / no live hunt",
        # which is different from 0 ("refreshed, nothing new").
        self.new_results_count = content.get('new_results_count')
        # When the server last refreshed the counter — the staleness marker
        # that makes a stored count trustworthy (None iff the count is None).
        self.new_results_counted_at = core.parse_isoformat(
            content.get('new_results_counted_at'))


class LiveYaraRuleset(YaraRuleset):
    RESOURCE_ENDPOINT = '/hunt/rule/live'


class YaraRulesetFavorite(core.BaseJsonResource):
    """The favorite-toggle response: the ruleset's new star state plus the
    team's budget usage, so callers can render "N of M used" without counting
    client-side."""
    RESOURCE_ENDPOINT = '/hunt/rule/favorite'
    # The toggle's payload ({id, favorite}) rides the JSON body — the server
    # reads BOTH from the body — so the default RESOURCE_ID_KEYS (['id'])
    # would move `id` into the query string and the server would 400 with
    # "A valid rule id must be provided". `community` stays a query-string
    # key to match where every ruleset GET/list sends it (the server accepts
    # it from either the query or the body, but never from both at once).
    RESOURCE_ID_KEYS = ['community']

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.id = content.get('id')
        self.favorite = content.get('favorite')
        self.favorited_at = core.parse_isoformat(content.get('favorited_at'))
        self.favorites_used = content.get('favorites_used')
        self.favorites_limit = content.get('favorites_limit')


class LiveHuntResult(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/hunt/live'

    def __init__(self, content, api=None):
        super().__init__(content=content, api=api)
        self.id = content['id']
        self.livescan_id = content['livescan_id']
        self.instance_id = content['instance_id']
        self.created = core.parse_isoformat(content['created'])
        self.sha256 = content['sha256']
        self.md5 = content.get('md5')
        self.sha1 = content.get('sha1')
        self.rule_name = content['rule_name']
        self.tags = content['tags']
        # `.get()`, not a subscript -- both keys are additive, so an older server omits
        # them. None is AMBIGUOUS on both (four causes) and is never a claim that the
        # evidence is complete. Contract: specs/05-downstream-contract.md.
        self.matched_strings = content.get('matched_strings')
        self.matched_strings_dropped = content.get('matched_strings_dropped')
        self.polyscore = content['polyscore']
        self.malware_family = content['malware_family']
        self.detections = content['detections']
        self.yara = content.get('yara')
        self.download_url = content.get('download_url')
        self.community = content.get('community')


class LiveHuntResultList(LiveHuntResult):
    RESOURCE_ENDPOINT = '/hunt/live/list'


class HistoricalHunt(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/hunt/historical'

    def __init__(self, content, api=None):
        super().__init__(content=content, api=api)
        # active only present for live   hunts
        self.id = content['id']
        self.created = core.parse_isoformat(content['created'])
        self.status = content['status']
        self.active = content.get('active')
        self.ruleset_name = content.get('ruleset_name')
        self.yara = content.get('yara')
        self.summary = content.get('summary')
        self.progress = content['progress']
        self.results_csv_uri = content['results_csv_uri']
        self.communities = content.get('communities')
        # Source-rule provenance. rule_id is the ruleset this hunt was
        # triggered from (None for raw-yara hunts and hunts predating the
        # tracking); rule_modified is a freeze-time audit timestamp.
        self.rule_id = content.get('rule_id')
        self.rule_modified = core.parse_isoformat(content.get('rule_modified'))
        # Tri-state: has the source ruleset's body changed SINCE THE HUNT
        # FROZE IT? True/False when the server could compare; None means
        # unknown (no source rule, or nothing to compare against) — not
        # "unchanged".
        self.source_rule_changed = content.get('source_rule_changed')
        # None: no window requested (platform maximum), or a server predating the field.
        self.window_days = content.get('window_days')


class HistoricalHuntList(HistoricalHunt):
    RESOURCE_ENDPOINT = '/hunt/historical/list'


class HistoricalHuntResult(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/hunt/historical/results'

    def __init__(self, content, api=None):
        super().__init__(content=content, api=api)
        self.id = content['id']
        self.historicalscan_id = content['historicalscan_id']
        self.instance_id = content['instance_id']
        self.sha256 = content['sha256']
        self.md5 = content.get('md5')
        self.sha1 = content.get('sha1')
        self.created = core.parse_isoformat(content['created'])
        self.rule_name = content['rule_name']
        self.tags = content['tags']
        # `.get()`, not a subscript -- both keys are additive, so an older server omits
        # them. None is AMBIGUOUS on both (four causes) and is never a claim that the
        # evidence is complete. Contract: specs/05-downstream-contract.md.
        self.matched_strings = content.get('matched_strings')
        self.matched_strings_dropped = content.get('matched_strings_dropped')
        self.polyscore = content['polyscore']
        self.malware_family = content['malware_family']
        self.detections = content['detections']
        self.download_url = content.get('download_url')
        self.community = content.get('community')


class HistoricalHuntResultList(HistoricalHuntResult):
    RESOURCE_ENDPOINT = '/hunt/historical/results/list'


class TagLink(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/tags/link'
    RESOURCE_ID_KEYS = ['hash']

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.id = content.get('id')
        self.sha256 = content.get('sha256')
        self.created = core.parse_isoformat(content.get('created'))
        self.updated = core.parse_isoformat(content.get('updated'))
        self.first_seen = core.parse_isoformat(content.get('first_seen'))
        self.tags = content.get('tags')
        self.families = content.get('families')
        self.emerging = core.parse_isoformat(content.get('emerging'))

    @classmethod
    def _list_params(cls, **kwargs):
        params = []
        empty = tuple()
        params.extend(('tag', p) for p in kwargs.get('tags', empty))
        params.extend(('family', p) for p in kwargs.get('families', empty))
        params.extend(('or_tag', p) for p in kwargs.get('or_tags', empty))
        params.extend(('or_family', p) for p in kwargs.get('or_families', empty))
        params.append(('emerging', kwargs.get('emerging', empty)))
        return params, None


class MalwareFamily(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/tags/family'
    RESOURCE_ID_KEYS = ['name']

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.id = content.get('id')
        self.created = core.parse_isoformat(content.get('created'))
        self.updated = core.parse_isoformat(content.get('updated'))
        self.name = content.get('name')
        self.emerging = core.parse_isoformat(content.get('emerging'))


class Tag(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/tags/tag'
    RESOURCE_ID_KEYS = ['name']

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.id = content.get('id')
        self.created = core.parse_isoformat(content.get('created'))
        self.updated = core.parse_isoformat(content.get('updated'))
        self.name = content.get('name')


class KnownGood(core.BaseJsonResource):
    # sha256 is the natural unique key for a known-good entry, and it's the key
    # for BOTH retrieve and delete — so RESOURCE_ID_KEYS=['sha256'] lets the base
    # _get_params / _delete_params route it into the query string with no override.
    RESOURCE_ENDPOINT = '/known-good'
    RESOURCE_ID_KEYS = ['sha256']

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.id = content.get('id')
        self.sha256 = content.get('sha256')
        self.artifact_instance_id = content.get('artifact_instance_id')
        # feed names (metadata tools) that flagged this hash as known-good
        self.sources = content.get('sources', [])
        self.created = core.parse_isoformat(content.get('created'))


class ArtifactDeletion(core.BaseJsonResource):
    """The deletion of a file's bytes from the caller's private community.

    The server runs it asynchronously: poll ``get`` until ``state`` is
    ``COMPLETED`` or ``FAILED``; a ``FAILED`` deletion names its cause in ``error``.
    """
    RESOURCE_ENDPOINT = '/instance/deletion'

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.id = content['id']
        self.instance_id = content.get('instance_id')
        self.sha256 = content.get('sha256')
        self.artifact_type = content.get('artifact_type')
        self.community = content.get('community')
        self.state = content['state']
        self.created = core.parse_isoformat(content.get('created'))
        self.updated = core.parse_isoformat(content.get('updated'))
        self.completed = core.parse_isoformat(content.get('completed'))
        self.error = content.get('error')
        result = content.get('result')
        self.result = ArtifactDeletionResult(result, api=api) if result is not None else None

    @classmethod
    def create(cls, api, instance_id):
        """A deletion is created by deleting the instance: ``DELETE /instance?id=``."""
        params, _ = cls._delete_params(id=instance_id)
        return core.PolyswarmRequest(
            api=api,
            method='DELETE',
            url=f'{api.uri}{ArtifactInstance.RESOURCE_ENDPOINT}',
            params=params,
            result_parser=cls,
        )


#####################################################################
# Nested Resources
#####################################################################


class Assertion(core.BaseJsonResource):
    def __init__(self, content, api=None, scanfile=None):
        super().__init__(content, api=api)
        self.scanfile = scanfile
        self.author = content['author']
        self.author_name = content['author_name']
        self.engine_name = content['engine'].get('name')
        # absent on older servers: falls back to the stable name
        self.engine_display_name = content['engine'].get('display_name') or self.engine_name
        self.bid = int(content['bid'])
        self.mask = content['mask']
        # deal with metadata being a string instead of null
        self.metadata = content['metadata'] if content['metadata'] else {}
        self.verdict = content['verdict']

    def __str__(self):
        return "Assertion-%s: %s" % (self.engine_name, self.verdict)


class Vote(core.BaseJsonResource):
    def __init__(self, content, api=None, scanfile=None):
        super().__init__(content, api=api)
        self.scanfile = scanfile
        self.arbiter = content['arbiter']
        self.vote = content['vote']

    def __str__(self):
        return "Vote-%s: %s" % (self.arbiter, self.vote)


class ArtifactDeletionResult(core.BaseJsonResource):
    """What a deletion has done so far; ``objects_retained`` lists ``{reason, count}``."""
    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.instances_deleted = content.get('instances_deleted')
        self.objects_purged = content.get('objects_purged')
        self.objects_already_absent = content.get('objects_already_absent')
        self.objects_retained = content.get('objects_retained') or []
        self.archives_requeued = content.get('archives_requeued')
        self.bundles_withdrawn = content.get('bundles_withdrawn')


#####################################################################
# Resources Used as input parameters in PolyswarmAPI
#####################################################################


class ArtifactType(Enum):
    FILE = 0
    URL = 1

    @staticmethod
    def parse(value):
        if isinstance(value, ArtifactType):
            return value
        try:
            return ArtifactType[value.upper()]
        except Exception as e:
            raise exceptions.InvalidValueException(
                    f'Unable to get the artifact type from the provided value {value}') from e

    @staticmethod
    def to_string(artifact_type):
        return artifact_type.name.lower()

    def decode_content(self, content):
        if content is None:
            return None

        if self == ArtifactType.URL:
            try:
                return content.decode('utf-8')
            except UnicodeDecodeError:
                raise exceptions.DecodeErrorException('Error decoding URL')
        else:
            return content


class Hash(core.Hashable):
    def __init__(self, hash_, hash_type=None, validate_hash=True):
        super().__init__(hash_value=hash_, hash_type=hash_type, validate_hash=validate_hash)

    @classmethod
    def from_hashable(cls, hash_, hash_type=None):
        """
        Coerce to Hashable object

        :param hash_: Hashable object
        :param hash_type: Hash type
        :param polyswarm: PolyswarmAPI instance
        :return: Hash
        """
        if issubclass(type(hash_), core.Hashable):
            if hash_type and hash_.hash_type != hash_type:
                raise exceptions.InvalidValueException(
                    f'Detected hash type {hash_.hash_type}, got {hash_type} for hashable {hash_.hash}')
            return Hash(hash_.hash, hash_type=hash_type)
        return Hash(hash_, hash_type=hash_type)

    def __hash__(self):
        return hash(self.hash)

    def __str__(self):
        return self.hash

    def __repr__(self):
        return f"{self.hash_type}={self.hash}"


class SandboxTask(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/sandbox/sandboxtask'

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.id = content['id']
        self.community = content['community']
        self.sandbox = content['sandbox']
        self.created = content['created']
        self.expiration = content['expiration']
        self.status = content['status']
        self.account_number = content['account_number']
        self.team_account_number = content['team_account_number']
        self.instance_id = content['instance_id']
        self.sha256 = content['sha256']
        self.report = content['report']
        self.upload_url = content['upload_url']
        self.config = content['config']
        self.artifact = content['artifact']
        self.sandbox_artifacts = [SandboxArtifact(a, api=api) for a in content.get('sandbox_artifacts', [])]

    @classmethod
    def get(cls, api, **kwargs):
        return super().get(api, community=api.community, **kwargs)

    @classmethod
    def latest(cls, api, **kwargs):
        params, _ = cls._get_params(community=api.community, **kwargs)
        return core.PolyswarmRequest(
            api=api,
            method='GET',
            url=cls._endpoint(api) + '/latest',
            params=params,
            result_parser=cls,
        )

    @classmethod
    def my_tasks(cls, api, **kwargs):
        params, _ = cls._get_params(community=api.community, **kwargs)
        return core.PolyswarmRequest(
            api=api,
            method='GET',
            url=cls._endpoint(api) + '/my-tasks',
            params=params,
            result_parser=cls,
        )


class SandboxArtifact(core.BaseJsonResource):
    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.created = content['created']
        self.id = content['id']
        self.instance_id = content['instance_id']
        self.name = content['name']
        self.mimetype = content['mimetype']
        self.extended_type = content['extended_type']
        self.type = content['type']


class SandboxProvider(core.BaseJsonResource):
    RESOURCE_ENDPOINT = "/sandbox/provider"

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.slug = content['slug']
        self.name = content['name']
        self.tool = content['tool']
        self.vms = content['vms']

    @classmethod
    def parse_result(cls, api, content, **kwargs):
        logger.debug('Parsing resource %s', cls.__name__)
        return [super(SandboxProvider, cls).parse_result(api, content[slug], **kwargs) for slug in content.keys()]


class Events(core.BaseJsonResource):
    RESOURCE_ENDPOINT = "/activity"

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.event_timestamp = content['event_timestamp']
        self.event_type = content['event_type']
        self.source = content['source']
        self.team_account_id = content['team_account_id']
        self.user_account_id = content['user_account_id']


class Sample(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/sample/{sha256}'
    RESOURCE_ID_KEYS = ['sha256']

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.artifact_instance = content.get('artifact_instance', {})
        self.sandbox = content.get('sandbox', {})
        self.metadata = content.get('metadata', {})
        self.pending = content.get('pending', {})
        self.llm_report_task = content.get('llm_report_task')
        self.tasks = content.get('tasks')

class BundleTask(core.BaseJsonResource):
    RESOURCE_ENDPOINT = "/bundle"

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.id = content['id']
        self.state = content['state']
        self.community = content['community']
        self.created = content['created']
        self.instance_ids = content.get('instance_ids')
        self.filename = content.get('filename')
        self.preserve_filenames = content.get('preserve_filenames')
        self.url = content['url']

    def download_zip(self, folder=None):
        """ This method is special, in that it is simply for downloading from S3 """
        if self.state == 'PENDING':
            raise exceptions.InvalidValueException('Bundle is in PENDING state, wait for completion first')
        if self.state == 'FAILED':
            raise exceptions.InvalidValueException("Bundle is in FAILED state, won't be generated")
        return core.PolyswarmRequest(
            api=self.api,
            method='GET',
            url=self.url,
            headers={'Authorization': None},
            result_parser=LocalArtifact,
            parser_kwargs={'folder': folder},
        )

class ReportTask(core.BaseJsonResource):
    RESOURCE_ENDPOINT = "/reports"

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.id = content['id']
        self.type = content['type']
        self.format = content['format']
        self.state = content['state']
        self.community = content['community']
        self.created = content['created']
        self.template_id = content.get('template_id')
        self.template_metadata = content.get('template_metadata', {})
        self.sandbox_task_id = content.get('sandbox_task_id')
        self.instance_id = content.get('instance_id')
        self.url = content['url']

    def download_report(self, folder=None):
        """ This method is special, in that it is simply for downloading from S3 """
        if self.state == 'PENDING':
            raise exceptions.InvalidValueException('Report is in PENDING state, wait for completion first')
        if self.state == 'FAILED':
            raise exceptions.InvalidValueException("Report is in FAILED state, won't be generated")
        return core.PolyswarmRequest(
            api=self.api,
            method='GET',
            url=self.url,
            headers={'Authorization': None},
            result_parser=LocalArtifact,
            parser_kwargs={'folder': folder},
        )


class ReportLLMPostProcessing(core.BaseJsonResource):
    RESOURCE_ENDPOINT = '/reports/llm'

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.id = content['id']
        self.community = content['community']
        self.created = content['created']
        self.cape_sandbox_task_id = content.get('cape_sandbox_task_id')
        self.triage_sandbox_task_id = content.get('triage_sandbox_task_id')
        self.instance_id = content.get('instance_id')
        self.state = content['state']
        self.url = content['url']
        self.report = content['report']

    def download_report(self, folder=None):
        """ This method is special, in that it is simply for downloading from S3 """
        if self.state == 'PENDING':
            raise exceptions.InvalidValueException('Report is in PENDING state, wait for completion first')
        if self.state == 'FAILED':
            raise exceptions.InvalidValueException("Report is in FAILED state, won't be generated")
        return core.PolyswarmRequest(
            api=self.api,
            method='GET',
            url=self.url,
            headers={'Authorization': None},
            result_parser=LocalArtifact,
            parser_kwargs={'folder': folder},
        )

class ReportTemplate(core.BaseJsonResource):
    RESOURCE_ENDPOINT = "/reports/templates"

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        if content:
            self.id = content['id']
            self.created = content['created']
            self.template_name = content['template_name']
            self.includes = content.get('includes')
            self.primary_color = content.get('primary_color')
            self.footer_text = content.get('footer_text')
            self.last_page_text = content.get('last_page_text')
            self.is_default = content.get('is_default', False)
            self.logo_content_length = content.get('logo_content_length')
            self.logo_url = f"{self.api.uri}/reports/templates/logo?id={self.id}"
            self.logo_content_type = content.get('logo_content_type')
            self.logo_height = content.get('logo_height')
            self.logo_width = content.get('logo_width')

    def download_logo(self, folder):
        return core.PolyswarmRequest(
            api=self.api,
            method='GET',
            url=self.logo_url,
            result_parser=LocalArtifact,
            parser_kwargs={'folder': folder},
        )

    def delete_logo(self):
        return core.PolyswarmRequest(
            api=self.api,
            method='DELETE',
            url=self.logo_url,
        )

    def upload_logo(self, logo_file, content_type):
        if not logo_file:
            raise exceptions.InvalidValueException('A local file must be provided in order to upload')
        logo_file.seek(0, io.SEEK_END)
        length = logo_file.tell()
        logo_file.seek(0)
        if not length:
            raise exceptions.InvalidValueException('Empty file')
        # httpx ``data=`` is for Mapping form-encoded bodies. A raw
        # file-like / bytes payload goes through ``content=``. Read the
        # file into bytes here so the PolyswarmRequest carries a
        # concrete body the transport can send verbatim.
        content = logo_file.read()
        return core.PolyswarmRequest(
            api=self.api,
            method='PUT',
            url=f'{self.api.uri}/reports/templates/logo?id={self.id}',
            content=content,
            headers={'Content-Type': content_type},
            result_parser=self.__class__,
        )


class AccountFeatures(core.BaseJsonResource):
    RESOURCE_ENDPOINT = "/public/accounts"

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.account_number = content['account_number']
        self.user_account_number = content.get('user_account_number')
        self.account_plan_name = content['account_plan_name']
        self.plan_period_start = content['plan_period_start']
        self.plan_period_end = content['plan_period_end']
        self.window_start = content['window_start']
        self.window_end = content['window_end']
        self.tenant = content.get('tenant')
        self.daily_api_limit = content['daily_api_limit']
        self.daily_api_remaining = content['daily_api_remaining']
        self.has_stream_access = content['has_stream_access']
        self.is_trial = content['is_trial']
        self.is_trial_expired = content['is_trial_expired']
        self.trial_started_at = content['trial_started_at']
        self.trial_ended_at = content['trial_ended_at']
        self.features = []
        for feature in content['features']:
            self.features.append({
                'base_uses': feature['base_uses'],
                'name': feature['name'],
                'remaining_uses': feature['remaining_uses'],
                'tag': feature['tag'],
                'value': feature['value'],
                'overage': feature.get('overage'),
                'backing_feature': feature.get('backing_feature'),
            })


class WhoIs(core.BaseJsonResource):
    RESOURCE_ENDPOINT = "/public/accounts/whois"

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.account_number = content['account_number']
        self.user_account_number = content.get('user_account_number')
        self.account_name = content['account_name']
        self.account_type = content['account_type']
        self.communities = content['communities']
        self.tenant = content.get('tenant')


class LLMPromptConfig(core.BaseJsonResource):
    RESOURCE_ENDPOINT = "/prompt_config"

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.id = content['id']
        self.name = content['name']
        self.system_prompt = content['system_prompt']
        self.cape_only_prompt = content.get('cape_only_prompt')
        self.triage_only_prompt = content.get('triage_only_prompt')
        self.scan_only_prompt = content.get('scan_only_prompt')
        self.is_active = content.get('is_active', False)
        self.created = core.parse_isoformat(content.get('created'))
        self.modified = core.parse_isoformat(content.get('modified'))


class Webhook(core.BaseJsonResource):
    RESOURCE_ENDPOINT = "/notification/webhook"

    def __init__(self, content, api=None):
        super().__init__(content, api=api)
        self.id = content['id']
        self.webhook_uri = content['webhook_uri']
        self.account_number = content['account_number']
        self.team_account_number = content.get('team_account_number')
        self.status = content['status']
        self.events = content.get('events')

    @classmethod
    def test(cls, api, webhook_id):
        # No ``result_parser``: the server returns a generic OK envelope
        # on success, not a Webhook-shaped payload. ``parse_result`` was
        # updated so non-2xx still raises ``RequestException`` even
        # without a parser.
        return core.PolyswarmRequest(
            api=api,
            method='POST',
            url=f'{api.uri}{cls.RESOURCE_ENDPOINT}/test',
            params={'id': webhook_id},
        )
