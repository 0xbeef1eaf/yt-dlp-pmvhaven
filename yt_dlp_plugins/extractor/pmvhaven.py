import contextlib
import functools
import hashlib
import json
import os
import re
import time

from yt_dlp.extractor.common import InfoExtractor
from yt_dlp.networking.exceptions import HTTPError
from yt_dlp.utils import (
    ExtractorError,
    OnDemandPagedList,
    determine_ext,
    float_or_none,
    int_or_none,
    mimetype2ext,
    parse_duration,
    parse_iso8601,
    parse_resolution,
    str_or_none,
    url_or_none,
)
from yt_dlp.utils.traversal import traverse_obj

__all__ = [
    'PMVHavenIE',
    'PMVHavenPlaylistIE',
    'PMVHavenProfileIE',
]


def _dedupe_strings(values):
    seen = set()
    result = []
    for item in values:
        if not isinstance(item, str):
            continue
        cleaned = item.strip()
        if not cleaned:
            continue
        key = cleaned.casefold()
        if key not in seen:
            seen.add(key)
            result.append(cleaned)
    return result


class _PMVHavenBaseIE(InfoExtractor):
    _NETRC_MACHINE = 'pmvhaven'
    _ORIGIN = 'https://pmvhaven.com'
    _API_BASE = 'https://pmvhaven.com/api'
    _LOGIN_STATE_ATTR = '_pmvhaven_logged_in_user'
    _CACHE_SECTION = 'pmvhaven'

    @staticmethod
    def _is_pmvhaven_domain(domain):
        normalized = (domain or '').lstrip('.').lower()
        return normalized == 'pmvhaven.com' or normalized.endswith('.pmvhaven.com')

    @staticmethod
    def _is_session_cookie_name(name):
        lower = (name or '').lower()
        return 'session' in lower or 'better-auth' in lower

    @classmethod
    def _session_cache_key(cls, email):
        digest = hashlib.sha256(email.strip().lower().encode('utf-8')).hexdigest()[:16]
        return f'session-{digest}'

    def _has_session_cookie(self):
        cookies = self._get_cookies(self._ORIGIN)
        return any(self._is_session_cookie_name(name) for name in cookies)

    def _export_session_cookies(self):
        if self._downloader is None or self.cookiejar is None:
            return []
        now = time.time()
        exported = []
        for cookie in self.cookiejar:
            if not self._is_pmvhaven_domain(cookie.domain):
                continue
            if cookie.expires is not None and cookie.expires <= now:
                continue
            exported.append({
                'domain': cookie.domain,
                'name': cookie.name,
                'value': cookie.value,
                'path': cookie.path or '/',
                'expires': cookie.expires,
                'secure': bool(cookie.secure),
                'discard': bool(cookie.discard),
            })
        return exported

    def _save_cached_session(self, email):
        if self._downloader is None or not self.cache.enabled:
            return
        cookies = self._export_session_cookies()
        if not any(self._is_session_cookie_name(c['name']) for c in cookies):
            return
        key = self._session_cache_key(email)
        self.cache.store(self._CACHE_SECTION, key, {
            'cookies': cookies,
            'saved_at': int(time.time()),
        })
        with contextlib.suppress(OSError):
            cache_fn = self.cache._get_cache_fn(self._CACHE_SECTION, key, 'json')
            os.chmod(cache_fn, 0o600)

    def _clear_cached_session(self, email):
        if self._downloader is None or not self.cache.enabled:
            return
        key = self._session_cache_key(email)
        with contextlib.suppress(OSError):
            cache_fn = self.cache._get_cache_fn(self._CACHE_SECTION, key, 'json')
            if os.path.exists(cache_fn):
                os.remove(cache_fn)

    def _restore_cached_session(self, email):
        if self._downloader is None or not self.cache.enabled:
            return False
        key = self._session_cache_key(email)
        cached = self.cache.load(self._CACHE_SECTION, key, default=None)
        raw_cookies = traverse_obj(cached, ('cookies', lambda _, v: isinstance(v, dict)))
        if not raw_cookies:
            return False

        now = time.time()
        valid_cookies = []
        for c in raw_cookies:
            domain = str_or_none(c.get('domain'))
            name = str_or_none(c.get('name'))
            value = c.get('value')
            expires = int_or_none(c.get('expires'))
            if not domain or not name or not isinstance(value, str):
                continue
            if not self._is_pmvhaven_domain(domain):
                continue
            if expires is not None and expires <= now:
                continue
            valid_cookies.append({
                'domain': domain,
                'name': name,
                'value': value,
                'path': str_or_none(c.get('path')) or '/',
                'expires': expires,
                'secure': bool(c.get('secure', True)),
                'discard': bool(c.get('discard', False)),
            })

        if not any(self._is_session_cookie_name(c['name']) for c in valid_cookies):
            self._clear_cached_session(email)
            return False

        for c in valid_cookies:
            self._set_cookie(
                c['domain'],
                c['name'],
                c['value'],
                expire_time=c['expires'],
                path=c['path'],
                secure=c['secure'],
                discard=c['discard'],
            )

        session_data = self._fetch_session(fatal=False)
        if traverse_obj(session_data, ('user', {dict})) and not session_data.get('loginBanned'):
            self.write_debug('Reusing cached PMVHaven session')
            self._save_cached_session(email)
            return True

        # Cached session expired or was revoked; clear injected cookies and cache file
        for c in valid_cookies:
            with contextlib.suppress(KeyError):
                self.cookiejar.clear(c['domain'], c['path'], c['name'])
        self._clear_cached_session(email)
        return False

    def _fetch_session(self, fatal=False):
        return self._download_json(
            f'{self._API_BASE}/auth/session',
            None,
            note='Checking PMVHaven session',
            errnote='Unable to check PMVHaven session',
            headers={
                'Accept': 'application/json',
                'Referer': f'{self._ORIGIN}/',
            },
            fatal=fatal,
        ) or {}

    def _perform_login(self, username, password):
        if not username:
            return

        email = username.strip()
        email_key = email.lower()

        if getattr(self._downloader, self._LOGIN_STATE_ATTR, None) == email_key:
            return

        if self._has_session_cookie():
            existing_session = self._fetch_session(fatal=False)
            if traverse_obj(existing_session, ('user', {dict})):
                if self._downloader is not None:
                    setattr(self._downloader, self._LOGIN_STATE_ATTR, email_key)
                return

        if '@' not in email or not re.match(r'^[^\s@]+@[^\s@]+\.[^\s@]+$', email):
            raise ExtractorError(
                'PMVHaven login requires your account email address as --username '
                '(e.g. --username user@example.com)',
                expected=True,
            )

        if self._restore_cached_session(email_key):
            if self._downloader is not None:
                setattr(self._downloader, self._LOGIN_STATE_ATTR, email_key)
            return

        if not password:
            raise ExtractorError(
                'PMVHaven login requires a password (--password or .netrc)',
                expected=True,
            )

        self.report_login()

        payload = json.dumps({
            'email': email,
            'password': password,
            'rememberMe': True,
        }).encode()

        response, urlh = self._download_json_handle(
            f'{self._API_BASE}/auth/sign-in/email',
            None,
            note='Signing in to PMVHaven',
            errnote='Unable to sign in to PMVHaven',
            data=payload,
            headers={
                'Content-Type': 'application/json',
                'Accept': 'application/json',
                'Origin': self._ORIGIN,
                'Referer': f'{self._ORIGIN}/login',
            },
            expected_status=(400, 401, 403, 429, 503),
        )

        status = getattr(urlh, 'status', 200)
        error_msg = (
            traverse_obj(response, ('message', {str}))
            or traverse_obj(response, ('error', 'message', {str}))
            or traverse_obj(response, ('statusMessage', {str}))
            or ''
        )
        error_code = (
            traverse_obj(response, ('code', {str}))
            or traverse_obj(response, ('error', 'code', {str}))
            or ''
        )
        lower_msg = error_msg.lower()

        is_error = (
            status >= 400
            or not isinstance(response, dict)
            or bool(response.get('error'))
            or (not response.get('user') and not response.get('token'))
        )

        if is_error:
            if (
                error_code == 'EMAIL_NOT_VERIFIED'
                or 'email not verified' in lower_msg
                or 'verify your email' in lower_msg
                or (status == 403 and 'email' in lower_msg)
            ):
                raise ExtractorError(
                    'Unable to log in: your PMVHaven email address is not verified',
                    expected=True,
                )
            if (
                error_code == 'LOGIN_BANNED'
                or response.get('loginBanned') is True
                or 'suspended' in lower_msg
                or 'deactivated' in lower_msg
            ):
                reason = error_msg or 'your account has been suspended'
                raise ExtractorError(f'Unable to log in: {reason}', expected=True)
            if status == 429 or 'too many' in lower_msg or 'rate limit' in lower_msg:
                raise ExtractorError(
                    'Unable to log in: too many login attempts, please wait and try again',
                    expected=True,
                )
            if status == 401 or 'invalid' in lower_msg or 'incorrect' in lower_msg:
                raise ExtractorError(
                    'Unable to log in: invalid email or password',
                    expected=True,
                )
            if status == 503:
                raise ExtractorError(
                    'Unable to log in: PMVHaven service is temporarily unavailable',
                    expected=True,
                )
            raise ExtractorError(
                f'Unable to log in: {error_msg or f"HTTP {status}"}',
                expected=True,
            )

        session_data = self._fetch_session(fatal=False)
        if session_data.get('loginBanned'):
            reason = session_data.get('loginBannedReason') or 'your account has been suspended'
            raise ExtractorError(f'Unable to log in: {reason}', expected=True)

        if not traverse_obj(session_data, ('user', {dict})):
            raise ExtractorError(
                'Unable to log in: PMVHaven session was not established after sign-in',
                expected=True,
            )

        self._save_cached_session(email_key)
        if self._downloader is not None:
            setattr(self._downloader, self._LOGIN_STATE_ATTR, email_key)

    def _call_api(self, path, item_id, note='Downloading API JSON', query=None, fatal=True):
        url = f'{self._API_BASE}/{path.lstrip("/")}'
        try:
            response = self._download_json(
                url,
                item_id,
                note=note,
                query=query,
                headers={
                    'Accept': 'application/json',
                    'Referer': f'{self._ORIGIN}/',
                },
                fatal=fatal,
            )
        except ExtractorError as err:
            if isinstance(err.cause, HTTPError):
                status = err.cause.status
                body_msg = self._extract_error_message(err.cause)
                if status in (401, 403):
                    self.raise_login_required(
                        msg=body_msg or 'This content requires authentication on PMVHaven',
                        method='any',
                    )
                if status == 404:
                    raise ExtractorError(
                        body_msg or 'Content not found on PMVHaven',
                        expected=True,
                    ) from err
            raise

        if isinstance(response, dict) and response.get('error'):
            status_code = int_or_none(response.get('statusCode'))
            message = str_or_none(response.get('message')) or str_or_none(response.get('statusMessage'))
            if status_code in (401, 403):
                self.raise_login_required(
                    msg=message or 'This content requires authentication on PMVHaven',
                    method='any',
                )
            if fatal:
                raise ExtractorError(message or 'PMVHaven API returned an error', expected=True)

        return response

    @staticmethod
    def _extract_error_message(http_error):
        try:
            raw = http_error.response.read()
            if isinstance(raw, bytes):
                raw = raw.decode('utf-8', errors='replace')
            data = json.loads(raw)
            if isinstance(data, dict):
                return (
                    str_or_none(data.get('message'))
                    or str_or_none(data.get('statusMessage'))
                    or traverse_obj(data, ('error', 'message', {str}))
                )
        except Exception:
            return None
        return None


class PMVHavenIE(_PMVHavenBaseIE):
    IE_NAME = 'pmvhaven'
    IE_DESC = 'PMVHaven'
    _VALID_URL = (
        r'https?://(?:www\.)?pmvhaven\.com/'
        r'(?:video/(?:[^/?#]+_)?|videos/)(?P<id>[0-9a-fA-F]{24})'
        r'/?(?:[?#]|$)'
    )
    _TESTS = [{
        'url': 'https://pmvhaven.com/video/rae-lil-black-truth-is_6b0de30473cfb7e41c9e4876',
        'info_dict': {
            'id': '6b0de30473cfb7e41c9e4876',
            'ext': 'mp4',
            'title': 'RAE LIL BLACK - TRUTH IS',
            'uploader': 'thoughtfulgoose',
            'uploader_id': '68feeaca4e81de92343a6b9f',
            'uploader_url': 'https://pmvhaven.com/profile/thoughtfulgoose',
            'duration': 223,
            'age_limit': 18,
            'timestamp': int,
            'upload_date': str,
        },
        'params': {'skip_download': True},
    }, {
        'url': 'https://pmvhaven.com/videos/6b0de30473cfb7e41c9e4876',
        'only_matching': True,
    }, {
        'url': 'https://pmvhaven.com/video/6b0de30473cfb7e41c9e4876',
        'only_matching': True,
    }]

    def _extract_formats(self, video_id, video, transcoded):
        formats = []
        seen_urls = set()

        def add_format(fmt):
            fmt_url = url_or_none(fmt.get('url'))
            if not fmt_url or fmt_url in seen_urls:
                return
            seen_urls.add(fmt_url)
            formats.append(fmt)

        hls_master_url = url_or_none(video.get('hlsMasterPlaylistUrl'))
        hls_formats = []
        if hls_master_url and video.get('hlsEnabled') is not False:
            hls_formats = self._extract_m3u8_formats(
                hls_master_url,
                video_id,
                'mp4',
                m3u8_id='hls',
                fatal=False,
            ) or []
            for fmt in hls_formats:
                add_format(fmt)

        if not hls_formats:
            for variant in traverse_obj(video, ('hlsVariants', lambda _, v: isinstance(v, dict))):
                playlist_url = url_or_none(variant.get('playlistUrl'))
                if not playlist_url:
                    continue
                resolution = str_or_none(variant.get('resolution')) or ''
                width = int_or_none(variant.get('width'))
                height = int_or_none(variant.get('height'))
                if not height and resolution:
                    height = parse_resolution(resolution).get('height')
                add_format({
                    'format_id': f'hls-{resolution}' if resolution else 'hls',
                    'url': playlist_url,
                    'ext': 'mp4',
                    'protocol': 'm3u8_native',
                    'width': width,
                    'height': height,
                    'tbr': float_or_none(variant.get('bandwidth'), 1000),
                    'filesize_approx': int_or_none(variant.get('totalSize')),
                })

        version_candidates = []
        for source in (
            traverse_obj(transcoded, ('versions', lambda _, v: isinstance(v, dict))),
            traverse_obj(video, ('versions', lambda _, v: isinstance(v, dict))),
            traverse_obj(video, ('transcodedVersions', lambda _, v: isinstance(v, dict))),
        ):
            version_candidates.extend(source)

        for key in ('optimal_512mb', 'optimal', 'best'):
            optimal = traverse_obj(transcoded, (key, {dict}))
            if optimal:
                version_candidates.append({'resolution': key, **optimal})

        for ver in version_candidates:
            v_url = url_or_none(ver.get('url') or ver.get('videoUrl'))
            if not v_url:
                continue
            resolution = str_or_none(ver.get('resolution') or ver.get('label') or ver.get('quality')) or ''
            parsed_res = parse_resolution(resolution) if resolution else {}
            width = int_or_none(ver.get('width')) or parsed_res.get('width')
            height = int_or_none(ver.get('height')) or parsed_res.get('height')
            filesize = int_or_none(ver.get('fileSize') or ver.get('size'))
            if filesize is None and ver.get('sizeMB') is not None:
                size_mb = float_or_none(ver.get('sizeMB'))
                if size_mb is not None:
                    filesize = int(size_mb * 1024 * 1024)
            add_format({
                'format_id': f'http-{resolution}' if resolution else 'http',
                'url': v_url,
                'ext': determine_ext(v_url, 'mp4'),
                'width': width,
                'height': height,
                'filesize': filesize,
                'tbr': float_or_none(ver.get('bitrate'), 1000),
                'format_note': resolution or None,
            })

        video_url = url_or_none(video.get('videoUrl'))
        if video_url:
            ext = determine_ext(
                video_url,
                mimetype2ext(video.get('contentType')) or 'mp4',
            )
            add_format({
                'format_id': 'original',
                'url': video_url,
                'ext': ext,
                'width': int_or_none(video.get('width')),
                'height': int_or_none(video.get('height')),
                'filesize': int_or_none(video.get('fileSize')),
                'quality': 1,
                'format_note': 'Original',
            })

        if not formats:
            add_format({
                'format_id': 'download',
                'url': f'{self._API_BASE}/videos/{video_id}/download',
                'ext': mimetype2ext(video.get('contentType')) or 'mp4',
                'width': int_or_none(video.get('width')),
                'height': int_or_none(video.get('height')),
                'filesize': int_or_none(video.get('fileSize')),
            })

        return formats

    @staticmethod
    def _extract_thumbnails(video):
        thumbnails = []
        seen_urls = set()

        thumb_sizes = traverse_obj(video, ('thumbnailSizes', {dict})) or {}
        for size_id, info in thumb_sizes.items():
            if not isinstance(info, dict):
                continue
            thumb_url = url_or_none(info.get('url'))
            if not thumb_url or thumb_url in seen_urls:
                continue
            seen_urls.add(thumb_url)
            thumbnails.append({
                'id': str(size_id),
                'url': thumb_url,
                'width': int_or_none(info.get('width')),
                'height': int_or_none(info.get('height')),
            })

        main_thumb = url_or_none(video.get('thumbnailUrl'))
        if main_thumb and main_thumb not in seen_urls:
            thumbnails.append({'url': main_thumb})

        return thumbnails

    def _real_extract(self, url):
        video_id = self._match_id(url)
        response = self._call_api(
            f'videos/{video_id}/watch-page',
            video_id,
            note='Downloading video metadata',
        )

        data = traverse_obj(response, ('data', {dict})) or {}
        video = traverse_obj(data, ('video', {dict}))
        if not video:
            if response and response.get('success') is False:
                msg = str_or_none(response.get('message')) or 'Unable to load video metadata'
                raise ExtractorError(msg, expected=True)
            raise ExtractorError('Video data not found in API response', expected=True)

        transcoded = traverse_obj(data, ('transcoded', {dict})) or {}
        formats = self._extract_formats(video_id, video, transcoded)

        uploader = str_or_none(video.get('uploaderUsername')) or str_or_none(video.get('uploader'))
        uploader_id = str_or_none(video.get('uploaderId'))

        raw_creators = []
        creator_field = video.get('creator')
        if isinstance(creator_field, list):
            raw_creators.extend(creator_field)
        elif isinstance(creator_field, str):
            raw_creators.append(creator_field)
        if isinstance(video.get('originalCreator'), str):
            raw_creators.append(video['originalCreator'])
        creators = _dedupe_strings(raw_creators) or None

        raw_cast = []
        if isinstance(video.get('starsTags'), list):
            raw_cast.extend(video['starsTags'])
        if isinstance(video.get('featuredStar'), str):
            raw_cast.append(video['featuredStar'])
        cast = _dedupe_strings(raw_cast) or None

        tags = _dedupe_strings(video.get('tags') or video.get('top5Tags') or []) or None
        categories = _dedupe_strings(video.get('contentCategory') or []) or None

        duration = int_or_none(video.get('durationSeconds'))
        if duration is None:
            duration = parse_duration(video.get('duration'))

        timestamp = parse_iso8601(
            video.get('uploadDate') or video.get('releaseDate') or video.get('createdAt'),
        )

        is_public = video.get('isPublic')
        if is_public is False:
            availability = self._availability(is_private=True)
        elif is_public is True:
            availability = self._availability(
                is_private=False,
                needs_premium=False,
                needs_subscription=False,
                needs_auth=False,
                is_unlisted=False,
            )
        else:
            availability = None

        return {
            'id': str_or_none(video.get('_id')) or video_id,
            'title': str_or_none(video.get('title')) or video_id,
            'description': str_or_none(video.get('description')) or None,
            'formats': formats,
            'thumbnails': self._extract_thumbnails(video),
            'uploader': uploader,
            'uploader_id': uploader_id,
            'uploader_url': f'{self._ORIGIN}/profile/{uploader}' if uploader else None,
            'creators': creators,
            'cast': cast,
            'tags': tags,
            'categories': categories,
            'duration': duration,
            'timestamp': timestamp,
            'view_count': int_or_none(video.get('views')),
            'like_count': int_or_none(video.get('likes')),
            'dislike_count': int_or_none(video.get('dislikes')),
            'channel_follower_count': int_or_none(video.get('subscriberCount')),
            'age_limit': 18,
            'availability': availability,
        }


class PMVHavenPlaylistIE(_PMVHavenBaseIE):
    IE_NAME = 'pmvhaven:playlist'
    IE_DESC = 'PMVHaven playlists'
    _VALID_URL = (
        r'https?://(?:www\.)?pmvhaven\.com/'
        r'playlists/(?P<id>[0-9a-fA-F]{24})/?(?:[?#]|$)'
    )
    _PAGE_SIZE = 50
    _TESTS = [{
        'url': 'https://pmvhaven.com/playlists/6b0df24428b34b7736ae7852',
        'info_dict': {
            'id': '6b0df24428b34b7736ae7852',
            'title': str,
        },
        'playlist_mincount': 1,
    }]

    def _entries_from_page(self, page_data, page):
        playlist_obj = traverse_obj(page_data, ('data', {dict})) or {}
        if 'videoDetails' in playlist_obj and isinstance(playlist_obj['videoDetails'], list):
            for video in playlist_obj['videoDetails']:
                if not isinstance(video, dict):
                    continue
                vid_id = str_or_none(video.get('_id'))
                if not vid_id:
                    continue
                yield self.url_result(
                    f'{self._ORIGIN}/videos/{vid_id}',
                    PMVHavenIE,
                    id=vid_id,
                    title=str_or_none(video.get('title')),
                    duration=int_or_none(video.get('durationSeconds')) or parse_duration(video.get('duration')),
                    thumbnail=url_or_none(video.get('thumbnailUrl')),
                )
            return

        # Fallback if the API only returns raw video IDs (first page only)
        if page == 0:
            for vid_id in traverse_obj(playlist_obj, ('videos', ..., {str})):
                yield self.url_result(
                    f'{self._ORIGIN}/videos/{vid_id}',
                    PMVHavenIE,
                    id=vid_id,
                )

    def _fetch_page(self, playlist_id, first_page, total_pages, page):
        if total_pages is not None and page + 1 > total_pages:
            return
        if page == 0:
            data = first_page
        else:
            data = self._call_api(
                f'playlists/{playlist_id}',
                playlist_id,
                note=f'Downloading playlist page {page + 1}',
                query={'page': page + 1, 'limit': self._PAGE_SIZE},
            )
        yield from self._entries_from_page(data, page)

    def _real_extract(self, url):
        playlist_id = self._match_id(url)
        first_page = self._call_api(
            f'playlists/{playlist_id}',
            playlist_id,
            note='Downloading playlist metadata',
            query={'page': 1, 'limit': self._PAGE_SIZE},
        )

        playlist_obj = traverse_obj(first_page, ('data', {dict})) or {}
        if not playlist_obj:
            raise ExtractorError('Playlist not found', expected=True)

        total_pages = int_or_none(traverse_obj(first_page, ('pagination', 'totalPages')))

        entries = OnDemandPagedList(
            functools.partial(self._fetch_page, playlist_id, first_page, total_pages),
            self._PAGE_SIZE,
        )

        owner = (
            str_or_none(playlist_obj.get('ownerUsername'))
            or str_or_none(playlist_obj.get('owner'))
        )
        return self.playlist_result(
            entries,
            playlist_id=str_or_none(playlist_obj.get('_id')) or playlist_id,
            playlist_title=str_or_none(playlist_obj.get('name')),
            playlist_description=str_or_none(playlist_obj.get('description')) or None,
            uploader=owner,
            uploader_id=str_or_none(playlist_obj.get('ownerId')),
        )


class PMVHavenProfileIE(_PMVHavenBaseIE):
    IE_NAME = 'pmvhaven:profile'
    IE_DESC = 'PMVHaven user profiles'
    _VALID_URL = (
        r'https?://(?:www\.)?pmvhaven\.com/'
        r'(?:profile|users)/(?P<id>[^/?#]+)/?(?:[?#]|$)'
    )
    _PAGE_SIZE = 100
    _TESTS = [{
        'url': 'https://pmvhaven.com/profile/thoughtfulgoose',
        'info_dict': {
            'id': '68feeaca4e81de92343a6b9f',
            'title': 'thoughtfulgoose',
        },
        'playlist_mincount': 1,
    }, {
        'url': 'https://pmvhaven.com/users/thoughtfulgoose',
        'only_matching': True,
    }]

    def _fetch_page(self, uploader_key, username, page):
        response = self._call_api(
            'videos',
            username,
            note=f'Downloading profile videos page {page + 1}',
            query={
                'uploader': uploader_key,
                'limit': self._PAGE_SIZE,
                'page': page + 1,
            },
        )
        videos = traverse_obj(response, ('videos', lambda _, v: isinstance(v, dict))) or []
        for video in videos:
            vid_id = str_or_none(video.get('_id'))
            if not vid_id:
                continue
            yield self.url_result(
                f'{self._ORIGIN}/videos/{vid_id}',
                PMVHavenIE,
                id=vid_id,
                title=str_or_none(video.get('title')),
                duration=int_or_none(video.get('durationSeconds')) or parse_duration(video.get('duration')),
                thumbnail=url_or_none(video.get('thumbnailUrl')),
            )

    def _real_extract(self, url):
        username = self._match_id(url)
        profile_resp = self._call_api(
            f'users/by-username/{username}',
            username,
            note='Downloading user profile metadata',
        )
        user_data = traverse_obj(profile_resp, ('data', {dict})) or {}
        if not user_data:
            raise ExtractorError(f'User {username!r} not found on PMVHaven', expected=True)

        user_id = str_or_none(user_data.get('_id')) or username
        display_name = str_or_none(user_data.get('username')) or username

        entries = OnDemandPagedList(
            functools.partial(self._fetch_page, user_id, display_name),
            self._PAGE_SIZE,
        )

        return self.playlist_result(
            entries,
            playlist_id=user_id,
            playlist_title=display_name,
            playlist_description=str_or_none(user_data.get('bio')) or None,
            uploader=display_name,
            uploader_id=user_id,
        )
