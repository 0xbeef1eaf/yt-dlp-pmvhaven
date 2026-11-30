import json
import os
import stat
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from yt_dlp import YoutubeDL
from yt_dlp.networking.exceptions import HTTPError
from yt_dlp.utils import ExtractorError

from yt_dlp_plugins.extractor.pmvhaven import (
    PMVHavenIE,
    PMVHavenPlaylistIE,
    PMVHavenProfileIE,
)


def _make_ie(cls, params=None):
    ydl = YoutubeDL({'quiet': True, 'no_warnings': True, 'cachedir': False, **(params or {})})
    ie = cls(ydl)
    return ie, ydl


def _make_http_error(status, payload):
    body = json.dumps(payload).encode('utf-8') if isinstance(payload, dict) else payload
    resp = SimpleNamespace(status=status, read=lambda: body)
    err = MagicMock(spec=HTTPError)
    err.status = status
    err.response = resp
    return err


class TestUrlMatching:
    @pytest.mark.parametrize('url,expected_id', [
        (
            'https://pmvhaven.com/video/rae-lil-black-truth-is_6b0de30473cfb7e41c9e4876',
            '6b0de30473cfb7e41c9e4876',
        ),
        (
            'https://pmvhaven.com/video/some_slug_with_underscores_6b0de30473cfb7e41c9e4876?from=home',
            '6b0de30473cfb7e41c9e4876',
        ),
        (
            'https://pmvhaven.com/video/6b0de30473cfb7e41c9e4876',
            '6b0de30473cfb7e41c9e4876',
        ),
        (
            'https://www.pmvhaven.com/videos/6b0de30473cfb7e41c9e4876/',
            '6b0de30473cfb7e41c9e4876',
        ),
    ])
    def test_video_urls_match(self, url, expected_id):
        assert PMVHavenIE.suitable(url)
        assert PMVHavenIE._match_id(url) == expected_id

    @pytest.mark.parametrize('url', [
        'https://pmvhaven.com/videos/6b0de30473cfb7e41c9e4876/edit',
        'https://pmvhaven.com/videos/6b0de30473cfb7e41c9e4876/analytics',
        'https://pmvhaven.com/playlists/6b0df24428b34b7736ae7852',
        'https://pmvhaven.com/profile/thoughtfulgoose',
    ])
    def test_non_video_urls_do_not_match_video_ie(self, url):
        assert not PMVHavenIE.suitable(url)

    def test_playlist_url_matches(self):
        url = 'https://pmvhaven.com/playlists/6b0df24428b34b7736ae7852?page=1'
        assert PMVHavenPlaylistIE.suitable(url)
        assert PMVHavenPlaylistIE._match_id(url) == '6b0df24428b34b7736ae7852'

    @pytest.mark.parametrize('url,expected', [
        ('https://pmvhaven.com/profile/thoughtfulgoose', 'thoughtfulgoose'),
        ('https://pmvhaven.com/users/thoughtfulgoose/', 'thoughtfulgoose'),
    ])
    def test_profile_url_matches(self, url, expected):
        assert PMVHavenProfileIE.suitable(url)
        assert PMVHavenProfileIE._match_id(url) == expected


class TestAuthentication:
    def test_supports_login_and_netrc_machine(self):
        assert PMVHavenIE.supports_login()
        assert PMVHavenIE._NETRC_MACHINE == 'pmvhaven'
        assert PMVHavenPlaylistIE._NETRC_MACHINE == 'pmvhaven'
        assert PMVHavenProfileIE._NETRC_MACHINE == 'pmvhaven'

    def test_rejects_non_email_username(self):
        ie, _ = _make_ie(PMVHavenIE)
        with pytest.raises(ExtractorError, match='email address'):
            ie._perform_login('not-an-email', 'secret1234')

    def test_rejects_missing_password(self):
        ie, _ = _make_ie(PMVHavenIE)
        with pytest.raises(ExtractorError, match='requires a password'):
            ie._perform_login('user@example.com', '')

    def test_successful_login_posts_better_auth_and_caches_session(self):
        ie, ydl = _make_ie(PMVHavenIE)
        fake_urlh = SimpleNamespace(status=200)
        sign_in_resp = {'token': 'tok_123', 'user': {'id': 'u1', 'email': 'user@example.com'}}
        session_resp = {'session': {'id': 's1'}, 'user': {'id': 'u1', 'username': 'alice'}}

        with (
            patch.object(ie, '_has_session_cookie', return_value=False),
            patch.object(ie, '_download_json_handle', return_value=(sign_in_resp, fake_urlh)) as mock_post,
            patch.object(ie, '_fetch_session', return_value=session_resp) as mock_session,
        ):
            ie._perform_login('user@example.com', 'supersecret')
            # Second call in same ydl session should be a no-op
            ie._perform_login('user@example.com', 'supersecret')

        assert mock_post.call_count == 1
        assert mock_session.call_count == 1
        call_args, call_kwargs = mock_post.call_args
        assert call_args[0] == 'https://pmvhaven.com/api/auth/sign-in/email'
        sent_body = json.loads(call_kwargs['data'].decode('utf-8'))
        assert sent_body == {
            'email': 'user@example.com',
            'password': 'supersecret',
            'rememberMe': True,
        }
        assert call_kwargs['headers']['Origin'] == 'https://pmvhaven.com'
        assert call_kwargs['headers']['Referer'] == 'https://pmvhaven.com/login'
        assert getattr(ydl, '_pmvhaven_logged_in_user') == 'user@example.com'

    def test_reuses_valid_existing_cookie_session(self):
        ie, ydl = _make_ie(PMVHavenIE)
        with (
            patch.object(ie, '_has_session_cookie', return_value=True),
            patch.object(ie, '_fetch_session', return_value={'user': {'id': 'u1'}}) as mock_session,
            patch.object(ie, '_download_json_handle') as mock_post,
        ):
            ie._perform_login('user@example.com', 'supersecret')

        mock_session.assert_called_once()
        mock_post.assert_not_called()
        assert getattr(ydl, '_pmvhaven_logged_in_user') == 'user@example.com'

    @pytest.mark.parametrize('status,payload,expected_substr', [
        (401, {'message': 'Invalid email or password', 'code': 'INVALID_EMAIL_OR_PASSWORD'}, 'invalid email or password'),
        (403, {'message': 'Email not verified', 'code': 'EMAIL_NOT_VERIFIED'}, 'not verified'),
        (403, {'message': 'Account suspended', 'code': 'LOGIN_BANNED'}, 'account suspended'),
        (429, {'message': 'Too many requests'}, 'too many login attempts'),
        (503, {'message': 'Unavailable'}, 'temporarily unavailable'),
    ])
    def test_login_error_responses(self, status, payload, expected_substr):
        ie, _ = _make_ie(PMVHavenIE)
        fake_urlh = SimpleNamespace(status=status)
        with (
            patch.object(ie, '_has_session_cookie', return_value=False),
            patch.object(ie, '_download_json_handle', return_value=(payload, fake_urlh)),
        ):
            with pytest.raises(ExtractorError) as exc_info:
                ie._perform_login('user@example.com', 'wrongpass123')
            assert expected_substr in str(exc_info.value).lower()

    def test_login_rejects_banned_session(self):
        ie, _ = _make_ie(PMVHavenIE)
        fake_urlh = SimpleNamespace(status=200)
        sign_in_resp = {'token': 'tok_123', 'user': {'id': 'u1'}}
        session_resp = {'loginBanned': True, 'loginBannedReason': 'Rule violation'}
        with (
            patch.object(ie, '_has_session_cookie', return_value=False),
            patch.object(ie, '_download_json_handle', return_value=(sign_in_resp, fake_urlh)),
            patch.object(ie, '_fetch_session', return_value=session_resp),
        ):
            with pytest.raises(ExtractorError, match='Rule violation'):
                ie._perform_login('user@example.com', 'supersecret')

    def test_persists_and_reuses_cached_session_across_runs(self, tmp_path):
        cache_dir = str(tmp_path)
        future_exp = int(time.time()) + 86400

        # Run 1: fresh login saves session cookies to disk
        ie1, _ = _make_ie(PMVHavenIE, {'cachedir': cache_dir})
        fake_urlh = SimpleNamespace(status=200)
        sign_in_resp = {'token': 'tok_123', 'user': {'id': 'u1', 'email': 'user@example.com'}}
        session_resp = {'session': {'id': 's1'}, 'user': {'id': 'u1', 'username': 'alice'}}

        def fake_sign_in(*args, **kwargs):
            ie1._set_cookie(
                'pmvhaven.com',
                '__Secure-better-auth.session_token',
                'sess-secret-value',
                expire_time=future_exp,
                secure=True,
            )
            return sign_in_resp, fake_urlh

        with (
            patch.object(ie1, '_download_json_handle', side_effect=fake_sign_in) as mock_post1,
            patch.object(ie1, '_fetch_session', return_value=session_resp),
        ):
            ie1._perform_login('User@Example.com', 'supersecret')

        assert mock_post1.call_count == 1
        cache_file = tmp_path / 'pmvhaven' / f'{PMVHavenIE._session_cache_key("user@example.com")}.json'
        assert cache_file.exists()
        assert stat.S_IMODE(os.stat(cache_file).st_mode) == 0o600
        assert 'supersecret' not in cache_file.read_text()

        # Run 2: new YoutubeDL instance restores cookies and skips POST /sign-in/email
        ie2, ydl2 = _make_ie(PMVHavenIE, {'cachedir': cache_dir})
        with (
            patch.object(ie2, '_download_json_handle') as mock_post2,
            patch.object(ie2, '_fetch_session', return_value=session_resp) as mock_sess2,
        ):
            ie2._perform_login('user@example.com', 'supersecret')

        mock_post2.assert_not_called()
        mock_sess2.assert_called_once()
        cookies = ie2._get_cookies('https://pmvhaven.com/api/auth/session')
        assert cookies['__Secure-better-auth.session_token'].value == 'sess-secret-value'
        assert getattr(ydl2, '_pmvhaven_logged_in_user') == 'user@example.com'

    def test_expired_cached_session_falls_back_to_fresh_login(self, tmp_path):
        cache_dir = str(tmp_path)
        future_exp = int(time.time()) + 3600

        # Seed cache with a revoked session cookie
        ie_seed, _ = _make_ie(PMVHavenIE, {'cachedir': cache_dir})
        ie_seed._set_cookie(
            'pmvhaven.com',
            'better-auth.session_token',
            'stale-token',
            expire_time=future_exp,
            secure=True,
        )
        ie_seed._save_cached_session('user@example.com')

        # Next run: /api/auth/session returns no user -> should fall back to POST /sign-in/email
        ie, _ = _make_ie(PMVHavenIE, {'cachedir': cache_dir})
        fake_urlh = SimpleNamespace(status=200)
        sign_in_resp = {'token': 'tok_new', 'user': {'id': 'u1'}}

        def fake_sign_in(*args, **kwargs):
            ie._set_cookie(
                'pmvhaven.com',
                'better-auth.session_token',
                'fresh-token',
                expire_time=future_exp,
                secure=True,
            )
            return sign_in_resp, fake_urlh

        with (
            patch.object(ie, '_download_json_handle', side_effect=fake_sign_in) as mock_post,
            patch.object(ie, '_fetch_session', side_effect=[{'session': None, 'user': None}, {'user': {'id': 'u1'}}]),
        ):
            ie._perform_login('user@example.com', 'supersecret')

        mock_post.assert_called_once()
        cookies = ie._get_cookies('https://pmvhaven.com/api/auth/session')
        assert cookies['better-auth.session_token'].value == 'fresh-token'

    def test_no_cache_dir_skips_session_cache(self, tmp_path):
        ie, _ = _make_ie(PMVHavenIE, {'cachedir': False})
        assert not ie._restore_cached_session('user@example.com')


class TestVideoExtraction:
    def test_extracts_original_hls_and_metadata(self):
        ie, _ = _make_ie(PMVHavenIE)
        api_payload = {
            'success': True,
            'data': {
                'video': {
                    '_id': '6b0de30473cfb7e41c9e4876',
                    'title': 'Sample Video',
                    'description': 'Test description',
                    'uploaderUsername': 'alice',
                    'uploaderId': '68feeaca4e81de92343a6b9f',
                    'creator': ['alice'],
                    'originalCreator': 'bob',
                    'videoUrl': 'https://cdn.example.com/videos/sample.mp4',
                    'contentType': 'video/mp4',
                    'width': 1920,
                    'height': 1080,
                    'fileSize': 12345678,
                    'durationSeconds': 223,
                    'uploadDate': '2026-11-30T20:58:37.061Z',
                    'views': 376,
                    'likes': 10,
                    'dislikes': 1,
                    'subscriberCount': 155,
                    'isPublic': True,
                    'tags': ['Tag1', 'Tag2'],
                    'starsTags': ['Star A'],
                    'contentCategory': ['pmv'],
                    'thumbnailUrl': 'https://cdn.example.com/thumb_lg.webp',
                    'thumbnailSizes': {
                        'sm': {'url': 'https://cdn.example.com/thumb_sm.webp', 'width': 320, 'height': 180},
                        'lg': {'url': 'https://cdn.example.com/thumb_lg.webp', 'width': 640, 'height': 360},
                    },
                    'hlsEnabled': True,
                    'hlsMasterPlaylistUrl': 'https://cdn.example.com/videos/master.m3u8',
                },
                'transcoded': {
                    'transcoded': True,
                    'versions': [
                        {'resolution': '720p', 'url': 'https://cdn.example.com/videos/720p.mp4', 'width': 1280, 'height': 720, 'fileSize': 5000000},
                    ],
                },
            },
        }
        hls_fmts = [
            {'format_id': 'hls-5192', 'url': 'https://cdn.example.com/videos/1080p.m3u8', 'ext': 'mp4', 'height': 1080},
        ]
        with (
            patch.object(ie, '_download_json', return_value=api_payload),
            patch.object(ie, '_extract_m3u8_formats', return_value=hls_fmts),
        ):
            info = ie._real_extract('https://pmvhaven.com/video/sample-video_6b0de30473cfb7e41c9e4876')

        assert info['id'] == '6b0de30473cfb7e41c9e4876'
        assert info['title'] == 'Sample Video'
        assert info['description'] == 'Test description'
        assert info['uploader'] == 'alice'
        assert info['uploader_url'] == 'https://pmvhaven.com/profile/alice'
        assert info['creators'] == ['alice', 'bob']
        assert info['cast'] == ['Star A']
        assert info['tags'] == ['Tag1', 'Tag2']
        assert info['categories'] == ['pmv']
        assert info['duration'] == 223
        assert info['view_count'] == 376
        assert info['like_count'] == 10
        assert info['dislike_count'] == 1
        assert info['age_limit'] == 18
        assert info['availability'] == 'public'
        assert len(info['thumbnails']) == 2
        format_ids = [f['format_id'] for f in info['formats']]
        assert 'original' in format_ids
        assert 'hls-5192' in format_ids
        assert 'http-720p' in format_ids

    def test_private_content_403_raises_login_required(self):
        ie, _ = _make_ie(PMVHavenPlaylistIE)
        http_err = _make_http_error(403, {'message': 'You do not have access to this playlist'})
        wrapped = ExtractorError('HTTP Error 403', cause=http_err)
        with patch.object(ie, '_download_json', side_effect=wrapped):
            with pytest.raises(ExtractorError) as exc_info:
                ie._real_extract('https://pmvhaven.com/playlists/6b0deee032cc94acbd73bdf9')
            msg = str(exc_info.value)
            assert 'You do not have access to this playlist' in msg
            assert '--username' in msg
            assert '--netrc' in msg


class TestPlaylistAndProfileExtraction:
    def test_playlist_pagination_does_not_repeat_raw_ids(self):
        ie, _ = _make_ie(PMVHavenPlaylistIE)
        page1 = {
            'success': True,
            'data': {
                '_id': '6b0df24428b34b7736ae7852',
                'name': 'My Playlist',
                'description': 'Desc',
                'ownerUsername': 'alice',
                'ownerId': 'u1',
                'videos': ['000000000000000000000001', '000000000000000000000002'],
                'videoDetails': [
                    {'_id': '000000000000000000000001', 'title': 'First', 'duration': '1:00'},
                    {'_id': '000000000000000000000002', 'title': 'Second', 'duration': '2:00'},
                ],
            },
            'pagination': {'page': 1, 'limit': 50, 'total': 2, 'totalPages': 1, 'hasMore': False},
        }
        with patch.object(ie, '_download_json', return_value=page1) as mock_get:
            result = ie._real_extract('https://pmvhaven.com/playlists/6b0df24428b34b7736ae7852')
            entries = list(result['entries'])

        assert mock_get.call_count == 1
        assert result['title'] == 'My Playlist'
        assert [e['id'] for e in entries] == ['000000000000000000000001', '000000000000000000000002']

    def test_profile_extraction(self):
        ie, _ = _make_ie(PMVHavenProfileIE)
        profile_resp = {
            'success': True,
            'data': {'_id': 'u123', 'username': 'alice', 'bio': 'Hello'},
        }
        videos_resp = {
            'success': True,
            'videos': [
                {'_id': '000000000000000000000001', 'title': 'Vid 1', 'durationSeconds': 90},
            ],
            'pagination': {'page': 1, 'limit': 100, 'totalPages': 1},
        }
        with patch.object(ie, '_download_json', side_effect=[profile_resp, videos_resp]):
            result = ie._real_extract('https://pmvhaven.com/profile/alice')
            entries = list(result['entries'])

        assert result['id'] == 'u123'
        assert result['title'] == 'alice'
        assert result['description'] == 'Hello'
        assert len(entries) == 1
        assert entries[0]['url'] == 'https://pmvhaven.com/videos/000000000000000000000001'
