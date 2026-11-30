<img src="assets/icon.svg" width="64" height="64" alt="">

# yt-dlp-pmvhaven

A [`yt-dlp`](https://github.com/yt-dlp/yt-dlp) extractor plugin for **pmvhaven.com** with username (email) and password authentication support.

## Supported URLs

- **Videos**:
  - `https://pmvhaven.com/video/<slug>_<id>`
  - `https://pmvhaven.com/video/<id>`
  - `https://pmvhaven.com/videos/<id>`
- **Playlists** (including private playlists when authenticated):
  - `https://pmvhaven.com/playlists/<id>`
- **User profiles**:
  - `https://pmvhaven.com/profile/<username>`
  - `https://pmvhaven.com/users/<username>`

## Installation

### Via pip (recommended)

Install into the same Python environment as `yt-dlp`:

```bash
pip install .
```

Or in editable mode for development:

```bash
pip install -e .
```

### Manual plugin directory installation

Copy the `yt_dlp_plugins` directory into your `yt-dlp` plugins folder (for example `~/.config/yt-dlp/plugins/yt-dlp-pmvhaven/yt_dlp_plugins/`).

Verify the plugin is discovered by `yt-dlp` (look for `Extractor Plugins: PMVHavenIE, PMVHavenPlaylistIE, PMVHavenProfileIE`):

```bash
yt-dlp -v --simulate "https://pmvhaven.com/video/rae-lil-black-truth-is_6b0de30473cfb7e41c9e4876"
```

## Authentication

PMVHaven uses email and password authentication (via Better Auth). Pass your account **email address** to `--username` / `-u`:

### Command-line flags

```bash
yt-dlp -u "you@example.com" -p "your-password" "https://pmvhaven.com/video/..."
```

### `.netrc` file

Add an entry for machine `pmvhaven` to `~/.netrc` (`chmod 600 ~/.netrc`):

```text
machine pmvhaven
  login you@example.com
  password your-password
```

Then run:

```bash
yt-dlp --netrc "https://pmvhaven.com/playlists/..."
```

### Session caching

After signing in with `-u`/`-p` or `--netrc`, the plugin caches your PMVHaven session cookies locally using `yt-dlp`'s cache directory (`~/.cache/yt-dlp/pmvhaven/session-<hash>.json`, permissions `0600`) so subsequent `yt-dlp` runs reuse the session instead of hitting PMVHaven's login rate limit. Passwords are never written to disk.

- To disable session caching for a run: pass `--no-cache-dir`
- To clear cached sessions: pass `--rm-cache-dir`

### Browser cookies

Standard `yt-dlp` cookie flags (`--cookies` / `--cookies-from-browser`) also work. If a valid session cookie is already present, the plugin reuses it without re-submitting credentials.

## Formats & Metadata

- Extracts the original direct MP4 stream (`original`, preferred when available), HLS adaptive streams (`hls-*`), and any transcoded versions.
- Populates title, description, uploader, creators, cast/stars, tags, categories, duration, upload timestamp, view/like/dislike counts, thumbnails, and availability.

## Development & Tests

```bash
pytest
```
