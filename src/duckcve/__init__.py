"""duckCVE: self-hosted CVE and security advisory watcher."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("duckcve")
except PackageNotFoundError:  # running from a source tree without installing
    __version__ = "0.0.0"
