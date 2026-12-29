from .ashell import AShellHost, is_ashell
from .base import Host
from .desktop import DesktopHost


def detect() -> Host:
    return AShellHost() if is_ashell() else DesktopHost()
